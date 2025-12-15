use alloc::string::{String, ToString as _};
use hashbrown::HashMap;
use log::{debug, info};
use crate::btf::{Btf, BtfError, BtfKind, BtfType};
use crate::{Function, Object};
use crate::generated::{bpf_insn, BPF_CALL, BPF_JMP};
use crate::relocation::{Relocation, Symbol, INS_SIZE};

pub(crate) const BPF_PSEUDO_KFUNC_CALL: u32 = 2;

/// The error type returned by [`Object::relocate_typed_externs`].
#[derive(thiserror::Error, Debug)]
#[error("error relocating `{symbol}`")]
pub struct ExternRelocationError {
    /// The symbol name
    symbol: String,
    #[source]
    /// The original error
    error: RelocationError,
}

/// Relocation failures
#[derive(thiserror::Error, Debug)]
enum RelocationError {
    #[error("linked function not found")]
    LinkNotFound,

    #[error("extern function linked to type {id} (a `{kind}`), not a function")]
    NotAFunction {
        id: u32,
        kind: BtfKind,
    },

    #[error("invalid BTF")]
    BtfError(#[from] BtfError),

    #[error("extern function is incompatible with linked function proto {0}")]
    IncompatiblePrototypes(u32),

    #[error("invalid relocation `{idx}` at offset `{offset}`")]
    InvalidRelocationOffset {
        offset: u64,
        idx: usize,
    },

    #[error("unknown extern symbol {0}")]
    UnknownExternSymbol(usize),
}

impl Object {
    /// Relocates all compatible typed externs,
    /// throws an error when it encounters an incompatible relocation
    pub fn relocate_typed_externs(&mut self, kernel_btf: &mut Btf) -> Result<(), ExternRelocationError> {
        let mut resolutions = HashMap::new();
        {
            let Some(obj_btf) = self.btf.as_ref() else {
                info!("No BTF detected. Skipping extern relocation...");
                return Ok(());
            };
            let ksyms = obj_btf.types()
                .find_map(|tpe| {
                    if let BtfType::DataSec(datasec) = tpe {
                        if obj_btf.string_at(datasec.name_offset).is_ok_and(|name| name == ".ksyms") {
                            Some(datasec)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                });

            let Some(ksyms) = ksyms else { return Ok(()); };

            for idx in 0..ksyms.entries.len() {
                if let Some(f) = obj_btf.extern_map.get(&idx) {
                    let Ok(name) = obj_btf.string_at(f.name_offset) else { continue; };
                    let resolved_id = self
                        .resolve_extern_function_internal(name.as_ref(), f.btf_type, kernel_btf, obj_btf)
                        .map_err(|e| ExternRelocationError {
                            symbol: name.to_string(),
                            error: e,
                        })?;

                    if let Some(id) = resolved_id {
                        debug!("resolved {} to {}", name, id);
                        resolutions.insert(name.to_string(), id);
                    } else {
                        debug!("didn't resolve {}", name);
                    }
                }
            }
        }

        // Phase 2: execute relocations
        {
            for function in self.functions.values_mut() {
                if let Some(relocations) = self.relocations.get(&function.section_index) {
                    relocate_externs(
                        function,
                        relocations.values(),
                        &resolutions,
                        &self.symbol_table,
                    ).map_err(|e| ExternRelocationError {
                        symbol: function.name.clone(),
                        error: e
                    })?;
                }
            }
        }

        Ok(())
    }

    fn resolve_extern_function_internal(
        &self,
        name: &str,
        prototype: u32,
        kernel_btf: &Btf,
        obj_btf: &Btf,
    ) -> Result<Option<u32>, RelocationError> {
        let kernel_func_id = match kernel_btf.id_by_type_name_kind(name, BtfKind::Func) {
            Ok(id) => id,
            Err(_) => {
                /*if extern_desc.is_weak {
                    return Ok(None);
                }*/

                return Err(RelocationError::LinkNotFound);
            }
        };

        let kernel_func_type = kernel_btf.type_by_id(kernel_func_id)?;
        let kernel_proto_id = match kernel_func_type {
            BtfType::Func(func) => func.btf_type,
            _ => {
                return Err(RelocationError::NotAFunction {
                    id: kernel_func_id,
                    kind: kernel_func_type.kind(),
                });
            }
        };

        let compatible =
            crate::btf::types_are_compatible(obj_btf, prototype, kernel_btf, kernel_proto_id)?;

        if !compatible {
            /*if extern_desc.is_weak {
                return Ok(None);
            }*/
            return Err(RelocationError::IncompatiblePrototypes(prototype));
        }

        Ok(Some(kernel_func_id))
    }
}


fn relocate_externs<'a, I: Iterator<Item = &'a Relocation>>(
    fun: &mut Function,
    relocations: I,
    externs: &HashMap<String, u32>,
    symbol_table: &std::collections::HashMap<usize, Symbol>,
) -> Result<(), RelocationError> {
    let section_offset = fun.section_offset;
    let instructions = &mut fun.instructions;
    let function_size = instructions.len() * INS_SIZE;

    for (rel_n, rel) in relocations.enumerate() {
        let rel_offset = rel.offset as usize;
        if rel_offset < section_offset || rel_offset >= section_offset + function_size {
            continue;
        }

        let ins_offset = rel_offset - section_offset;
        if ins_offset % INS_SIZE != 0 {
            return Err(RelocationError::InvalidRelocationOffset {
                offset: rel.offset,
                idx: rel_n,
            });
        }
        let ins_index = ins_offset / INS_SIZE;

        let sym = symbol_table
            .get(&rel.symbol_index)
            .ok_or(RelocationError::UnknownExternSymbol(rel.symbol_index))?;

        // Only process extern symbols
        if !sym.is_extern() {
            continue;
        }

        let extern_name = sym.name.as_ref().unwrap();
        let extern_desc = externs.get(extern_name);

        let ins = &mut instructions[ins_index];
        let is_call = crate::relocation::insn_is_call(ins);

        if is_call {
            ins.set_src_reg(BPF_PSEUDO_KFUNC_CALL as u8);
            if let Some(&kernel_btf_id) = extern_desc {
                ins.imm = kernel_btf_id as i32;
                ins.off = 0; // btf_fd_idx, typically 0 for vmlinux
            } else {
                // Unresolved weak kfunc call
                poison_kfunc_call(ins, rel.symbol_index);
            }
        } else {
            return Err(RelocationError::UnknownExternSymbol(sym.index))
        }
    }

    Ok(())
}

const POISON_CALL_KFUNC_BASE: i32 = 2002000000;

fn poison_kfunc_call(ins: &mut bpf_insn, ext_idx: usize) {
    ins.code = (BPF_JMP | BPF_CALL) as u8;
    ins.set_dst_reg(0);
    ins.set_src_reg(0);
    ins.off = 0;
    ins.imm = POISON_CALL_KFUNC_BASE + ext_idx as i32;
}
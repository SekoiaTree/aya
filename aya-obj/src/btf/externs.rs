use alloc::string::{String, ToString as _};
use hashbrown::HashMap;
use log::debug;
use crate::btf::{Btf, BtfKind, BtfType};
use crate::{Function, Object};
use crate::generated::{bpf_insn, BPF_CALL, BPF_JMP};
use crate::relocation::{Relocation, RelocationError, Symbol, BPF_PSEUDO_KFUNC_CALL, INS_SIZE};

impl Object {
    /// Relocates all compatible typed externs,
    /// throws an error when it encounters an incompatible relocation
    pub fn relocate_typed_externs(&mut self, kernel_btf: &mut Btf) -> Result<(), ()> {
        let mut resolutions = HashMap::new();
        {
            let obj_btf = self.btf.as_ref().ok_or(())?;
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
                    let resolved_id = self.resolve_extern_function_internal(name.as_ref(), f.btf_type, kernel_btf)?;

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
                    ).map_err(|_| ())?;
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
    ) -> Result<Option<u32>, ()> {
        let kernel_func_id = match kernel_btf.id_by_type_name_kind(name, BtfKind::Func) {
            Ok(id) => id,
            Err(_) => {
                /*if extern_desc.is_weak {
                    return Ok(None);
                }*/

                return Err(/*KsymsError::FunctionNotFound {
                    name: lookup_name.to_string(),
                }*/());
            }
        };

        let kernel_func_type = kernel_btf.type_by_id(kernel_func_id).map_err(|_| ())?;
        let kernel_proto_id = match kernel_func_type {
            BtfType::Func(func) => func.btf_type,
            _ => {
                return Err(/*KsymsError::BtfError(BtfError::UnexpectedBtfType {
                    type_id: kernel_func_id,
                })*/());
            }
        };

        let obj_btf = self.btf.as_ref().ok_or(/*KsymsError::NoBtf*/())?;
        let compatible =
            crate::btf::types_are_compatible(obj_btf, prototype, kernel_btf, kernel_proto_id).map_err(|_| ())?;

        if !compatible {
            /*if extern_desc.is_weak {
                return Ok(None);
            }*/
            return Err(/*KsymsError::IncompatibleFunctionSignature {
                name: lookup_name.to_string(),
            }*/());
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
                relocation_number: rel_n,
            });
        }
        let ins_index = ins_offset / INS_SIZE;

        let sym = symbol_table
            .get(&rel.symbol_index)
            .ok_or(RelocationError::UnknownSymbol {
                index: rel.symbol_index,
            })?;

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
            return Err(RelocationError::UnknownSymbol { index: sym.index })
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
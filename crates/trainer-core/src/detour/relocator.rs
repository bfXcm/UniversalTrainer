//! 基于 iced-x86 的 x86_64 指令重定位引擎。
//!
//! 当将目标函数开头的原始指令（Preamble）搬迁至远端 Trampoline（跳板）执行时，
//! 必须对指令中的 RIP 相对内存访问（`[rip + disp32]`）以及相对分支跳转（CALL / JMP / Jcc）
//! 进行地址差值重计算与重新编码。
//!
//! 本模块利用 `iced_x86::BlockEncoder` 实现机器码重定位，
//! 并在重编码完成后立即进行反向解码校验，确保新指令的实际目标物理地址与原始语义完全一致。
//! 若目标数据或分支目标超出 32 位有符号位移范围（+/- 2GB），必须返回明确错误，严禁回退为原始机器码。

use iced_x86::{BlockEncoder, BlockEncoderOptions, Decoder, DecoderOptions, InstructionBlock};
use thiserror::Error;

use super::decoder::Preamble;

/// 指令重定位错误类型
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RelocationError {
    #[error("Preamble 为空，无法执行重定位")]
    EmptyPreamble,

    #[error(
        "重定位位移超出 32 位寻址范围：从跳板指令 0x{from:X} 到目标物理地址 0x{to:X}，偏移量为 {delta} 字节 (超出 [-2GB, +2GB] 限制)"
    )]
    DisplacementOutOfRange { from: u64, to: u64, delta: i64 },

    #[error("BlockEncoder 重新编码失败: {0}")]
    BlockEncoderError(String),

    #[error(
        "重定位语义一致性校验失败：原始指令 (0x{original_ip:X}) 目标为 0x{expected_target:X}，但重定位至 0x{relocated_ip:X} 后实际目标为 0x{actual_target:X}"
    )]
    SemanticMismatch {
        original_ip: u64,
        relocated_ip: u64,
        expected_target: u64,
        actual_target: u64,
    },

    #[error("重定位后指令数量不一致：原始 {original_count} 条，重新解码得到 {relocated_count} 条")]
    InstructionCountMismatch {
        original_count: usize,
        relocated_count: usize,
    },
}

/// 单条指令在重定位前后的地址与目标映射
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelocationMapping {
    /// 原始指令在目标函数中的虚拟地址
    pub original_ip: u64,
    /// 重定位后指令在 Trampoline 中的虚拟地址
    pub relocated_ip: u64,
    /// 原始指令长度 (字节)
    pub original_len: usize,
    /// 重定位后指令长度 (字节，分支可能因扩充而变长)
    pub relocated_len: usize,
    /// 指令引用的目标物理地址 (RIP 内存数据地址或分支跳转目标地址)
    pub target_address: Option<u64>,
}

/// 重定位类型分类
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocationType {
    RipRelativeMemory,
    RelativeCall,
    RelativeJump,
    ConditionalBranch,
    LoopBranch,
    Other,
}

/// 单条重定位指令的审计与验证报告
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelocationReport {
    pub original_ip: u64,
    pub relocated_ip: u64,
    pub original_target: Option<u64>,
    pub relocated_target: Option<u64>,
    pub original_length: u8,
    pub relocated_length: u8,
    pub relocation_type: RelocationType,
    pub verified: bool,
}

/// 完成重定位的完整指令块结果
#[derive(Clone, Debug, PartialEq)]
pub struct RelocatedBlock {
    /// 原始前导指令起始地址
    pub original_ip: u64,
    /// 原始前导指令总长度
    pub original_len: usize,
    /// Trampoline 起始执行地址
    pub trampoline_ip: u64,
    /// 重定位后的机器码总长度
    pub relocated_len: usize,
    /// 重定位后生成的机器码字节序列
    pub relocated_bytes: Vec<u8>,
    /// 执行完跳板中重定位指令后，应返回的原函数后续未覆盖指令地址 (original_ip + original_len)
    pub return_address: u64,
    /// 每条指令的前后映射明细
    pub mappings: Vec<RelocationMapping>,
    /// 每条指令的审计报告
    pub reports: Vec<RelocationReport>,
}

/// 独立的指令重定位器
pub struct InstructionRelocator;

impl InstructionRelocator {
    /// 将解码好的 Preamble 指令序列重定位到 `trampoline_ip` 虚拟地址，
    /// 并对新生成的机器码进行闭环反向解码语义一致性校验。
    ///
    /// # 参数
    /// - `preamble`: 由 `InstructionDecoder` 完整解析出的前导指令集合
    /// - `trampoline_ip`: 目标跳板页面的起始物理虚拟地址
    pub fn relocate_preamble(
        preamble: &Preamble,
        trampoline_ip: u64,
    ) -> Result<RelocatedBlock, RelocationError> {
        if preamble.instructions.is_empty() {
            return Err(RelocationError::EmptyPreamble);
        }

        // 1. 预检位移范围：检查所有 RIP 相对寻址与分支目标在跳板处是否可能超出 +/- 2GB
        for decoded in &preamble.instructions {
            let instr = &decoded.inner;

            if decoded.is_ip_relative_memory {
                let target_data = instr.ip_rel_memory_address();
                let delta = (target_data as i64).saturating_sub(trampoline_ip as i64);
                if delta < i32::MIN as i64 || delta > i32::MAX as i64 {
                    return Err(RelocationError::DisplacementOutOfRange {
                        from: trampoline_ip,
                        to: target_data,
                        delta,
                    });
                }
            }

            if decoded.is_relative_branch() {
                let target_branch = instr.near_branch_target();
                let is_internal = target_branch >= preamble.base_ip
                    && target_branch < preamble.base_ip + preamble.total_len as u64;

                if !is_internal {
                    let delta = (target_branch as i64).saturating_sub(trampoline_ip as i64);
                    if delta < i32::MIN as i64 || delta > i32::MAX as i64 {
                        return Err(RelocationError::DisplacementOutOfRange {
                            from: trampoline_ip,
                            to: target_branch,
                            delta,
                        });
                    }
                }
            }
        }

        // 2. 提取待重定位指令集合
        let raw_instructions: Vec<iced_x86::Instruction> =
            preamble.instructions.iter().map(|d| d.inner).collect();

        // 3. 使用 iced_x86::BlockEncoder 在新地址重新编码
        let block = InstructionBlock::new(&raw_instructions, trampoline_ip);
        let encode_result = BlockEncoder::encode(
            64,
            block,
            BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS,
        )
        .map_err(|e| RelocationError::BlockEncoderError(format!("{e}")))?;

        let relocated_bytes = encode_result.code_buffer;
        let new_offsets = encode_result.new_instruction_offsets;

        // 4. 闭环双向语义验证：使用 Decoder 在 trampoline_ip 上重新反编译生成的机器码
        let mut re_decoder =
            Decoder::with_ip(64, &relocated_bytes, trampoline_ip, DecoderOptions::NONE);
        let mut re_decoded_instructions = Vec::new();
        let mut re_instr = iced_x86::Instruction::default();

        while re_decoder.can_decode() {
            re_decoder.decode_out(&mut re_instr);
            if re_instr.is_invalid() {
                return Err(RelocationError::BlockEncoderError(
                    "重新编码后的机器码包含无效指令".into(),
                ));
            }
            re_decoded_instructions.push(re_instr);
        }

        if new_offsets.len() != preamble.instructions.len() {
            return Err(RelocationError::InstructionCountMismatch {
                original_count: preamble.instructions.len(),
                relocated_count: new_offsets.len(),
            });
        }

        // 5. 基于 BlockEncoder 返回的 new_instruction_offsets 按 1:N 边界映射校验语义并生成审计报告
        let mut mappings = Vec::with_capacity(preamble.instructions.len());
        let mut reports = Vec::with_capacity(preamble.instructions.len());
        let mut cursor_off: usize = 0;

        for (i, orig) in preamble.instructions.iter().enumerate() {
            // 对于 BlockEncoder 以合成多条指令替代的原指令（如 loop/jrcxz 远跳扩展），
            // new_offsets[i] 为 u32::MAX，此时由上一条指令结束偏移继续顺序对齐。
            let start_off = if new_offsets[i] != u32::MAX {
                new_offsets[i] as usize
            } else {
                cursor_off
            };
            let relocated_ip = trampoline_ip + start_off as u64;
            let next_off = new_offsets
                .iter()
                .skip(i + 1)
                .copied()
                .find(|&o| o != u32::MAX)
                .map(|o| o as usize)
                .unwrap_or(relocated_bytes.len());
            let end_ip = trampoline_ip + next_off as u64;
            cursor_off = next_off;

            let slice: Vec<&iced_x86::Instruction> = re_decoded_instructions
                .iter()
                .filter(|ins| ins.ip() >= relocated_ip && ins.ip() < end_ip)
                .collect();
            if slice.is_empty() {
                return Err(RelocationError::InstructionCountMismatch {
                    original_count: preamble.instructions.len(),
                    relocated_count: re_decoded_instructions.len(),
                });
            }
            let relocated_span_len = next_off.saturating_sub(start_off);

            let mut target_addr = None;

            // 验证 RIP-relative 内存访问地址一致性
            if orig.is_ip_relative_memory {
                let orig_target = orig.inner.ip_rel_memory_address();
                let rel_mem_instr = slice
                    .iter()
                    .copied()
                    .find(|ins| ins.is_ip_rel_memory_operand())
                    .ok_or(RelocationError::SemanticMismatch {
                        original_ip: orig.ip,
                        relocated_ip,
                        expected_target: orig_target,
                        actual_target: 0,
                    })?;
                let relocated_target = rel_mem_instr.ip_rel_memory_address();

                if orig_target != relocated_target {
                    return Err(RelocationError::SemanticMismatch {
                        original_ip: orig.ip,
                        relocated_ip,
                        expected_target: orig_target,
                        actual_target: relocated_target,
                    });
                }
                target_addr = Some(orig_target);
            }

            // 验证相对分支目标地址一致性 (区分内部跳转与外部跳转，支持 1:N 展开如 loop/jrcxz -> jmp/jcc)
            let is_loop_or_jcxz = matches!(
                orig.inner.mnemonic(),
                iced_x86::Mnemonic::Loop
                    | iced_x86::Mnemonic::Loope
                    | iced_x86::Mnemonic::Loopne
                    | iced_x86::Mnemonic::Jcxz
                    | iced_x86::Mnemonic::Jecxz
                    | iced_x86::Mnemonic::Jrcxz
            );
            if orig.is_relative_branch() || is_loop_or_jcxz {
                let orig_branch = orig.inner.near_branch_target();
                let is_internal = orig_branch >= preamble.base_ip
                    && orig_branch < preamble.base_ip + preamble.total_len as u64;

                let expected_target = if is_internal {
                    if let Some(target_idx) = preamble
                        .instructions
                        .iter()
                        .position(|ins| ins.ip == orig_branch)
                    {
                        let target_off = new_offsets[target_idx];
                        if target_off != u32::MAX {
                            trampoline_ip + u64::from(target_off)
                        } else {
                            trampoline_ip + (orig_branch - preamble.base_ip)
                        }
                    } else {
                        trampoline_ip + (orig_branch - preamble.base_ip)
                    }
                } else {
                    orig_branch
                };

                let matching_branch = slice.iter().copied().rev().find(|ins| {
                    matches!(
                        ins.flow_control(),
                        iced_x86::FlowControl::ConditionalBranch
                            | iced_x86::FlowControl::UnconditionalBranch
                            | iced_x86::FlowControl::Call
                    ) && ins.near_branch_target() == expected_target
                });
                if matching_branch.is_none() {
                    let actual_target = slice
                        .iter()
                        .copied()
                        .rev()
                        .find(|ins| {
                            matches!(
                                ins.flow_control(),
                                iced_x86::FlowControl::ConditionalBranch
                                    | iced_x86::FlowControl::UnconditionalBranch
                                    | iced_x86::FlowControl::Call
                            )
                        })
                        .map(|ins| ins.near_branch_target())
                        .unwrap_or(0);
                    return Err(RelocationError::SemanticMismatch {
                        original_ip: orig.ip,
                        relocated_ip,
                        expected_target,
                        actual_target,
                    });
                }
                target_addr = Some(expected_target);
            }

            let rel_type = if orig.is_ip_relative_memory {
                RelocationType::RipRelativeMemory
            } else if orig.inner.is_call_near() {
                RelocationType::RelativeCall
            } else if orig.inner.is_jmp_near() || orig.inner.is_jmp_short() {
                RelocationType::RelativeJump
            } else if orig.inner.is_jcc_short() || orig.inner.is_jcc_near() {
                RelocationType::ConditionalBranch
            } else if orig.inner.is_loop() || is_loop_or_jcxz {
                RelocationType::LoopBranch
            } else {
                RelocationType::Other
            };

            let orig_target = if orig.is_ip_relative_memory {
                Some(orig.inner.ip_rel_memory_address())
            } else if orig.is_relative_branch() || is_loop_or_jcxz {
                Some(orig.inner.near_branch_target())
            } else {
                None
            };

            reports.push(RelocationReport {
                original_ip: orig.ip,
                relocated_ip,
                original_target: orig_target,
                relocated_target: target_addr,
                original_length: orig.len as u8,
                relocated_length: relocated_span_len as u8,
                relocation_type: rel_type,
                verified: true,
            });

            mappings.push(RelocationMapping {
                original_ip: orig.ip,
                relocated_ip,
                original_len: orig.len,
                relocated_len: relocated_span_len,
                target_address: target_addr,
            });
        }

        let return_address = preamble.base_ip + preamble.total_len as u64;

        Ok(RelocatedBlock {
            original_ip: preamble.base_ip,
            original_len: preamble.total_len,
            trampoline_ip,
            relocated_len: relocated_bytes.len(),
            relocated_bytes,
            return_address,
            mappings,
            reports,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detour::decoder::InstructionDecoder;

    #[test]
    fn test_relocate_linear_instructions_preserves_bytes() {
        // sub rsp, 28h (4 bytes: 48 83 EC 28)
        // mov [rsp+30h], rbx (5 bytes: 48 89 5C 24 30)
        let code = [0x48, 0x83, 0xEC, 0x28, 0x48, 0x89, 0x5C, 0x24, 0x30];
        let preamble = InstructionDecoder::decode_preamble(&code, 0x140001000, 5).unwrap();

        // 搬迁到距原函数 64KB 处的跳板
        let trampoline_ip = 0x140011000;
        let block = InstructionRelocator::relocate_preamble(&preamble, trampoline_ip).unwrap();

        assert_eq!(block.original_ip, 0x140001000);
        assert_eq!(block.original_len, 9);
        assert_eq!(block.trampoline_ip, trampoline_ip);
        assert_eq!(block.return_address, 0x140001000 + 9);
        // 普通寄存器和栈偏移指令，搬迁后机器码完全相同
        assert_eq!(block.relocated_bytes, code);
        assert_eq!(block.mappings.len(), 2);
    }

    #[test]
    fn test_relocate_rip_relative_memory_read() {
        // 原地址 0x140001000:
        // mov rax, [rip + 0x1234] (7 字节)
        // 目标数据物理地址为: 0x140001000 + 7 + 0x1234 = 0x140002237
        let code = [0x48, 0x8B, 0x05, 0x34, 0x12, 0x00, 0x00];
        let preamble = InstructionDecoder::decode_preamble(&code, 0x140001000, 5).unwrap();

        let orig_data_target = 0x140001000 + 7 + 0x1234;
        assert_eq!(
            preamble.instructions[0].inner.ip_rel_memory_address(),
            orig_data_target
        );

        // 搬迁至相距 0x50000 处的跳板地址 0x140051000
        let trampoline_ip = 0x140051000;
        let block = InstructionRelocator::relocate_preamble(&preamble, trampoline_ip).unwrap();

        // 机器码应该改变了 (disp32 发生变化)
        assert_ne!(block.relocated_bytes, code);

        // 反编译新机器码并验证其物理寻址目标仍然精确为 0x140002237
        let mut decoder = Decoder::with_ip(
            64,
            &block.relocated_bytes,
            trampoline_ip,
            DecoderOptions::NONE,
        );
        let mut new_instr = iced_x86::Instruction::default();
        decoder.decode_out(&mut new_instr);

        assert_eq!(new_instr.ip_rel_memory_address(), orig_data_target);
        assert_eq!(block.mappings[0].target_address, Some(orig_data_target));
    }

    #[test]
    fn test_relocate_rip_relative_memory_write() {
        // 原地址 0x140002000:
        // mov [rip + 0x800], ebx (6 字节: 89 1D 00 08 00 00)
        // 目标数据物理地址: 0x140002000 + 6 + 0x800 = 0x140002806
        let code = [0x89, 0x1D, 0x00, 0x08, 0x00, 0x00];
        let preamble = InstructionDecoder::decode_preamble(&code, 0x140002000, 5).unwrap();
        let expected_data = 0x140002000 + 6 + 0x800;

        let trampoline_ip = 0x140040000;
        let block = InstructionRelocator::relocate_preamble(&preamble, trampoline_ip).unwrap();

        let mut decoder = Decoder::with_ip(
            64,
            &block.relocated_bytes,
            trampoline_ip,
            DecoderOptions::NONE,
        );
        let mut new_instr = iced_x86::Instruction::default();
        decoder.decode_out(&mut new_instr);

        assert_eq!(new_instr.ip_rel_memory_address(), expected_data);
    }

    #[test]
    fn test_relocate_relative_call_and_jmp() {
        // 原地址 0x140001000:
        // call 0x140005000 (5 字节: E8 FB 3F 00 00 -> 0x140001000 + 5 + 0x3FFB = 0x140005000)
        let code = [0xE8, 0xFB, 0x3F, 0x00, 0x00];
        let preamble = InstructionDecoder::decode_preamble(&code, 0x140001000, 5).unwrap();
        assert_eq!(
            preamble.instructions[0].inner.near_branch_target(),
            0x140005000
        );

        // 搬迁到 0x140030000 处的跳板
        let trampoline_ip = 0x140030000;
        let block = InstructionRelocator::relocate_preamble(&preamble, trampoline_ip).unwrap();

        let mut decoder = Decoder::with_ip(
            64,
            &block.relocated_bytes,
            trampoline_ip,
            DecoderOptions::NONE,
        );
        let mut new_instr = iced_x86::Instruction::default();
        decoder.decode_out(&mut new_instr);

        // 验证重定位后的 CALL 依然跳往 0x140005000
        assert_eq!(new_instr.near_branch_target(), 0x140005000);
        assert_eq!(block.mappings[0].target_address, Some(0x140005000));
    }

    #[test]
    fn test_relocate_short_conditional_branch_expansion() {
        // 原地址 0x140001000:
        // test eax, eax (2 字节: 85 C0)
        // jz short +0x40 (2 字节: 74 40 -> 目标 0x140001004 + 0x40 = 0x140001044)
        // nop (1 字节: 90) -> 总共 5 字节
        let code = [0x85, 0xC0, 0x74, 0x40, 0x90];
        let preamble = InstructionDecoder::decode_preamble(&code, 0x140001000, 5).unwrap();
        let expected_jz_target = 0x140001044;

        // 搬迁到相距很远的跳板 0x140080000 (距离 > 128 字节，短跳转 74 rel8 必须自动扩充为近条件跳转 0F 84 rel32)
        let trampoline_ip = 0x140080000;
        let block = InstructionRelocator::relocate_preamble(&preamble, trampoline_ip).unwrap();

        // 验证重新解码
        let mut decoder = Decoder::with_ip(
            64,
            &block.relocated_bytes,
            trampoline_ip,
            DecoderOptions::NONE,
        );
        let mut instr1 = iced_x86::Instruction::default();
        let mut instr2 = iced_x86::Instruction::default();
        let mut instr3 = iced_x86::Instruction::default();

        decoder.decode_out(&mut instr1); // test eax, eax
        decoder.decode_out(&mut instr2); // jz rel32 (扩充后的条件跳转)
        decoder.decode_out(&mut instr3); // nop

        assert_eq!(instr2.near_branch_target(), expected_jz_target);
        // 短跳转已自动升级为近跳转 (2 字节变 6 字节)
        assert_eq!(instr2.len(), 6);
    }

    #[test]
    fn test_relocate_near_conditional_branch() {
        // 原地址 0x140001000:
        // near jz (6 字节: 0F 84 00 10 00 00 -> 0x140001000 + 6 + 0x1000 = 0x140002006)
        let code = [0x0F, 0x84, 0x00, 0x10, 0x00, 0x00];
        let preamble = InstructionDecoder::decode_preamble(&code, 0x140001000, 5).unwrap();
        let expected_target = 0x140002006;
        assert_eq!(
            preamble.instructions[0].inner.near_branch_target(),
            expected_target
        );

        // 搬迁到 0x140060000
        let trampoline_ip = 0x140060000;
        let block = InstructionRelocator::relocate_preamble(&preamble, trampoline_ip).unwrap();

        let mut decoder = Decoder::with_ip(
            64,
            &block.relocated_bytes,
            trampoline_ip,
            DecoderOptions::NONE,
        );
        let mut instr = iced_x86::Instruction::default();
        decoder.decode_out(&mut instr);

        assert_eq!(instr.near_branch_target(), expected_target);
        assert_eq!(block.mappings[0].target_address, Some(expected_target));
    }

    #[test]
    fn test_relocate_internal_branch_target_within_block() {
        // 内部跳转目标：跳转目标位于被搬迁指令块内部
        // 原地址 0x140001000:
        // 0x140001000: test eax, eax  (2 字节: 85 C0)
        // 0x140001002: jz short +2    (2 字节: 74 02 -> 目标 0x140001004 + 2 = 0x140001006)
        // 0x140001004: inc eax        (2 字节: FF C0)
        // 0x140001006: nop            (1 字节: 90) -> 总共 7 字节
        let code = [0x85, 0xC0, 0x74, 0x02, 0xFF, 0xC0, 0x90];
        let preamble = InstructionDecoder::decode_preamble(&code, 0x140001000, 7).unwrap();
        assert_eq!(preamble.instructions.len(), 4);

        // 搬迁到 0x140090000
        let trampoline_ip = 0x140090000;
        let block = InstructionRelocator::relocate_preamble(&preamble, trampoline_ip).unwrap();

        let mut decoder = Decoder::with_ip(
            64,
            &block.relocated_bytes,
            trampoline_ip,
            DecoderOptions::NONE,
        );
        let mut instr1 = iced_x86::Instruction::default();
        let mut instr2 = iced_x86::Instruction::default();
        decoder.decode_out(&mut instr1); // test eax, eax
        decoder.decode_out(&mut instr2); // jz

        // 内部跳转目标必须随同指令块平移至跳板内的对应指令 (0x140090006)
        // 验证 BlockEncoder 正确识别了指令块内部跳转
        let internal_relocated_target = trampoline_ip + 6;
        assert_eq!(instr2.near_branch_target(), internal_relocated_target);
    }

    #[test]
    fn test_relocate_external_jmp_target() {
        // 原地址 0x140001000:
        // jmp near 0x140008000 (5 字节: E9 FB 6F 00 00 -> 0x140001000 + 5 + 0x6FFB = 0x140008000)
        let code = [0xE9, 0xFB, 0x6F, 0x00, 0x00];
        let preamble = InstructionDecoder::decode_preamble(&code, 0x140001000, 5).unwrap();
        let expected_jmp_target = 0x140008000;

        let trampoline_ip = 0x140050000;
        let block = InstructionRelocator::relocate_preamble(&preamble, trampoline_ip).unwrap();

        let mut decoder = Decoder::with_ip(
            64,
            &block.relocated_bytes,
            trampoline_ip,
            DecoderOptions::NONE,
        );
        let mut instr = iced_x86::Instruction::default();
        decoder.decode_out(&mut instr);

        assert_eq!(instr.near_branch_target(), expected_jmp_target);
        assert_eq!(block.mappings[0].target_address, Some(expected_jmp_target));
    }

    #[test]
    fn test_relocate_displacement_out_of_range_fails_closed() {
        // 原地址 0x140001000:
        // mov rax, [rip + 0x1000] (目标数据在 0x140002007)
        let code = [0x48, 0x8B, 0x05, 0x00, 0x10, 0x00, 0x00];
        let preamble = InstructionDecoder::decode_preamble(&code, 0x140001000, 5).unwrap();

        // 故意指定一个相距超过 2GB 的跳板地址 (例如 0x7FFF_0000_0000)
        let trampoline_ip = 0x7FFF_0000_0000;
        let err = InstructionRelocator::relocate_preamble(&preamble, trampoline_ip)
            .expect_err("should reject relocation when distance > 2GB");

        match err {
            RelocationError::DisplacementOutOfRange { from, to, delta } => {
                assert_eq!(from, trampoline_ip);
                assert_eq!(to, 0x140001000 + 7 + 0x1000);
                assert!(delta.abs() > i32::MAX as i64);
            }
            other => panic!("expected DisplacementOutOfRange, got {other:?}"),
        }
    }

    #[test]
    fn test_relocate_one_to_many_loop_expansion_preserves_following_rip_mapping() {
        // 0x140001000: loop +0x10 (E2 10 -> 2B, 目标 0x140001012, 搬迁远端时 BlockEncoder 会做 1:N 扩展)
        // 0x140001002: mov eax, [rip + 0x20] (8B 05 20 00 00 00 -> 6B, 目标 0x140001028)
        let code = [0xE2, 0x10, 0x8B, 0x05, 0x20, 0x00, 0x00, 0x00];
        let preamble = InstructionDecoder::decode_exact_block(&code, 0x140001000, 5).unwrap();
        let expected_rip_data_addr = 0x140001008 + 0x20;

        let trampoline_ip = 0x140080000;
        let block = InstructionRelocator::relocate_preamble(&preamble, trampoline_ip).unwrap();

        assert_eq!(block.mappings.len(), 2);
        assert!(
            block.mappings[0].relocated_len > 2,
            "loop short should expand into multi-instruction sequence"
        );
        // 紧随其后的 RIP 相对寻址指令必须仍能准确解码到原始数据地址
        let second_offset = (block.mappings[1].relocated_ip - trampoline_ip) as usize;
        let mut decoder = Decoder::with_ip(
            64,
            &block.relocated_bytes[second_offset..],
            block.mappings[1].relocated_ip,
            DecoderOptions::NONE,
        );
        let instr2 = decoder.decode();
        assert!(!instr2.is_invalid());
        assert_eq!(instr2.ip_rel_memory_address(), expected_rip_data_addr);
    }
}

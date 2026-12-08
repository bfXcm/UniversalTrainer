//! 基于 iced-x86 的 x86_64 指令解码与完整边界识别器。
//!
//! 在实施 Inline Hook 时，严禁直接按固定字节截断指令。
//! 本模块负责从目标函数起始地址开始逐条完整解码，直到收集的指令总字节数
//! 大于或等于所需的跳转补丁长度（如 5 字节 `0xE9 rel32` 或 14 字节绝对跳转），
//! 并记录每条指令的操作数、RIP 相对寻址与控制流特征。

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction};
use thiserror::Error;

/// 指令解码错误类型
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DecodeError {
    #[error("数据不足：需要至少 {needed} 字节以满足补丁边界，实际仅解码出 {actual} 字节")]
    InsufficientBytes { needed: usize, actual: usize },

    #[error("在地址 0x{ip:X} (相对偏移 +0x{offset:X}) 处解析到无效或未定义的 x86_64 指令")]
    InvalidInstruction { ip: u64, offset: usize },

    #[error("前导指令过多：单次解码超出上限 {max} 条指令，可能存在非代码段或循环混淆")]
    TooManyInstructions { max: usize },
}

/// 单条完整解码指令的元数据
#[derive(Clone, Debug, PartialEq)]
pub struct DecodedInstruction {
    /// 指令的原始虚拟地址 (IP)
    pub ip: u64,
    /// 指令长度 (1..=15 字节)
    pub len: usize,
    /// 指令对应的原始机器码切片
    pub bytes: Vec<u8>,
    /// 是否包含 RIP 相对内存寻址操作数 (如 `[rip + disp32]`)
    pub is_ip_relative_memory: bool,
    /// 控制流特征 (顺序执行、调用、无条件跳转、条件跳转等)
    pub flow_control: FlowControl,
    /// 底层 iced-x86 指令实例 (供后续 BlockEncoder 重定位消费)
    pub inner: Instruction,
}

impl DecodedInstruction {
    /// 判断该指令是否属于分支或控制流改变指令 (CALL / JMP / Jcc / RET 等)
    pub fn is_branch(&self) -> bool {
        !matches!(self.flow_control, FlowControl::Next)
    }

    /// 判断是否为短跳转或近距离相对跳转
    pub fn is_relative_branch(&self) -> bool {
        matches!(
            self.flow_control,
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch | FlowControl::Call
        )
    }
}

/// 满足跳转补丁所需的一组完整前导指令集合 (Preamble)
#[derive(Clone, Debug, PartialEq)]
pub struct Preamble {
    /// 目标起始虚拟地址
    pub base_ip: u64,
    /// 完整收集的指令序列 (边界完全对齐)
    pub instructions: Vec<DecodedInstruction>,
    /// 收集指令的总字节数 (必定 >= min_patch_len)
    pub total_len: usize,
    /// 对应原始机器码字节切片
    pub original_bytes: Vec<u8>,
    /// 是否包含任何 RIP 相对内存访问操作数
    pub has_ip_relative_memory: bool,
    /// 是否包含任何分支控制流指令
    pub has_branch_instructions: bool,
}

/// 独立的指令解码器
pub struct InstructionDecoder;

impl InstructionDecoder {
    /// 最大允许解码的前导指令上限 (防止恶意畸形数据导致无限循环)
    pub const MAX_INSTRUCTIONS_LIMIT: usize = 32;

    /// 从给定的机器码切片中，从 `base_ip` 起始解码指令，
    /// 直到收集的完整指令总长度达到或超过 `min_patch_len`。
    ///
    /// # 参数
    /// - `code`: 目标函数开头的内存字节缓冲区
    /// - `base_ip`: 目标函数在目标进程内的实际物理虚拟地址
    /// - `min_patch_len`: 所需的最少补丁字节数 (如 `0xE9 rel32` 对应 5 字节)
    pub fn decode_preamble(
        code: &[u8],
        base_ip: u64,
        min_patch_len: usize,
    ) -> Result<Preamble, DecodeError> {
        Self::decode_internal(code, base_ip, min_patch_len, true)
    }

    /// 解码 `code` 中的全部指令，要求总长度达到 `min_patch_len` 且末尾严格对齐到完整指令边界。
    ///
    /// 若 `code` 末尾存在被截断的不完整指令，返回 `InsufficientBytes`。
    pub fn decode_exact_block(
        code: &[u8],
        base_ip: u64,
        min_patch_len: usize,
    ) -> Result<Preamble, DecodeError> {
        Self::decode_internal(code, base_ip, min_patch_len, false)
    }

    fn decode_internal(
        code: &[u8],
        base_ip: u64,
        min_patch_len: usize,
        stop_at_min_len: bool,
    ) -> Result<Preamble, DecodeError> {
        if code.is_empty() || min_patch_len == 0 {
            return Err(DecodeError::InsufficientBytes {
                needed: min_patch_len,
                actual: 0,
            });
        }

        let mut decoder = Decoder::with_ip(64, code, base_ip, DecoderOptions::NONE);
        let mut collected: Vec<DecodedInstruction> = Vec::new();
        let mut total_len: usize = 0;
        let mut has_ip_rel_mem = false;
        let mut has_branch = false;

        let mut instr = Instruction::default();

        while decoder.can_decode() {
            let offset_before = decoder.position();
            let ip_before = decoder.ip();

            decoder.decode_out(&mut instr);

            if instr.is_invalid() {
                if !stop_at_min_len && decoder.position() == code.len() {
                    return Err(DecodeError::InsufficientBytes {
                        needed: code.len() + 1,
                        actual: total_len,
                    });
                }
                return Err(DecodeError::InvalidInstruction {
                    ip: ip_before,
                    offset: offset_before,
                });
            }

            let instr_len = instr.len();
            let is_ip_rel = instr.is_ip_rel_memory_operand();
            let flow = instr.flow_control();

            if is_ip_rel {
                has_ip_rel_mem = true;
            }
            if !matches!(flow, FlowControl::Next) {
                has_branch = true;
            }

            let instr_bytes = code[offset_before..offset_before + instr_len].to_vec();

            collected.push(DecodedInstruction {
                ip: ip_before,
                len: instr_len,
                bytes: instr_bytes,
                is_ip_relative_memory: is_ip_rel,
                flow_control: flow,
                inner: instr,
            });

            total_len += instr_len;

            if stop_at_min_len && total_len >= min_patch_len {
                break;
            }

            if collected.len() >= Self::MAX_INSTRUCTIONS_LIMIT {
                return Err(DecodeError::TooManyInstructions {
                    max: Self::MAX_INSTRUCTIONS_LIMIT,
                });
            }
        }

        if total_len < min_patch_len {
            return Err(DecodeError::InsufficientBytes {
                needed: min_patch_len,
                actual: total_len,
            });
        }

        if !stop_at_min_len && total_len != code.len() {
            return Err(DecodeError::InsufficientBytes {
                needed: code.len(),
                actual: total_len,
            });
        }

        let original_bytes = code[..total_len].to_vec();

        Ok(Preamble {
            base_ip,
            instructions: collected,
            total_len,
            original_bytes,
            has_ip_relative_memory: has_ip_rel_mem,
            has_branch_instructions: has_branch,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_exact_nops_boundary() {
        // 5 个连续 NOP (0x90): 每个 1 字节，正好凑齐 5 字节
        let code = [0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90];
        let preamble = InstructionDecoder::decode_preamble(&code, 0x140001000, 5)
            .expect("should decode 5 nops exactly");

        assert_eq!(preamble.instructions.len(), 5);
        assert_eq!(preamble.total_len, 5);
        assert_eq!(preamble.original_bytes, vec![0x90; 5]);
        assert!(!preamble.has_ip_relative_memory);
        assert!(!preamble.has_branch_instructions);
    }

    #[test]
    fn test_decode_variable_length_instruction_preserves_boundary() {
        // sub rsp, 0x28 (4 字节: 48 83 EC 28)
        // mov [rsp+0x30], rbx (5 字节: 48 89 5C 24 30)
        // 要求 5 字节，不能截断第 2 条指令，必须完整收集 4 + 5 = 9 字节！
        let code = [
            0x48, 0x83, 0xEC, 0x28, // sub rsp, 28h (4 bytes)
            0x48, 0x89, 0x5C, 0x24, 0x30, // mov [rsp+30h], rbx (5 bytes)
            0x90, 0x90, // 额外跟随的 NOP
        ];

        let preamble = InstructionDecoder::decode_preamble(&code, 0x140001000, 5)
            .expect("should decode both instructions to preserve boundary");

        assert_eq!(preamble.instructions.len(), 2);
        assert_eq!(preamble.total_len, 9); // 4 + 5 = 9 字节，严格保持完整指令边界
        assert_eq!(preamble.instructions[0].len, 4);
        assert_eq!(preamble.instructions[1].len, 5);
        assert_eq!(preamble.instructions[0].ip, 0x140001000);
        assert_eq!(preamble.instructions[1].ip, 0x140001004);
        assert_eq!(preamble.original_bytes.len(), 9);
    }

    #[test]
    fn test_detect_ip_relative_memory_operand() {
        // mov rax, [rip + 0x1234] (7 字节: 48 8B 05 34 12 00 00)
        let code = [0x48, 0x8B, 0x05, 0x34, 0x12, 0x00, 0x00];
        let preamble = InstructionDecoder::decode_preamble(&code, 0x140002000, 5)
            .expect("should decode rip-relative mov");

        assert_eq!(preamble.instructions.len(), 1);
        assert_eq!(preamble.total_len, 7);
        assert!(preamble.has_ip_relative_memory);
        assert!(preamble.instructions[0].is_ip_relative_memory);
        assert!(!preamble.has_branch_instructions);
    }

    #[test]
    fn test_detect_relative_branch_call_and_jmp() {
        // call rel32 (5 字节: E8 20 00 00 00)
        let code = [0xE8, 0x20, 0x00, 0x00, 0x00];
        let preamble =
            InstructionDecoder::decode_preamble(&code, 0x140003000, 5).expect("should decode call");

        assert_eq!(preamble.instructions.len(), 1);
        assert_eq!(preamble.total_len, 5);
        assert!(preamble.has_branch_instructions);
        assert!(preamble.instructions[0].is_branch());
        assert!(preamble.instructions[0].is_relative_branch());
    }

    #[test]
    fn test_insufficient_bytes_error() {
        // 仅提供 3 字节，要求 5 字节
        let code = [0x90, 0x90, 0x90];
        let err = InstructionDecoder::decode_preamble(&code, 0x140001000, 5)
            .expect_err("should fail with InsufficientBytes");

        assert_eq!(
            err,
            DecodeError::InsufficientBytes {
                needed: 5,
                actual: 3,
            }
        );
    }

    #[test]
    fn test_invalid_instruction_error() {
        // 0xFF 0xFF 在 x86_64 模式下属于无效前缀/指令组合
        let code = [0xFF, 0xFF, 0x00, 0x00, 0x00];
        let err = InstructionDecoder::decode_preamble(&code, 0x140001000, 5)
            .expect_err("should fail with InvalidInstruction");

        match err {
            DecodeError::InvalidInstruction { ip, offset } => {
                assert_eq!(ip, 0x140001000);
                assert_eq!(offset, 0);
            }
            other => panic!("expected InvalidInstruction, got {other:?}"),
        }
    }
}

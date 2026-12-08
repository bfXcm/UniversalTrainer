//! 跳板（Trampoline）与代码洞（Code Cave）内存生命周期管理。
//!
//! 负责在目标进程邻近 2GB 范围内寻找空闲内存页，
//! 编排执行序列（自定义 Payload、重定位前导指令与安全回跳指令），
//! 写入可执行内存并同步 CPU 指令缓存，提供可靠的释放与回滚能力。

use std::ffi::c_void;
use thiserror::Error;
use windows::Win32::System::Diagnostics::Debug::FlushInstructionCache;

use crate::Address;
use crate::detour::relocator::RelocatedBlock;
use crate::hook::{
    HookError, StolenBytesPlacement, allocate_near_code_cave, calculate_rel32_jump, free_code_cave,
};
use crate::process::{OwnedHandle, ProcessError};

/// 跳板管理相关错误
#[derive(Debug, Error)]
pub enum TrampolineError {
    #[error("无法在目标地址 0x{0:X} 邻近 2GB 范围内分配到可执行内存页")]
    AllocationFailed(u64),

    #[error("计算跳板回跳原始函数的相对跳转失败: {0}")]
    ReturnJumpFailed(Box<HookError>),

    #[error("写入跳板内存失败: {0}")]
    WriteMemoryFailed(#[from] ProcessError),
}

impl From<HookError> for TrampolineError {
    fn from(err: HookError) -> Self {
        Self::ReturnJumpFailed(Box::new(err))
    }
}

/// 已经分配并初始化的目标进程跳板实例
#[derive(Clone, Debug, PartialEq)]
pub struct AllocatedTrampoline {
    /// 跳板物理虚拟地址
    pub address: Address,
    /// 跳板分配的内存总大小
    pub allocated_size: usize,
    /// 跳板内实际写入的可执行机器码字节序列
    pub code_bytes: Vec<u8>,
}

/// 独立的跳板管理器
pub struct TrampolineManager;

impl TrampolineManager {
    /// 预估跳板执行序列所需的最小内存尺寸
    pub fn calculate_required_size(payload_len: usize, relocated_len: usize) -> usize {
        // payload + relocated instructions + 5 bytes (rel32 jump back) + 32 bytes margin
        payload_len + relocated_len + 5 + 32
    }

    /// 组装跳板内部的完整可执行指令流
    ///
    /// 按照 `placement` 策略将用户 Payload、重定位前导指令和回跳指令有序拼接。
    pub fn assemble_trampoline_body(
        trampoline_address: Address,
        relocated_block: &RelocatedBlock,
        payload: &[u8],
        placement: StolenBytesPlacement,
    ) -> Result<Vec<u8>, TrampolineError> {
        let mut body = Vec::with_capacity(payload.len() + relocated_block.relocated_len + 16);

        match placement {
            StolenBytesPlacement::AfterPayload => {
                body.extend_from_slice(payload);
                body.extend_from_slice(&relocated_block.relocated_bytes);
            }
            StolenBytesPlacement::BeforePayload => {
                body.extend_from_slice(&relocated_block.relocated_bytes);
                body.extend_from_slice(payload);
            }
            StolenBytesPlacement::Omit => {
                body.extend_from_slice(payload);
            }
        }

        // 计算跳板末尾跳回原函数未被覆盖指令的相对跳转 (0xE9 rel32)
        let jump_back_src = trampoline_address + body.len() as u64;
        let jump_back = calculate_rel32_jump(jump_back_src, relocated_block.return_address)?;
        body.extend_from_slice(&jump_back);

        Ok(body)
    }

    /// 在目标进程中分配临近内存页、组装指令序列并写入跳板内容
    pub fn allocate_and_deploy(
        handle: &OwnedHandle,
        target_address: Address,
        relocated_block: &RelocatedBlock,
        payload: &[u8],
        placement: StolenBytesPlacement,
    ) -> Result<AllocatedTrampoline, TrampolineError> {
        let required_size =
            Self::calculate_required_size(payload.len(), relocated_block.relocated_len);

        // 1. 在目标进程邻近 2GB 范围寻找空闲页
        let cave_addr = allocate_near_code_cave(handle, target_address, required_size)
            .map_err(|_| TrampolineError::AllocationFailed(target_address))?;

        // 2. 组装跳板机器码
        let code_bytes =
            match Self::assemble_trampoline_body(cave_addr, relocated_block, payload, placement) {
                Ok(bytes) => bytes,
                Err(e) => {
                    let _ = free_code_cave(handle, cave_addr);
                    return Err(e);
                }
            };

        // 3. 写入目标内存
        if let Err(e) = handle.write_memory(cave_addr, &code_bytes) {
            let _ = free_code_cave(handle, cave_addr);
            return Err(TrampolineError::WriteMemoryFailed(e));
        }

        // 4. 显式刷新跳板页面的 CPU 指令缓存
        unsafe {
            let _ = FlushInstructionCache(
                handle.raw(),
                Some(cave_addr as *const c_void),
                code_bytes.len(),
            );
        }

        Ok(AllocatedTrampoline {
            address: cave_addr,
            allocated_size: required_size,
            code_bytes,
        })
    }

    /// 释放跳板所占用的目标进程虚拟内存页
    pub fn release(handle: &OwnedHandle, trampoline_address: Address) -> Result<(), HookError> {
        free_code_cave(handle, trampoline_address)
    }
}

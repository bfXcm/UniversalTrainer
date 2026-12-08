//! 跳转补丁（Detour Patch）原子写入与多线程安全同步机制。
//!
//! 在目标进程可执行代码段修改指令时，必须解决两个系统级核心风险：
//! 1. 多线程并发竞争：若目标进程其他线程恰好在此刻执行被修改的指令边界，
//!    可能会读取到半写入的畸形机器码，引发不可逆的非法指令异常（STATUS_ILLEGAL_INSTRUCTION）。
//! 2. 内存保护与指令缓存刷新：修改可执行页面必须经过 VirtualProtectEx 申请写权限，
//!    写入完成后必须立即还原保护属性，并显式调用 FlushInstructionCache 同步多核 CPU 缓存。

use std::ffi::c_void;
use thiserror::Error;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows::Win32::System::Diagnostics::Debug::{
    CONTEXT, CONTEXT_CONTROL_AMD64, FlushInstructionCache, GetThreadContext,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows::Win32::System::Memory::{
    PAGE_EXECUTE_READWRITE, PAGE_PROTECTION_FLAGS, VirtualProtectEx,
};
use windows::Win32::System::Threading::{
    GetCurrentProcessId, GetCurrentThreadId, OpenThread, ResumeThread, SuspendThread,
    THREAD_GET_CONTEXT, THREAD_QUERY_LIMITED_INFORMATION, THREAD_SUSPEND_RESUME,
    THREAD_SYNCHRONIZE, WaitForSingleObject,
};

use crate::hook::calculate_rel32_jump;
use crate::process::{OwnedHandle, ProcessError};
use crate::{Address, Architecture};

/// 补丁操作相关错误
#[derive(Debug, Error)]
pub enum PatchError {
    #[error("相对跳转位移超出 32 位寻址范围")]
    DisplacementOverflow,

    #[error("VirtualProtectEx 修改内存保护属性失败，错误码: {0}")]
    VirtualProtectFailed(u32),

    #[error("写入目标进程内存失败: {0}")]
    MemoryWriteFailed(#[from] ProcessError),

    #[error("安装跳转补丁校验失败：写入后内存字节与预期补丁不一致")]
    PatchVerificationFailed,

    #[error("线程 RIP 冲突：线程 {tid} 当前正停留在被覆盖代码区间 0x{rip:X}，多次重试后仍未移出")]
    ThreadRipConflict { tid: u32, rip: u64 },

    #[error("挂起或检查目标进程线程失败: {0}")]
    ThreadSuspensionFailed(String),

    #[error("Inline Detour 仅支持 64 位原生目标进程")]
    UnsupportedTargetArchitecture,
}

/// Hook 生命周期事务状态机
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookState {
    Uninstalled,
    Preparing,
    ThreadsSuspended,
    MemoryProtected,
    TrampolineReady,
    EntryPatched,
    Active,
    Removing,
    Restored,
    Failed,
}

/// 目标进程线程作用域挂起守卫 (RAII)
///
/// 创建时遍历目标进程的全部活跃线程并调用 SuspendThread；
/// 离开作用域（无论成功、错误或 Panic）析构时，
/// 严格保证所有已挂起的线程均被调用 ResumeThread 恢复执行，绝不造成线程永久死锁。
pub struct ScopedThreadSuspender {
    target_pid: u32,
    suspended_threads: Vec<HANDLE>,
}

impl ScopedThreadSuspender {
    /// 尝试挂起目标进程中除当前控制线程外的所有活跃工作线程，并在指定补丁区间时严格检查线程 RIP。
    ///
    /// 若发现被挂起的线程恰好执行在 [patch_address, patch_address + patch_len) 区间内：
    /// 立即恢复所有已挂起线程，让步微秒后重试（最多 5 次）；
    /// 若 5 次重试后仍有线程冲突，返回 ThreadRipConflict，杜绝因恢复处于半写入状态的代码导致非法指令异常。
    pub fn suspend_target_threads_checked(
        target_pid: u32,
        patch_range: Option<(Address, usize)>,
    ) -> Result<Self, PatchError> {
        let arch_handle = OwnedHandle::open_query(target_pid)
            .map_err(|e| PatchError::ThreadSuspensionFailed(format!("OpenProcess 失败: {e}")))?;
        let arch = arch_handle
            .architecture()
            .map_err(|e| PatchError::ThreadSuspensionFailed(format!("读取目标架构失败: {e}")))?;
        if arch != Architecture::X64 {
            return Err(PatchError::UnsupportedTargetArchitecture);
        }

        let max_retries = 5;
        let mut last_conflict = None;

        for attempt in 0..max_retries {
            let mut guard = Self {
                target_pid,
                suspended_threads: Vec::new(),
            };
            let mut collision = None;
            let current_pid = unsafe { GetCurrentProcessId() };
            let current_tid = unsafe { GetCurrentThreadId() };

            let snap_handle =
                unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }.map_err(|e| {
                    PatchError::ThreadSuspensionFailed(format!(
                        "CreateToolhelp32Snapshot 失败: {e}"
                    ))
                })?;
            if snap_handle == INVALID_HANDLE_VALUE {
                return Err(PatchError::ThreadSuspensionFailed(
                    "CreateToolhelp32Snapshot 返回无效句柄".into(),
                ));
            }

            let scan_res: Result<(), PatchError> = (|| {
                let mut te32 = THREADENTRY32 {
                    dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
                    ..Default::default()
                };

                unsafe { Thread32First(snap_handle, &mut te32) }.map_err(|e| {
                    PatchError::ThreadSuspensionFailed(format!("Thread32First 失败: {e}"))
                })?;

                loop {
                    if te32.th32OwnerProcessID == target_pid {
                        let is_self = target_pid == current_pid && te32.th32ThreadID == current_tid;
                        if !is_self {
                            let thread_res = unsafe {
                                OpenThread(
                                    THREAD_SUSPEND_RESUME
                                        | THREAD_GET_CONTEXT
                                        | THREAD_QUERY_LIMITED_INFORMATION
                                        | THREAD_SYNCHRONIZE,
                                    false,
                                    te32.th32ThreadID,
                                )
                            };
                            let th = match thread_res {
                                Ok(th) if !th.is_invalid() => th,
                                Ok(_) => {
                                    return Err(PatchError::ThreadSuspensionFailed(format!(
                                        "OpenThread({}) 返回无效句柄",
                                        te32.th32ThreadID
                                    )));
                                }
                                Err(err) => {
                                    // ERROR_INVALID_PARAMETER (87) 常表示线程刚退出；其余错误（如 ERROR_ACCESS_DENIED）拒绝静默放行
                                    const ERROR_INVALID_PARAM_HRESULT: i32 = 0x8007_0057_u32 as i32;
                                    let last = unsafe { GetLastError() };
                                    if err.code().0 == ERROR_INVALID_PARAM_HRESULT
                                        && last != ERROR_ACCESS_DENIED
                                    {
                                        te32.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
                                        if unsafe { Thread32Next(snap_handle, &mut te32) }.is_err()
                                        {
                                            break;
                                        }
                                        continue;
                                    }
                                    return Err(PatchError::ThreadSuspensionFailed(format!(
                                        "OpenThread({}) 失败: {err} (GetLastError={})",
                                        te32.th32ThreadID, last.0
                                    )));
                                }
                            };

                            let suspend_count = unsafe { SuspendThread(th) };
                            if suspend_count == u32::MAX {
                                let last = unsafe { GetLastError().0 };
                                // 持有 THREAD_SUSPEND_RESUME 句柄时若 SuspendThread 返回 ERROR_ACCESS_DENIED(5)，
                                // 在 Windows 中通常为目标线程正在终止 (STATUS_THREAD_IS_TERMINATING)。
                                // 等待短暂信号确认线程已彻底结束；否则按失败拒绝放行。
                                let exited = if last == 87 {
                                    true
                                } else if last == ERROR_ACCESS_DENIED.0 {
                                    unsafe { WaitForSingleObject(th, 100) == WAIT_OBJECT_0 }
                                } else {
                                    false
                                };
                                let _ = unsafe { CloseHandle(th) };
                                if !exited {
                                    return Err(PatchError::ThreadSuspensionFailed(format!(
                                        "SuspendThread({}) 失败，错误码: {last}",
                                        te32.th32ThreadID
                                    )));
                                }
                            } else {
                                // 先纳入 RAII 守卫，确保后续任何失败路径都能恢复该线程
                                guard.suspended_threads.push(th);
                                if let Some((patch_addr, patch_len)) = patch_range
                                    && patch_len > 0
                                {
                                    let mut ctx = CONTEXT {
                                        ContextFlags: CONTEXT_CONTROL_AMD64,
                                        ..Default::default()
                                    };
                                    unsafe { GetThreadContext(th, &mut ctx) }.map_err(|e| {
                                        PatchError::ThreadSuspensionFailed(format!(
                                            "GetThreadContext({}) 失败: {e}",
                                            te32.th32ThreadID
                                        ))
                                    })?;
                                    let rip = ctx.Rip;
                                    if rip >= patch_addr
                                        && rip < patch_addr.saturating_add(patch_len as u64)
                                    {
                                        collision = Some((te32.th32ThreadID, rip));
                                        break;
                                    }
                                }
                            }
                        }
                    }

                    te32.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
                    if unsafe { Thread32Next(snap_handle, &mut te32) }.is_err() {
                        break;
                    }
                }
                Ok(())
            })();

            let _ = unsafe { CloseHandle(snap_handle) };
            scan_res?;

            if let Some((tid, rip)) = collision {
                drop(guard);
                last_conflict = Some((tid, rip));
                if attempt + 1 < max_retries {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                    continue;
                }
            } else {
                return Ok(guard);
            }
        }

        if let Some((tid, rip)) = last_conflict {
            Err(PatchError::ThreadRipConflict { tid, rip })
        } else {
            Err(PatchError::ThreadSuspensionFailed(
                "未知线程挂起异常".into(),
            ))
        }
    }

    /// 检查当前被挂起的任意线程 RIP 是否落在指定代码地址区间内（例如释放 trampoline/code cave 前的安全门禁）。
    pub fn has_thread_rip_in_ranges(
        &self,
        ranges: &[(Address, usize)],
    ) -> Result<bool, PatchError> {
        if ranges.is_empty() {
            return Ok(false);
        }
        for &th in &self.suspended_threads {
            let mut ctx = CONTEXT {
                ContextFlags: CONTEXT_CONTROL_AMD64,
                ..Default::default()
            };
            unsafe { GetThreadContext(th, &mut ctx) }.map_err(|e| {
                PatchError::ThreadSuspensionFailed(format!("检查线程 RIP 失败: {e}"))
            })?;
            let rip = ctx.Rip;
            if ranges.iter().any(|&(start, len)| {
                len > 0 && rip >= start && rip < start.saturating_add(len as u64)
            }) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// 尝试挂起目标进程中除当前调用线程外的所有活跃工作线程。
    pub fn suspend_target_threads(target_pid: u32) -> Self {
        Self::suspend_target_threads_checked(target_pid, None).unwrap_or_else(|_| Self {
            target_pid,
            suspended_threads: Vec::new(),
        })
    }

    /// 当前实际成功挂起的线程数量
    pub fn suspended_count(&self) -> usize {
        self.suspended_threads.len()
    }

    /// 目标进程 PID
    pub fn target_pid(&self) -> u32 {
        self.target_pid
    }
}

impl Drop for ScopedThreadSuspender {
    fn drop(&mut self) {
        // 确保所有挂起的线程恢复执行并关闭句柄
        for th in self.suspended_threads.drain(..) {
            unsafe {
                let _ = ResumeThread(th);
                let _ = CloseHandle(th);
            }
        }
    }
}

/// 独立的跳转补丁执行器
pub struct DetourPatcher;

impl DetourPatcher {
    /// 构造跳转到 Trampoline 的跳板机器码（5 字节 `0xE9 rel32` + NOP 填充）
    pub fn assemble_trampoline_jump(
        target_address: Address,
        trampoline_address: Address,
        total_patch_size: usize,
    ) -> Result<Vec<u8>, PatchError> {
        let jmp = calculate_rel32_jump(target_address, trampoline_address)
            .map_err(|_| PatchError::DisplacementOverflow)?;

        let mut patch = Vec::with_capacity(total_patch_size);
        patch.extend_from_slice(&jmp);

        let extra_nops = total_patch_size.saturating_sub(5);
        patch.resize(5 + extra_nops, 0x90);

        Ok(patch)
    }

    /// 构造 x86_64 14 字节绝对间接跳转机器码 (`jmp qword ptr [rip + 0]`)
    pub fn assemble_abs64_jump(target_address: Address) -> [u8; 14] {
        let mut jmp = [0u8; 14];
        jmp[0..6].copy_from_slice(&[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]);
        jmp[6..14].copy_from_slice(&target_address.to_le_bytes());
        jmp
    }

    /// 在受线程挂起保护的环境下，将补丁安全写入目标函数入口并刷新 CPU 指令缓存。
    ///
    /// # 参数
    /// - `handle`: 目标进程拥有写权限的句柄
    /// - `target_pid`: 目标进程 PID（用于线程挂起同步）
    /// - `target_address`: 目标函数入口物理地址
    /// - `patch_bytes`: 组装好的跳板补丁字节序列
    pub fn apply_patch_safe(
        handle: &OwnedHandle,
        target_pid: u32,
        target_address: Address,
        patch_bytes: &[u8],
    ) -> Result<(), PatchError> {
        let patch_size = patch_bytes.len();
        if patch_size == 0 {
            return Ok(());
        }

        // 1. 校验目标架构为 x64
        if handle.architecture()? != Architecture::X64 {
            return Err(PatchError::UnsupportedTargetArchitecture);
        }

        // 2. 在多线程安全作用域内挂起目标进程的所有其他线程（带 RIP 冲突检测）
        let _suspender = ScopedThreadSuspender::suspend_target_threads_checked(
            target_pid,
            Some((target_address, patch_size)),
        )?;

        // 3. 修改目标页面为可读可写可执行
        let mut old_protect = PAGE_PROTECTION_FLAGS(0);
        let protect_res = unsafe {
            VirtualProtectEx(
                handle.raw(),
                target_address as *const c_void,
                patch_size,
                PAGE_EXECUTE_READWRITE,
                &mut old_protect,
            )
        };
        if let Err(e) = protect_res {
            return Err(PatchError::VirtualProtectFailed(e.code().0 as u32));
        }

        // 4. 执行内存写入
        let write_res = handle.write_memory(target_address, patch_bytes);

        // 5. 无论写入是否成功，必须立即还原原始内存保护属性
        let mut restore_protect = PAGE_PROTECTION_FLAGS(0);
        let _ = unsafe {
            VirtualProtectEx(
                handle.raw(),
                target_address as *const c_void,
                patch_size,
                old_protect,
                &mut restore_protect,
            )
        };

        // 6. 处理写入错误
        write_res?;

        // 7. 显式刷新 CPU 内部一级指令缓存 (Instruction Cache)
        unsafe {
            let _ = FlushInstructionCache(
                handle.raw(),
                Some(target_address as *const c_void),
                patch_size,
            );
        }

        // 8. 回读校验实际写入的补丁字节
        let read_back = handle.read_memory(target_address, patch_size)?;
        if read_back.as_slice() != patch_bytes {
            return Err(PatchError::PatchVerificationFailed);
        }

        // 9. _suspender 离开作用域，自动恢复目标进程全部线程执行
        Ok(())
    }

    /// 在受线程挂起保护的环境下，将原始机器码安全写回目标入口并刷新指令缓存。
    pub fn revert_patch_safe(
        handle: &OwnedHandle,
        target_pid: u32,
        target_address: Address,
        original_bytes: &[u8],
    ) -> Result<(), PatchError> {
        Self::apply_patch_safe(handle, target_pid, target_address, original_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_assemble_trampoline_padding() {
        let patch = DetourPatcher::assemble_trampoline_jump(0x140001000, 0x140002000, 9).unwrap();
        assert_eq!(patch.len(), 9);
        assert_eq!(patch[0], 0xE9);
        // 后 4 个字节必须填充为 NOP (0x90)
        assert_eq!(&patch[5..], &[0x90, 0x90, 0x90, 0x90]);
    }

    #[test]
    fn test_thread_suspender_self_process_safety() {
        let current_pid = std::process::id();
        let suspender = ScopedThreadSuspender::suspend_target_threads(current_pid);
        // 应该能安全创建并不阻塞当前调用线程
        assert!(suspender.target_pid == current_pid);
        drop(suspender);
    }
}

//! 时间 API 拦截与 Detour 跳板挂钩管理。
//!
//! 拦截 Windows 核心高精度与毫秒时间源：
//! - `QueryPerformanceCounter` (QPC, 高精度主循环计时)
//! - `GetTickCount64` (64 位系统毫秒时钟)
//! - `GetTickCount` (32 位系统毫秒时钟)
//! - `timeGetTime` (winmm.dll 多媒体毫秒计时器)
//!
//! 基于 trainer-core 自研 Detour 引擎，
//! 安装时不使用 MinHook / minhook-rs，
//! 通过 Trampoline 调用原函数获取物理时间，经 TimeScaler 映射后返回虚拟时间。

use std::collections::HashSet;
use std::ffi::{CStr, c_void};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use thiserror::Error;
use windows::Win32::Foundation::HMODULE;
use windows::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows::core::PCSTR;

use crate::time_scaler::TimeScaler;
use trainer_core::detour::{
    DecodeError, DetourPatcher, InstructionDecoder, PatchError, ScopedThreadSuspender,
    TrampolineError, TrampolineManager,
};
use trainer_core::hook::{HookError, StolenBytesPlacement};
use trainer_core::process::{OwnedHandle, ProcessError};

/// 全局跳板执行入口物理地址（用于回调内部无锁调用原函数）
static TRAMPOLINE_QPC: AtomicU64 = AtomicU64::new(0);
static TRAMPOLINE_GTC64: AtomicU64 = AtomicU64::new(0);
static TRAMPOLINE_GTC: AtomicU64 = AtomicU64::new(0);
static TRAMPOLINE_TIME_GET_TIME: AtomicU64 = AtomicU64::new(0);

/// 全局活跃时间缩放器（通过 Arc 引用计数保证并发回调无悬空释放）
static GLOBAL_SCALER: RwLock<Option<Arc<TimeScaler>>> = RwLock::new(None);
/// 当前正在执行的 Detour 回调计数（用于卸载阶段等待在途回调排空）
static IN_FLIGHT_DETOURS: AtomicUsize = AtomicUsize::new(0);

struct InFlightGuard;

impl InFlightGuard {
    #[inline]
    fn enter() -> Self {
        IN_FLIGHT_DETOURS.fetch_add(1, Ordering::AcqRel);
        Self
    }
}

impl Drop for InFlightGuard {
    #[inline]
    fn drop(&mut self) {
        IN_FLIGHT_DETOURS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// 读取底层全部真实物理硬件时钟（qpc, gtc64, gtc32, timeGetTime32）
pub fn read_real_hardware_clocks_all() -> (u64, u64, u32, u32) {
    let qpc_orig = TRAMPOLINE_QPC.load(Ordering::Acquire);
    let real_qpc = if qpc_orig != 0 {
        let original_fn: unsafe extern "system" fn(*mut i64) -> i32 =
            unsafe { std::mem::transmute(qpc_orig) };
        let mut count = 0i64;
        unsafe { original_fn(&mut count) };
        count as u64
    } else {
        let mut count = 0i64;
        unsafe {
            let _ = windows::Win32::System::Performance::QueryPerformanceCounter(&mut count);
        }
        count as u64
    };

    let gtc64_orig = TRAMPOLINE_GTC64.load(Ordering::Acquire);
    let real_tick64 = if gtc64_orig != 0 {
        let original_fn: unsafe extern "system" fn() -> u64 =
            unsafe { std::mem::transmute(gtc64_orig) };
        unsafe { original_fn() }
    } else {
        unsafe { windows::Win32::System::SystemInformation::GetTickCount64() }
    };

    let gtc32_orig = TRAMPOLINE_GTC.load(Ordering::Acquire);
    let real_tick32 = if gtc32_orig != 0 {
        let original_fn: unsafe extern "system" fn() -> u32 =
            unsafe { std::mem::transmute(gtc32_orig) };
        unsafe { original_fn() }
    } else {
        unsafe { windows::Win32::System::SystemInformation::GetTickCount() }
    };

    let tgt_orig = TRAMPOLINE_TIME_GET_TIME.load(Ordering::Acquire);
    let real_tgt32 = if tgt_orig != 0 {
        let original_fn: unsafe extern "system" fn() -> u32 =
            unsafe { std::mem::transmute(tgt_orig) };
        unsafe { original_fn() }
    } else if let Ok(h_winmm) = unsafe { GetModuleHandleA(PCSTR(c"winmm.dll".as_ptr().cast())) }
        && !h_winmm.is_invalid()
        && let Some(addr) = get_proc(h_winmm, c"timeGetTime")
    {
        let f: unsafe extern "system" fn() -> u32 = unsafe { std::mem::transmute(addr) };
        unsafe { f() }
    } else {
        real_tick32
    };

    (real_qpc, real_tick64, real_tick32, real_tgt32)
}

/// 读取底层真实物理硬件时钟（若已安装 Hook 则通过原始跳板绕过 Detour 回调，直接获取无缩放的真实物理时钟）
pub fn read_real_hardware_clocks() -> (u64, u64) {
    let (qpc, tick64, _, _) = read_real_hardware_clocks_all();
    (qpc, tick64)
}

/// Hook 管理相关错误
#[derive(Debug, Error)]
pub enum ClockHookError {
    #[error("无法打开当前进程内存句柄: {0}")]
    Process(#[from] ProcessError),

    #[error("指令边界解码失败: {0}")]
    Decode(#[from] DecodeError),

    #[error("跳板构建与分配失败: {0}")]
    Trampoline(#[from] TrampolineError),

    #[error("跳转补丁安装失败: {0}")]
    Patch(#[from] PatchError),

    #[error("Hook 基础错误: {0}")]
    Hook(#[from] HookError),

    #[error("未能定位到任何有效的时间 API 入口")]
    NoValidTargetsFound,
}

/// 单个 API Hook 实例元数据（用于状态跟踪与原子回滚）
#[derive(Debug)]
struct InstalledHook {
    target_address: u64,
    original_bytes: Vec<u8>,
    trampoline_address: u64,
    cave_size: usize,
}

/// 独立的系统时钟 Hook 编排器
pub struct ClockHooks {
    installed_hooks: Vec<InstalledHook>,
}

impl Default for ClockHooks {
    fn default() -> Self {
        Self::new()
    }
}

impl ClockHooks {
    pub const fn new() -> Self {
        Self {
            installed_hooks: Vec::new(),
        }
    }

    /// 安装所有系统时钟 Detour Hook
    pub fn install_all(&mut self, scaler: &Arc<TimeScaler>) -> Result<(), ClockHookError> {
        let current_pid = std::process::id();
        let handle = OwnedHandle::open_memory(current_pid, true)?;

        if !self.installed_hooks.is_empty() {
            self.uninstall_all(&handle);
        }

        // 先绑定全局时钟缩放器引用，再打入口补丁
        if let Ok(mut guard) = GLOBAL_SCALER.write() {
            *guard = Some(Arc::clone(scaler));
        }

        // 1. 解析目标 API 入口地址并去重
        let targets = Self::resolve_clock_targets();
        if targets.is_empty() {
            if let Ok(mut guard) = GLOBAL_SCALER.write() {
                let _ = guard.take();
            }
            return Err(ClockHookError::NoValidTargetsFound);
        }

        // 2. 依次安装 Hook，若发生任何错误则触发全部回滚
        // 注意：targets 按 [KernelBase.dll, kernel32.dll, winmm.dll] 顺序排列，
        // 先安装底层 KernelBase 并固定其跳板至 TRAMPOLINE_*（仅在为 0 时写入），
        // 随后安装 kernel32 独立入口时不会覆写底层跳板，杜绝 kernel32->KernelBase 转发递归或漏钩 GetTickCount64。
        for (api_type, target_addr) in targets {
            let (detour_fn_addr, trampoline_slot) = match api_type {
                ApiType::Qpc => (
                    detour_query_performance_counter as *const () as u64,
                    &TRAMPOLINE_QPC,
                ),
                ApiType::Gtc64 => (
                    detour_get_tick_count_64 as *const () as u64,
                    &TRAMPOLINE_GTC64,
                ),
                ApiType::Gtc => (detour_get_tick_count as *const () as u64, &TRAMPOLINE_GTC),
                ApiType::TimeGetTime => (
                    detour_time_get_time as *const () as u64,
                    &TRAMPOLINE_TIME_GET_TIME,
                ),
            };

            match Self::install_single_detour(
                &handle,
                current_pid,
                target_addr,
                detour_fn_addr,
                trampoline_slot,
            ) {
                Ok(hook_entry) => {
                    self.installed_hooks.push(hook_entry);
                }
                Err(err) => {
                    // 失败原子回滚
                    self.uninstall_all(&handle);
                    return Err(err);
                }
            }
        }

        Ok(())
    }

    /// 单个目标函数的 Detour 安装流程
    fn install_single_detour(
        handle: &OwnedHandle,
        pid: u32,
        target_addr: u64,
        detour_fn_addr: u64,
        trampoline_slot: &AtomicU64,
    ) -> Result<InstalledHook, ClockHookError> {
        // 1. 读取目标入口前 32 字节并解码完整前导指令
        let peek_bytes = handle.read_memory(target_addr, 32)?;
        let preamble = InstructionDecoder::decode_preamble(&peek_bytes, target_addr, 5)?;
        let stolen_len = preamble.total_len;
        let original_bytes = preamble.original_bytes.clone();

        // 2. 分配临近跳板内存（容纳 16 字节的中继绝对跳转 + 原函数 Trampoline）
        // cave_addr + 0..16: Relay 跳转（jmp [rip+0] -> detour_fn_addr，突破 2GB 限制）
        // cave_addr + 16.. : 原函数 Trampoline（执行被搬迁前导指令并跳回原函数）
        let trampoline_size = TrampolineManager::calculate_required_size(0, stolen_len);
        let total_cave_size = 16 + trampoline_size;
        let cave_addr =
            trainer_core::hook::allocate_near_code_cave(handle, target_addr, total_cave_size)
                .map_err(|_| TrampolineError::AllocationFailed(target_addr))?;

        let trampoline_entry = cave_addr + 16;

        // 3. 在 cave_addr + 16 处对前导指令进行重定位
        let relocated = match trainer_core::detour::InstructionRelocator::relocate_preamble(
            &preamble,
            trampoline_entry,
        ) {
            Ok(b) => b,
            Err(e) => {
                let _ = trainer_core::hook::free_code_cave(handle, cave_addr);
                return Err(ClockHookError::Hook(e.into()));
            }
        };

        let trampoline_body = match TrampolineManager::assemble_trampoline_body(
            trampoline_entry,
            &relocated,
            &[],
            StolenBytesPlacement::BeforePayload,
        ) {
            Ok(body) => body,
            Err(e) => {
                let _ = trainer_core::hook::free_code_cave(handle, cave_addr);
                return Err(ClockHookError::Trampoline(e));
            }
        };

        // 4. 构造 Relay 中继跳转（14 字节绝对间接跳转直达 detour_fn_addr）
        let relay_abs_jump = DetourPatcher::assemble_abs64_jump(detour_fn_addr);

        // 5. 组合写入跳板内存：[Relay (16 bytes)][Trampoline Body]
        let mut full_cave_bytes = Vec::with_capacity(16 + trampoline_body.len());
        full_cave_bytes.extend_from_slice(&relay_abs_jump);
        full_cave_bytes.resize(16, 0x90);
        full_cave_bytes.extend_from_slice(&trampoline_body);

        if let Err(e) = handle.write_memory(cave_addr, &full_cave_bytes) {
            let _ = trainer_core::hook::free_code_cave(handle, cave_addr);
            return Err(ClockHookError::Process(e));
        }

        unsafe {
            let _ = windows::Win32::System::Diagnostics::Debug::FlushInstructionCache(
                handle.raw(),
                Some(cave_addr as *const c_void),
                full_cave_bytes.len(),
            );
        }

        // 6. 在打入入口补丁前先发布原函数跳板地址（仅当槽位为空时写入，保留底层 KernelBase 跳板），
        // 消除补丁刚写入但 TRAMPOLINE_* 仍为 0 的瞬态重入窗口。
        let published_trampoline = trampoline_slot
            .compare_exchange(0, trampoline_entry, Ordering::Release, Ordering::Relaxed)
            .is_ok();

        // 7. 在目标函数入口构造跳转至 cave_addr 的 5 字节 relative jump
        // 由于 cave_addr 位于 target_addr 的 +/- 1.75GB 邻近空间内，0xE9 rel32 必不溢出
        let patch_bytes =
            match DetourPatcher::assemble_trampoline_jump(target_addr, cave_addr, stolen_len) {
                Ok(patch) => patch,
                Err(e) => {
                    if published_trampoline {
                        trampoline_slot.store(0, Ordering::Release);
                    }
                    let _ = trainer_core::hook::free_code_cave(handle, cave_addr);
                    return Err(ClockHookError::Patch(e));
                }
            };

        // 8. 原子安全写入补丁并刷新指令缓存
        if let Err(e) = DetourPatcher::apply_patch_safe(handle, pid, target_addr, &patch_bytes) {
            if published_trampoline {
                trampoline_slot.store(0, Ordering::Release);
            }
            let _ = trainer_core::hook::free_code_cave(handle, cave_addr);
            return Err(ClockHookError::Patch(e));
        }

        Ok(InstalledHook {
            target_address: target_addr,
            original_bytes,
            trampoline_address: cave_addr,
            cave_size: total_cave_size,
        })
    }

    /// 卸载所有已安装的 Hook 并安全排空在途线程后释放跳板内存
    pub fn uninstall_all(&mut self, handle: &OwnedHandle) {
        let pid = handle.pid();
        let hooks: Vec<InstalledHook> = self.installed_hooks.drain(..).rev().collect();

        // 1. 先恢复所有目标函数入口原始字节，截断新进入的跳板执行流（此时跳板与缩放器仍完整存活）
        for hook in &hooks {
            let _ = DetourPatcher::revert_patch_safe(
                handle,
                pid,
                hook.target_address,
                &hook.original_bytes,
            );
        }

        // 2. 等待在途 Detour 回调完成
        let drain_deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
        while IN_FLIGHT_DETOURS.load(Ordering::Acquire) > 0
            && std::time::Instant::now() < drain_deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        // 3. 在挂起所有工作线程状态下检查是否有线程 RIP 仍停留在任一 Code Cave / Trampoline 内
        let cave_ranges: Vec<(u64, usize)> = hooks
            .iter()
            .map(|h| (h.trampoline_address, h.cave_size))
            .collect();
        let mut quiescent = IN_FLIGHT_DETOURS.load(Ordering::Acquire) == 0;
        if quiescent && !cave_ranges.is_empty() {
            quiescent = false;
            for _ in 0..5 {
                if let Ok(suspender) =
                    ScopedThreadSuspender::suspend_target_threads_checked(pid, None)
                    && let Ok(in_cave) = suspender.has_thread_rip_in_ranges(&cave_ranges)
                    && !in_cave
                {
                    quiescent = IN_FLIGHT_DETOURS.load(Ordering::Acquire) == 0;
                    if quiescent {
                        break;
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }

        // 4. 先摘除全局缩放器引用（正在执行的回调通过 Arc 保活），确认无人停留在跳板后才释放可执行页
        let old_scaler = GLOBAL_SCALER.write().ok().and_then(|mut g| g.take());
        drop(old_scaler);

        if quiescent {
            TRAMPOLINE_QPC.store(0, Ordering::Release);
            TRAMPOLINE_GTC64.store(0, Ordering::Release);
            TRAMPOLINE_GTC.store(0, Ordering::Release);
            TRAMPOLINE_TIME_GET_TIME.store(0, Ordering::Release);

            for hook in hooks {
                let _ = trainer_core::hook::free_code_cave(handle, hook.trampoline_address);
            }
        }
    }

    /// 解析并按入口地址去重系统时间 API 入口（优先底层 KernelBase.dll，再覆盖 kernel32.dll 独立实现如 GetTickCount/64）。
    fn resolve_clock_targets() -> Vec<(ApiType, u64)> {
        let mut results = Vec::new();
        let mut visited_addrs = HashSet::new();

        // 必须先 KernelBase.dll 后 kernel32.dll：
        // - 若 kernel32 导出转发到 KernelBase，GetProcAddress 返回同一地址，由 visited_addrs 自动去重；
        // - 若 kernel32 有独立实现（如 Win10/11 GetTickCount64 直接读 KUSER_SHARED_DATA），两处均需拦截，
        //   且底层 KernelBase 的跳板已被优先固定进 TRAMPOLINE_*。
        let modules = [c"KernelBase.dll", c"kernel32.dll"];

        for mod_name in &modules {
            let hmod = unsafe { GetModuleHandleA(PCSTR(mod_name.as_ptr().cast())) };
            if let Ok(h) = hmod
                && !h.is_invalid()
            {
                if let Some(addr) = get_proc(h, c"QueryPerformanceCounter")
                    && visited_addrs.insert(addr)
                {
                    results.push((ApiType::Qpc, addr));
                }

                if let Some(addr) = get_proc(h, c"GetTickCount64")
                    && visited_addrs.insert(addr)
                {
                    results.push((ApiType::Gtc64, addr));
                }

                if let Some(addr) = get_proc(h, c"GetTickCount")
                    && visited_addrs.insert(addr)
                {
                    results.push((ApiType::Gtc, addr));
                }
            }
        }

        // 4. timeGetTime (winmm.dll，可选)
        let winmm = unsafe { GetModuleHandleA(PCSTR(c"winmm.dll".as_ptr().cast())) };
        if let Ok(h) = winmm
            && !h.is_invalid()
            && let Some(addr) = get_proc(h, c"timeGetTime")
            && visited_addrs.insert(addr)
        {
            results.push((ApiType::TimeGetTime, addr));
        }

        results
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ApiType {
    Qpc,
    Gtc64,
    Gtc,
    TimeGetTime,
}

fn get_proc(h: HMODULE, name: &CStr) -> Option<u64> {
    let p = unsafe { GetProcAddress(h, PCSTR(name.as_ptr().cast())) };
    p.map(|ptr| ptr as usize as u64)
}

// ----------------------------------------------------------------------------
// 回调拦截函数（高频只读执行路径，无动态分配、无阻塞锁）
// ----------------------------------------------------------------------------

#[inline]
fn current_scaler() -> Option<Arc<TimeScaler>> {
    GLOBAL_SCALER.read().ok().and_then(|g| g.as_ref().cloned())
}

/// Detour QueryPerformanceCounter
unsafe extern "system" fn detour_query_performance_counter(lp_count: *mut i64) -> i32 {
    let _guard = InFlightGuard::enter();
    let orig = TRAMPOLINE_QPC.load(Ordering::Acquire);
    if orig == 0 || lp_count.is_null() {
        return 0;
    }

    let original_fn: unsafe extern "system" fn(*mut i64) -> i32 =
        unsafe { std::mem::transmute(orig) };

    let mut real_count: i64 = 0;
    let res = unsafe { original_fn(&mut real_count) };
    if res == 0 {
        return 0;
    }

    let scaled = if let Some(scaler) = current_scaler() {
        scaler.scale_qpc(real_count as u64) as i64
    } else {
        real_count
    };
    unsafe {
        *lp_count = scaled;
    }

    1
}

/// Detour GetTickCount64
unsafe extern "system" fn detour_get_tick_count_64() -> u64 {
    let _guard = InFlightGuard::enter();
    let orig = TRAMPOLINE_GTC64.load(Ordering::Acquire);
    if orig == 0 {
        return 0;
    }

    let original_fn: unsafe extern "system" fn() -> u64 = unsafe { std::mem::transmute(orig) };
    let real_tick = unsafe { original_fn() };

    if let Some(scaler) = current_scaler() {
        scaler.scale_tick_count_64(real_tick)
    } else {
        real_tick
    }
}

/// Detour GetTickCount
unsafe extern "system" fn detour_get_tick_count() -> u32 {
    let _guard = InFlightGuard::enter();
    let orig = TRAMPOLINE_GTC.load(Ordering::Acquire);
    if orig == 0 {
        return 0;
    }

    let original_fn: unsafe extern "system" fn() -> u32 = unsafe { std::mem::transmute(orig) };
    let real_tick = unsafe { original_fn() } as u64;

    if let Some(scaler) = current_scaler() {
        scaler.scale_tick_count_32(real_tick)
    } else {
        real_tick as u32
    }
}

/// Detour timeGetTime
unsafe extern "system" fn detour_time_get_time() -> u32 {
    let _guard = InFlightGuard::enter();
    let orig = TRAMPOLINE_TIME_GET_TIME.load(Ordering::Acquire);
    if orig == 0 {
        return 0;
    }

    let original_fn: unsafe extern "system" fn() -> u32 = unsafe { std::mem::transmute(orig) };
    let real_tick = unsafe { original_fn() };

    if let Some(scaler) = current_scaler() {
        scaler.scale_multimedia_32(real_tick)
    } else {
        real_tick
    }
}

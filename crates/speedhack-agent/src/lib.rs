//! UniversalTrainer SpeedHack Agent 原生 DLL 模块。
//!
//! 提供独立的进程内时间倍率拦截引擎，支持 QPC 与毫秒 TickCount 的无锁连续映射，
//! 基于自研 x86_64 Detour 引擎实现无第三方轻量级 Hook 与确定性生命周期。

pub mod agent;
pub mod clock_hooks;
pub mod ipc;
pub mod time_scaler;

use std::ffi::c_void;
use windows::Win32::Foundation::HMODULE;
use windows::Win32::System::SystemServices::{DLL_PROCESS_ATTACH, DLL_PROCESS_DETACH};

pub use agent::{AgentState, SpeedHackAgent};
pub use clock_hooks::ClockHooks;
pub use ipc::{
    IpcClient, IpcHeader, IpcMessage, IpcMessageType, IpcServer, ThrottledSpeedController,
};
pub use time_scaler::TimeScaler;

// ----------------------------------------------------------------------------
// 导出 C ABI 接口 (供主注入器或外部测试 harness 调用)
// ----------------------------------------------------------------------------

/// 初始化 SpeedHack Agent 并设置初始倍率 (默认 1.0)
#[unsafe(no_mangle)]
pub extern "C" fn SpeedHack_Initialize(initial_speed: f64) -> i32 {
    if agent::global_initialize(initial_speed).is_ok() {
        1
    } else {
        0
    }
}

/// 启动时间 API 拦截 (安装 Detour Hook)
#[unsafe(no_mangle)]
pub extern "C" fn SpeedHack_Start() -> i32 {
    if agent::global_start().is_ok() { 1 } else { 0 }
}

/// 动态设置时间倍率 (连续单调性)
#[unsafe(no_mangle)]
pub extern "C" fn SpeedHack_SetSpeed(speed: f64) -> i32 {
    if agent::global_set_speed(speed).is_ok() {
        1
    } else {
        0
    }
}

/// 读取当前有效的时间倍率
#[unsafe(no_mangle)]
pub extern "C" fn SpeedHack_GetSpeed() -> f64 {
    agent::global_get_speed()
}

/// 停止时间 API 拦截 (恢复原有时钟入口)
#[unsafe(no_mangle)]
pub extern "C" fn SpeedHack_Stop() -> i32 {
    if agent::global_stop().is_ok() { 1 } else { 0 }
}

/// 彻底反初始化并释放跳板内存
#[unsafe(no_mangle)]
pub extern "C" fn SpeedHack_Uninitialize() -> i32 {
    if agent::global_uninitialize().is_ok() {
        1
    } else {
        0
    }
}

/// 获取 Agent 当前运行状态码
#[unsafe(no_mangle)]
pub extern "C" fn SpeedHack_GetState() -> i32 {
    agent::global_state() as i32
}

// 兼容老调用签名
#[unsafe(no_mangle)]
pub extern "C" fn speedhack_set_speed(speed: f64) {
    let _ = agent::global_set_speed(speed);
}

#[unsafe(no_mangle)]
pub extern "C" fn speedhack_get_speed() -> f64 {
    agent::global_get_speed()
}

/// 启动命名管道 IPC 服务端后台监听线程（支持可选显式会话令牌绑定）
pub fn start_ipc_server_thread_with_session(session_id: Option<u64>) -> i32 {
    unsafe extern "system" fn ipc_worker(param: *mut c_void) -> u32 {
        let pid = std::process::id();
        let _ = agent::global_initialize(1.0);
        let raw_sid = param as usize as u64;
        let expected_session = if raw_sid == 0 { None } else { Some(raw_sid) };
        if let Ok(server) = ipc::IpcServer::start_with_session(pid, expected_session) {
            while server.is_running() {
                let _ = server.process_single_connection();
            }
        }
        0
    }

    let raw_param = session_id.unwrap_or(0) as usize as *mut c_void;
    unsafe {
        let handle = windows::Win32::System::Threading::CreateThread(
            None,
            0,
            Some(ipc_worker),
            if raw_param.is_null() {
                None
            } else {
                Some(raw_param)
            },
            windows::Win32::System::Threading::THREAD_CREATION_FLAGS(0),
            None,
        );
        match handle {
            Ok(h) => {
                let _ = windows::Win32::Foundation::CloseHandle(h);
                1
            }
            Err(_) => 0,
        }
    }
}

/// 启动命名管道 IPC 服务端后台监听线程
pub fn start_ipc_server_thread() -> i32 {
    start_ipc_server_thread_with_session(None)
}

/// 导出供外部远程线程或显式调用的 IPC 服务端启动入口 (符合 LPTHREAD_START_ROUTINE 签名)
///
/// # Safety
///
/// 由目标进程内远程工作线程调用；当 `param` 非空时将其 64 位值作为预期 IPC 会话令牌绑定。
#[unsafe(no_mangle)]
pub unsafe extern "system" fn SpeedHack_StartIpcServer(param: *mut c_void) -> u32 {
    let raw_sid = param as usize as u64;
    let session = if raw_sid == 0 { None } else { Some(raw_sid) };
    start_ipc_server_thread_with_session(session) as u32
}

// ----------------------------------------------------------------------------
// 严格最小化 DllMain (遵守 Loader Lock 铁律，绝不在此创建线程、执行 Hook 或阻塞同步)
// ----------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub extern "system" fn DllMain(
    _hinst_dll: HMODULE,
    fdw_reason: u32,
    _lpv_reserved: *mut c_void,
) -> i32 {
    match fdw_reason {
        DLL_PROCESS_ATTACH => 1,
        DLL_PROCESS_DETACH => 1,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Performance::QueryPerformanceCounter;
    use windows::Win32::System::SystemInformation::GetTickCount64;

    #[test]
    fn test_speedhack_agent_lifecycle_and_live_scaling() {
        let _lock = agent::TEST_LOCK.lock().unwrap();
        let _ = SpeedHack_Uninitialize();

        // 1. 初始化
        assert_eq!(SpeedHack_Initialize(1.0), 1);
        assert_eq!(SpeedHack_GetState(), AgentState::Initialized as i32);

        // 获取基准真实 QPC
        let mut qpc_before = 0i64;
        unsafe {
            let _ = QueryPerformanceCounter(&mut qpc_before);
        }

        // 2. 启动拦截
        agent::global_start().expect("start must succeed");
        assert_eq!(SpeedHack_GetState(), AgentState::Active as i32);

        // 3. 动态切换为 2.0x 倍率
        assert_eq!(SpeedHack_SetSpeed(2.0), 1);
        assert!((SpeedHack_GetSpeed() - 2.0).abs() < f64::EPSILON);

        // 模拟短延时后读取 QPC
        std::thread::sleep(std::time::Duration::from_millis(20));

        let mut qpc_hooked = 0i64;
        unsafe {
            let res = QueryPerformanceCounter(&mut qpc_hooked);
            assert!(res.is_ok());
        }
        assert!(qpc_hooked >= qpc_before);

        // 4. 读取 GetTickCount64 验证非零单调
        let tick_hooked = unsafe { GetTickCount64() };
        assert!(tick_hooked > 0);

        // 5. 停止拦截并恢复
        assert_eq!(SpeedHack_Stop(), 1);
        assert_eq!(SpeedHack_GetState(), AgentState::Stopped as i32);

        // 6. 验证恢复后能够正常读取原始系统时钟
        let mut qpc_restored = 0i64;
        unsafe {
            let res = QueryPerformanceCounter(&mut qpc_restored);
            assert!(res.is_ok());
        }
        assert!(qpc_restored >= qpc_before);

        // 7. 反初始化
        assert_eq!(SpeedHack_Uninitialize(), 1);
        assert_eq!(SpeedHack_GetState(), AgentState::Uninitialized as i32);
    }
}

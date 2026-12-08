//! SpeedHack Agent 核心状态机与生命周期管理。
//!
//! 明确维护四大生命周期状态：
//! `Uninitialized` -> `Initialized` -> `Active` -> `Stopped` -> `Uninitialized`
//!
//! 杜绝在 DLL 加载时盲目安装 Hook，提供显式的控制入口与异常回滚机制。

use std::sync::{Arc, Mutex};
use thiserror::Error;

use crate::clock_hooks::{ClockHookError, ClockHooks};
use crate::time_scaler::TimeScaler;
use trainer_core::process::OwnedHandle;

/// Agent 运行状态
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum AgentState {
    Uninitialized = 0,
    Initialized = 1,
    Active = 2,
    Stopped = 3,
}

/// Agent 操作相关错误
#[derive(Debug, Error)]
pub enum AgentError {
    #[error("状态非法：当前处于 {current:?} 状态，无法执行此操作")]
    InvalidState { current: AgentState },

    #[error("时钟 Hook 操作失败: {0}")]
    Hook(#[from] ClockHookError),

    #[error("进程操作失败: {0}")]
    Process(#[from] trainer_core::process::ProcessError),
}

/// SpeedHack Agent 核心管理器
pub struct SpeedHackAgent {
    state: AgentState,
    scaler: Arc<TimeScaler>,
    hooks: ClockHooks,
}

impl SpeedHackAgent {
    pub fn new(initial_speed: f64) -> Self {
        Self {
            state: AgentState::Initialized,
            scaler: Arc::new(TimeScaler::new(initial_speed)),
            hooks: ClockHooks::new(),
        }
    }

    /// 启动时间倍率拦截 (迁移至 Active)
    pub fn start(&mut self) -> Result<(), AgentError> {
        if self.state != AgentState::Initialized && self.state != AgentState::Stopped {
            return Err(AgentError::InvalidState {
                current: self.state,
            });
        }

        // 初始化当前各独立时钟域真实硬件基准
        let (now_qpc, now_tick64, now_tick32, now_tgt) =
            crate::clock_hooks::read_real_hardware_clocks_all();
        self.scaler.set_speed_all(
            now_qpc,
            now_tick64,
            now_tick32,
            now_tgt,
            self.scaler.current_speed(),
        );

        // 安装所有时钟 API 的 Detour Hook
        self.hooks.install_all(&self.scaler)?;
        self.state = AgentState::Active;
        Ok(())
    }

    /// 动态更新时间倍率 (保持连续单调性)
    pub fn set_speed(&mut self, new_speed: f64) -> Result<(), AgentError> {
        if self.state != AgentState::Active && self.state != AgentState::Initialized {
            return Err(AgentError::InvalidState {
                current: self.state,
            });
        }

        let (now_qpc, now_tick64, now_tick32, now_tgt) =
            crate::clock_hooks::read_real_hardware_clocks_all();
        self.scaler
            .set_speed_all(now_qpc, now_tick64, now_tick32, now_tgt, new_speed);
        Ok(())
    }

    /// 获取当前时间倍率
    pub fn current_speed(&self) -> f64 {
        self.scaler.current_speed()
    }

    /// 获取当前运行状态
    pub fn state(&self) -> AgentState {
        self.state
    }

    /// 停止时间拦截，恢复原始时钟 API (迁移至 Stopped)
    pub fn stop(&mut self) -> Result<(), AgentError> {
        if self.state != AgentState::Active {
            return Ok(());
        }

        let current_pid = std::process::id();
        let handle = OwnedHandle::open_memory(current_pid, true)?;
        self.hooks.uninstall_all(&handle);
        self.state = AgentState::Stopped;
        Ok(())
    }

    /// 卸载并释放全部资源 (迁移至 Uninitialized)
    pub fn uninitialize(&mut self) -> Result<(), AgentError> {
        if self.state == AgentState::Active {
            self.stop()?;
        }
        self.state = AgentState::Uninitialized;
        Ok(())
    }
}

// ----------------------------------------------------------------------------
// 全局单例管理器封装
// ----------------------------------------------------------------------------

static AGENT_INSTANCE: Mutex<Option<SpeedHackAgent>> = Mutex::new(None);

pub fn global_initialize(initial_speed: f64) -> Result<(), AgentError> {
    let mut guard = AGENT_INSTANCE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(mut existing) = guard.take() {
        existing.uninitialize()?;
    }
    *guard = Some(SpeedHackAgent::new(initial_speed));
    Ok(())
}

pub fn global_start() -> Result<(), AgentError> {
    let mut guard = AGENT_INSTANCE.lock().unwrap();
    match guard.as_mut() {
        Some(agent) => agent.start(),
        None => Err(AgentError::InvalidState {
            current: AgentState::Uninitialized,
        }),
    }
}

pub fn global_set_speed(speed: f64) -> Result<(), AgentError> {
    let mut guard = AGENT_INSTANCE.lock().unwrap();
    match guard.as_mut() {
        Some(agent) => agent.set_speed(speed),
        None => Err(AgentError::InvalidState {
            current: AgentState::Uninitialized,
        }),
    }
}

pub fn global_get_speed() -> f64 {
    let guard = AGENT_INSTANCE.lock().unwrap();
    guard.as_ref().map(|a| a.current_speed()).unwrap_or(1.0)
}

pub fn global_stop() -> Result<(), AgentError> {
    let mut guard = AGENT_INSTANCE.lock().unwrap();
    if let Some(agent) = guard.as_mut() {
        agent.stop()?;
    }
    Ok(())
}

pub fn global_uninitialize() -> Result<(), AgentError> {
    let mut guard = AGENT_INSTANCE.lock().unwrap();
    if let Some(mut agent) = guard.take() {
        agent.uninitialize()?;
    }
    Ok(())
}

pub fn global_state() -> AgentState {
    let guard = AGENT_INSTANCE.lock().unwrap();
    guard
        .as_ref()
        .map(|a| a.state())
        .unwrap_or(AgentState::Uninitialized)
}

#[cfg(test)]
pub(crate) static TEST_LOCK: Mutex<()> = Mutex::new(());

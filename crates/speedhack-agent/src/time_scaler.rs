//! 连续时间映射与倍率缩放器。
//!
//! 提供基于数学连续性保证的时间缩放算法：
//! virtual_now = base_virtual + (real_now - base_real) * speed
//!
//! 在倍率切换时无缝重置基准点，配合原子单调性看门狗确保虚拟时间绝对单调递增，
//! 杜绝时钟倒流造成的游戏物理引擎崩溃或逻辑死循环。

use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

/// 时间源域分类
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockDomain {
    /// 高精度单调时钟 (QueryPerformanceCounter)，用于物理与渲染微间隔
    HighResolutionMonotonic,
    /// 系统启动后毫秒时间 (GetTickCount64, GetTickCount)
    SystemUptime,
    /// 多媒体定时器毫秒时间 (timeGetTime)
    MultimediaUptime,
    /// 系统中断时间 (QueryInterruptTime / QueryInterruptTimePrecise)
    InterruptTime,
    /// 不含睡眠中断时间 (QueryUnbiasedInterruptTime / QueryUnbiasedInterruptTimePrecise)
    UnbiasedInterruptTime,
    /// 真实墙上时钟 (GetSystemTime / GetSystemTimePreciseAsFileTime，默认不缩放)
    WallClock,
}

const fn sanitize_speed(speed: f64) -> f64 {
    if speed >= 0.0 && speed < f64::INFINITY {
        speed
    } else {
        1.0
    }
}

#[inline]
fn scale_elapsed(elapsed_real: u64, speed: f64) -> u64 {
    let scaled = (elapsed_real as f64) * speed;
    if !scaled.is_finite() || scaled <= 0.0 {
        0
    } else if scaled >= (u64::MAX as f64) {
        u64::MAX
    } else {
        scaled as u64
    }
}

/// 无锁 32 位时间戳回绕展开器（将 0..u32::MAX 循环时钟单调扩展为 64 位时间线）
#[derive(Debug)]
struct Wrap32Tracker {
    state: AtomicU64,
}

impl Wrap32Tracker {
    const UNSET: u64 = u64::MAX;

    const fn new() -> Self {
        Self {
            state: AtomicU64::new(Self::UNSET),
        }
    }

    #[inline]
    fn advance(&self, sample32: u32) -> u64 {
        loop {
            let prev = self.state.load(Ordering::Acquire);
            if prev == Self::UNSET {
                let init = u64::from(sample32);
                if self
                    .state
                    .compare_exchange_weak(Self::UNSET, init, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return init;
                }
                continue;
            }
            let prev_low = prev as u32;
            // 利用有符号 32 位差值区分跨 2^32 回绕与多线程微小乱序
            let delta = sample32.wrapping_sub(prev_low) as i32;
            if delta <= 0 {
                return prev;
            }
            let next = prev.saturating_add(delta as u64);
            if self
                .state
                .compare_exchange_weak(prev, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return next;
            }
        }
    }
}

/// 独立的单通道时间缩放器
#[derive(Debug)]
pub struct ClockChannel {
    initialized: bool,
    base_real: u64,
    base_virtual: u64,
    speed: f64,
    last_virtual: AtomicU64,
}

impl ClockChannel {
    pub const fn new(initial_speed: f64) -> Self {
        Self {
            initialized: false,
            base_real: 0,
            base_virtual: 0,
            speed: sanitize_speed(initial_speed),
            last_virtual: AtomicU64::new(0),
        }
    }

    /// 重置基准点并更新倍率，保证时间连续性
    pub fn update_speed(&mut self, current_real: u64, new_speed: f64) {
        let safe_speed = sanitize_speed(new_speed);

        if !self.initialized {
            let last = self.last_virtual.load(Ordering::Acquire);
            let safe_base = current_real.max(last);
            self.initialized = true;
            self.base_real = current_real;
            self.base_virtual = safe_base;
            self.speed = safe_speed;
            self.last_virtual.store(safe_base, Ordering::Release);
            return;
        }

        // 结算旧倍率下的当前虚拟时间
        let elapsed_real = current_real.saturating_sub(self.base_real);
        let elapsed_virtual = scale_elapsed(elapsed_real, self.speed);
        let new_base_virtual = self.base_virtual.saturating_add(elapsed_virtual);

        // 确保新基准点不低于已返回过的最大虚拟时间
        let last = self.last_virtual.load(Ordering::Acquire);
        let safe_base_virtual = new_base_virtual.max(last);

        self.base_virtual = safe_base_virtual;
        self.base_real = current_real;
        self.speed = safe_speed;
        self.last_virtual
            .store(safe_base_virtual, Ordering::Release);
    }

    /// 将真实时间戳映射为缩放后的虚拟时间戳（严格单调递增）
    #[inline]
    pub fn scale(&self, current_real: u64) -> u64 {
        if !self.initialized {
            let prev = self.last_virtual.fetch_max(current_real, Ordering::AcqRel);
            return current_real.max(prev);
        }

        let elapsed_real = current_real.saturating_sub(self.base_real);
        let elapsed_virtual = scale_elapsed(elapsed_real, self.speed);
        let candidate_virtual = self.base_virtual.saturating_add(elapsed_virtual);

        // 利用原子 fetch_max 保证多线程并发读取下的严格单调性
        let prev = self
            .last_virtual
            .fetch_max(candidate_virtual, Ordering::AcqRel);
        candidate_virtual.max(prev)
    }

    pub fn current_speed(&self) -> f64 {
        self.speed
    }
}

/// 隔离时钟域的多通道缩放器：QPC、GetTickCount64、GetTickCount (32-bit)、timeGetTime (32-bit) 各自维护独立基准
pub struct TimeScaler {
    qpc_channel: RwLock<ClockChannel>,
    tick64_channel: RwLock<ClockChannel>,
    tick32_channel: RwLock<ClockChannel>,
    tick32_unwrapper: Wrap32Tracker,
    multimedia_channel: RwLock<ClockChannel>,
    multimedia_unwrapper: Wrap32Tracker,
}

impl TimeScaler {
    pub const fn new(initial_speed: f64) -> Self {
        Self {
            qpc_channel: RwLock::new(ClockChannel::new(initial_speed)),
            tick64_channel: RwLock::new(ClockChannel::new(initial_speed)),
            tick32_channel: RwLock::new(ClockChannel::new(initial_speed)),
            tick32_unwrapper: Wrap32Tracker::new(),
            multimedia_channel: RwLock::new(ClockChannel::new(initial_speed)),
            multimedia_unwrapper: Wrap32Tracker::new(),
        }
    }

    /// 兼容旧接口：同步更新各通道倍率，并将 32 位与 64 位 Tick 域隔离追踪
    pub fn set_speed(&self, real_qpc: u64, real_tick_ms: u64, new_speed: f64) {
        let tick32 = (real_tick_ms & 0xFFFF_FFFF) as u32;
        self.set_speed_all(real_qpc, real_tick_ms, tick32, tick32, new_speed);
    }

    /// 分别以各时钟源自身的真实硬件读数更新全部通道倍率
    pub fn set_speed_all(
        &self,
        real_qpc: u64,
        real_tick64_ms: u64,
        real_tick32_ms: u32,
        real_multimedia_ms: u32,
        new_speed: f64,
    ) {
        if let Ok(mut qpc) = self.qpc_channel.write() {
            qpc.update_speed(real_qpc, new_speed);
        }
        if let Ok(mut tick64) = self.tick64_channel.write() {
            tick64.update_speed(real_tick64_ms, new_speed);
        }
        let unwrapped32 = self.tick32_unwrapper.advance(real_tick32_ms);
        if let Ok(mut tick32) = self.tick32_channel.write() {
            tick32.update_speed(unwrapped32, new_speed);
        }
        let unwrapped_mm = self.multimedia_unwrapper.advance(real_multimedia_ms);
        if let Ok(mut mm) = self.multimedia_channel.write() {
            mm.update_speed(unwrapped_mm, new_speed);
        }
    }

    /// 缩放 QPC 计数值（高频只读路径）
    #[inline]
    pub fn scale_qpc(&self, real_qpc: u64) -> u64 {
        match self.qpc_channel.read() {
            Ok(channel) => channel.scale(real_qpc),
            Err(_) => real_qpc,
        }
    }

    /// 缩放 64 位毫秒计数器（GetTickCount64）
    #[inline]
    pub fn scale_tick_count_64(&self, real_tick_ms: u64) -> u64 {
        match self.tick64_channel.read() {
            Ok(channel) => channel.scale(real_tick_ms),
            Err(_) => real_tick_ms,
        }
    }

    /// 缩放 32 位毫秒计数器（GetTickCount，内部经独立 32 位回绕展开与独立基准通道计算）
    #[inline]
    pub fn scale_tick_count_32(&self, real_tick_ms: u64) -> u32 {
        let unwrapped = self.tick32_unwrapper.advance(real_tick_ms as u32);
        let scaled = match self.tick32_channel.read() {
            Ok(channel) => channel.scale(unwrapped),
            Err(_) => unwrapped,
        };
        (scaled & 0xFFFF_FFFF) as u32
    }

    /// 缩放多媒体毫秒计时器（winmm timeGetTime）
    #[inline]
    pub fn scale_multimedia_32(&self, real_ms: u32) -> u32 {
        let unwrapped = self.multimedia_unwrapper.advance(real_ms);
        let scaled = match self.multimedia_channel.read() {
            Ok(channel) => channel.scale(unwrapped),
            Err(_) => unwrapped,
        };
        (scaled & 0xFFFF_FFFF) as u32
    }

    /// 按显式时钟域路由缩放
    #[inline]
    pub fn scale_for_domain(&self, domain: ClockDomain, real_val: u64) -> u64 {
        match domain {
            ClockDomain::HighResolutionMonotonic => self.scale_qpc(real_val),
            ClockDomain::SystemUptime => self.scale_tick_count_64(real_val),
            ClockDomain::MultimediaUptime => u64::from(self.scale_multimedia_32(real_val as u32)),
            ClockDomain::InterruptTime
            | ClockDomain::UnbiasedInterruptTime
            | ClockDomain::WallClock => real_val,
        }
    }

    /// 获取当前生效的倍率
    pub fn current_speed(&self) -> f64 {
        self.qpc_channel
            .read()
            .map(|ch| ch.current_speed())
            .unwrap_or(1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normal_speed_linear_scaling() {
        let ch = ClockChannel::new(1.0);
        assert_eq!(ch.scale(1000), 1000);
        assert_eq!(ch.scale(1500), 1500);
        assert_eq!(ch.scale(2000), 2000);
    }

    #[test]
    fn test_zero_baseline_is_valid_initialized_channel() {
        let mut ch = ClockChannel::new(2.0);
        ch.update_speed(0, 2.0);
        assert_eq!(ch.scale(100), 200);
        assert_eq!(ch.scale(250), 500);
    }

    #[test]
    fn test_32bit_wraparound_and_tick64_isolation() {
        let scaler = TimeScaler::new(2.0);
        // 模拟系统运行超过 49.7 天：GetTickCount64 > 2^32，而 32 位时钟即将回绕
        scaler.set_speed_all(10_000, 0x1_FFFF_FFF0, 0xFFFF_FFF0, 0xFFFF_FE00, 2.0);

        // 64 位通道正常按 2.0x 增长
        assert_eq!(scaler.scale_tick_count_64(0x2_0000_0020), 0x2_0000_0050);

        // 32 位通道跨越 0xFFFF_FFF0 -> 0x0000_0020 (+0x30ms 真实耗时 -> +0x60ms 虚拟耗时)
        // 不得被 Tick64 高位基准压制为 0
        let v32 = scaler.scale_tick_count_32(0x0000_0020);
        assert_eq!(v32, 0x0000_0050);

        // timeGetTime 独立域同样可分别缩放，不互相干扰
        let mm = scaler.scale_multimedia_32(0x0000_0010);
        assert_eq!(mm, 0xFFFF_FE00_u32.wrapping_add(0x210 * 2));
    }

    #[test]
    fn test_double_speed_scaling() {
        let mut ch = ClockChannel::new(2.0);
        ch.update_speed(1000, 2.0);
        assert_eq!(ch.scale(1000), 1000);
        assert_eq!(ch.scale(1500), 2000);
        assert_eq!(ch.scale(2000), 3000);
    }

    #[test]
    fn test_slow_motion_half_speed() {
        let mut ch = ClockChannel::new(0.5);
        ch.update_speed(1000, 0.5);
        assert_eq!(ch.scale(1000), 1000);
        assert_eq!(ch.scale(2000), 1500);
    }

    #[test]
    fn test_monotonicity_during_dynamic_speed_changes() {
        let mut ch = ClockChannel::new(1.0);
        ch.update_speed(1000, 1.0);

        let v1 = ch.scale(1500);
        assert_eq!(v1, 1500);

        // 切换为 5.0 倍速
        ch.update_speed(1500, 5.0);
        let v2 = ch.scale(1510);
        assert_eq!(v2, 1550);
        assert!(v2 >= v1);

        // 切换为暂停 (0.0x)
        ch.update_speed(1510, 0.0);
        let v3 = ch.scale(2000);
        assert_eq!(v3, 1550);
        assert!(v3 >= v2);

        // 切换为减速 0.1x
        ch.update_speed(2000, 0.1);
        let v4 = ch.scale(2100);
        assert_eq!(v4, 1560);
        assert!(v4 >= v3);
    }

    #[test]
    fn test_time_scaler_dual_channel() {
        let scaler = TimeScaler::new(2.0);
        scaler.set_speed(10000, 1000, 2.0);

        // QPC 通道两倍速
        assert_eq!(scaler.scale_qpc(10500), 11000);

        // TickCount 通道两倍速
        assert_eq!(scaler.scale_tick_count_64(1500), 2000);
        assert_eq!(scaler.scale_tick_count_32(1500), 2000);
    }
}

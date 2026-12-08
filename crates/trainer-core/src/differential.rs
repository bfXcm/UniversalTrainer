//! 状态跳变差分雷达（常态 -> 触发动作 -> 恢复常态）。
//!
//! 适用于未在界面显示具体数值的属性（如步行/冲刺移速档位、技能冷却计时器、增益前后的倍率）。
//! - 区分 `CooldownTimer`（冷却计时器：常态为 0 -> 施法 > 0 -> 冷却转完回 0，可归零）与 `AttackSpeed`（攻速/间隔，相对小幅调整）；
//! - 保留静止基准快照与第 2 步候选栈，支持 `undo_last_step()` 一键退回上一步重采。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::process::{MemoryRegionSummary, OwnedHandle, ProcessError};
use crate::snapshot::{DEFAULT_RAM_SNAPSHOT_BUDGET, RawMemorySnapshot, is_non_noise_f32};
use crate::{Address, ValueType};

const MAX_ACTIVE_CANDIDATES: usize = 200_000;

/// 状态跳变差分扫描的目标类型。
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum DifferentialTargetType {
    /// 移动速度档位或瞬时速度（如步行 600 -> 冲刺 900 -> 步行 600）
    MovementSpeed,
    /// 技能冷却剩余计时器（准备就绪 0.0 -> 释放技能后 >0.2s -> 冷却减小/结束）
    CooldownTimer,
    /// 攻击速度倍率或攻击间隔（0.05 ~ 30.0f，根据增减方向给相对建议）
    AttackSpeed,
    /// 跳跃初速度 / 垂直冲量（2.0 ~ 1800.0f）
    JumpVelocity,
    /// 基础属性倍率（0.5 ~ 2.5f，如常态 1.0 -> Buff 1.5 -> Buff 结束 1.0）
    StatMultiplier,
    /// 通用物理浮点状态量
    GenericPhysics,
}

impl DifferentialTargetType {
    pub const fn label(self) -> &'static str {
        match self {
            Self::MovementSpeed => "移动速度差分 (步行 -> 冲刺 -> 步行)",
            Self::CooldownTimer => "技能冷却计时差分 (就绪 0 -> 释放 CD -> 恢复)",
            Self::AttackSpeed => "攻击速度倍率/间隔差分",
            Self::JumpVelocity => "跳跃速度差分",
            Self::StatMultiplier => "属性增益倍率差分 (常态 -> Buff -> 结束)",
            Self::GenericPhysics => "通用物理浮点差分",
        }
    }

    /// 判断常态值是否可作为非零静态配置基准。
    pub fn is_plausible_baseline(self, val: f32) -> bool {
        if !val.is_finite() || val.is_nan() {
            return false;
        }
        match self {
            Self::MovementSpeed => (0.5..=3000.0).contains(&val),
            Self::CooldownTimer => (0.0..=0.05).contains(&val),
            Self::AttackSpeed => (0.05..=30.0).contains(&val),
            Self::JumpVelocity => (2.0..=1800.0).contains(&val),
            Self::StatMultiplier => (0.5..=2.5).contains(&val),
            Self::GenericPhysics => val.abs() >= 0.01 && val.abs() <= 100_000.0,
        }
    }

    /// 检查从常态到激活态的变化幅度是否符合目标语义。
    pub fn is_meaningful_transition(self, base: f32, active: f32) -> bool {
        let delta = active - base;
        match self {
            Self::MovementSpeed => delta > 0.5 || (delta.abs() > 0.05 && (base - 1.0).abs() < 0.25),
            Self::CooldownTimer => base.abs() <= 0.05 && (0.2..=600.0).contains(&active),
            Self::AttackSpeed => delta.abs() > 0.02,
            Self::JumpVelocity => delta > 0.5 || delta.abs() > 5.0,
            Self::StatMultiplier => delta.abs() > 0.05,
            Self::GenericPhysics => delta.abs() > 0.01,
        }
    }

    /// 允许 0 基线跳变（如静止时 Velocity=0 -> 奔跑时 >1.0，或技能就绪 CD=0 -> 施法后 >0.2s）。
    fn is_zero_baseline_transition(self, base: f32, active: f32) -> bool {
        if base.abs() >= 1e-4 {
            return false;
        }
        match self {
            Self::MovementSpeed => (1.0..=3000.0).contains(&active),
            Self::CooldownTimer => (0.2..=600.0).contains(&active),
            Self::JumpVelocity => (2.0..=1800.0).contains(&active),
            Self::GenericPhysics => active.abs() >= 0.1 && active.abs() <= 100_000.0,
            Self::AttackSpeed | Self::StatMultiplier => false,
        }
    }
}

/// 状态跳变差分候选记录。
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct DifferentialCandidate {
    pub address: Address,
    pub value_type: ValueType,
    pub initial_value: f32,
    pub active_value: f32,
    pub delta: f32,
    pub confidence_score: u8,
    pub description: String,
    pub suggested_boost: String,
}

/// 三步状态差分扫描器（支持撤销回退）。
#[derive(Clone, Debug)]
pub struct DifferentialRadar {
    pub target_type: DifferentialTargetType,
    baseline_records: Vec<(Address, f32)>,
    raw_baseline: Option<Arc<RawMemorySnapshot>>,
    raw_baseline_slots: usize,
    active_records: Vec<(Address, f32, f32)>,
    candidates: Vec<DifferentialCandidate>,
    step2_backup: Option<Vec<DifferentialCandidate>>,
    has_sampled_active: bool,
    max_baseline_cap: usize,
}

impl Default for DifferentialRadar {
    fn default() -> Self {
        Self::new(DifferentialTargetType::MovementSpeed)
    }
}

impl DifferentialRadar {
    pub fn new(target_type: DifferentialTargetType) -> Self {
        Self {
            target_type,
            baseline_records: Vec::new(),
            raw_baseline: None,
            raw_baseline_slots: 0,
            active_records: Vec::new(),
            candidates: Vec::new(),
            step2_backup: None,
            has_sampled_active: false,
            max_baseline_cap: MAX_ACTIVE_CANDIDATES,
        }
    }

    pub fn set_target_type(&mut self, target_type: DifferentialTargetType) {
        self.target_type = target_type;
        self.clear();
    }

    pub fn clear(&mut self) {
        self.baseline_records.clear();
        self.raw_baseline = None;
        self.raw_baseline_slots = 0;
        self.active_records.clear();
        self.candidates.clear();
        self.step2_backup = None;
        self.has_sampled_active = false;
    }

    /// 当前所处步骤：`0` 未采样，`1` 已采常态基准，`2` 已采触发态，`3` 已完成恢复态确证。
    pub fn current_step(&self) -> u8 {
        if self.step2_backup.is_some() {
            3
        } else if self.has_sampled_active {
            2
        } else if self.baseline_count() > 0 {
            1
        } else {
            0
        }
    }

    pub fn can_undo(&self) -> bool {
        self.step2_backup.is_some() || (self.has_sampled_active && self.baseline_count() > 0)
    }

    /// 撤销上一步采样：第 3 步退回第 2 步候选，第 2 步退回第 1 步常态基准。
    pub fn undo_last_step(&mut self) -> bool {
        if let Some(prev) = self.step2_backup.take() {
            self.candidates = prev;
            return true;
        }
        if self.has_sampled_active && self.baseline_count() > 0 {
            self.candidates.clear();
            self.active_records.clear();
            self.has_sampled_active = false;
            return true;
        }
        false
    }

    pub fn baseline_count(&self) -> usize {
        if self.raw_baseline.is_some() {
            self.raw_baseline_slots
        } else {
            self.baseline_records.len()
        }
    }

    pub fn candidates(&self) -> &[DifferentialCandidate] {
        &self.candidates
    }

    pub fn candidates_mut(&mut self) -> &mut Vec<DifferentialCandidate> {
        &mut self.candidates
    }

    /// 第 1 步：捕获目标进程可写内存常态基准快照。
    pub fn sample_baseline(&mut self, handle: &OwnedHandle) -> Result<usize, ProcessError> {
        self.sample_baseline_cancellable(handle, None)
    }

    pub fn sample_baseline_cancellable(
        &mut self,
        handle: &OwnedHandle,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<usize, ProcessError> {
        self.clear();
        let mut regions = handle.enumerate_memory_regions()?;
        regions.sort_by_key(|r| match r.region_type {
            0x20000 => 0,
            0x1000000 => 1,
            _ => 2,
        });
        let writable_regions: Vec<MemoryRegionSummary> = regions
            .into_iter()
            .filter(|r| {
                r.readable && r.writable && (r.region_type == 0x20000 || r.region_type == 0x1000000)
            })
            .collect();

        let snap = RawMemorySnapshot::capture(
            handle,
            &writable_regions,
            DEFAULT_RAM_SNAPSHOT_BUDGET,
            cancel_flag,
            None,
        )?;
        let slots = (snap.total_bytes() / 4) as usize;
        self.raw_baseline = Some(Arc::new(snap));
        self.raw_baseline_slots = slots;
        Ok(slots)
    }

    /// 从原始缓冲区采样常态基准（用于离线测试）。
    pub fn sample_baseline_from_buffer(&mut self, buffer: &[u8], base_addr: Address) -> usize {
        let mut count = 0;
        let mut i = 0;
        let allow_zero = self.target_type == DifferentialTargetType::CooldownTimer;
        while i + 4 <= buffer.len() && self.baseline_records.len() < self.max_baseline_cap {
            let val = f32::from_le_bytes([buffer[i], buffer[i + 1], buffer[i + 2], buffer[i + 3]]);
            if (allow_zero || val.abs() >= 1e-4) && self.target_type.is_plausible_baseline(val) {
                let addr = base_addr + i as u64;
                self.baseline_records.push((addr, val));
                count += 1;
            }
            i += 4;
        }
        count
    }

    /// 第 2 步：采样动作触发态并过滤符合变化特征的候选地址。
    pub fn sample_active(&mut self, handle: &OwnedHandle) -> Result<usize, ProcessError> {
        self.sample_active_cancellable(handle, None)
    }

    pub fn sample_active_cancellable(
        &mut self,
        handle: &OwnedHandle,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<usize, ProcessError> {
        self.active_records.clear();
        self.candidates.clear();
        self.step2_backup = None;
        self.has_sampled_active = true;

        if let Some(snap) = self.raw_baseline.clone() {
            let target_type = self.target_type;
            snap.for_each_chunk(|chunk_addr, old_buf| {
                if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire))
                    || self.candidates.len() >= MAX_ACTIVE_CANDIDATES
                {
                    return false;
                }
                let Ok(new_buf) = handle.read_memory(chunk_addr, old_buf.len()) else {
                    return true;
                };
                let len = old_buf.len().min(new_buf.len());
                let mut i = 0usize;
                while i + 4 <= len && self.candidates.len() < MAX_ACTIVE_CANDIDATES {
                    if old_buf[i..i + 4] == new_buf[i..i + 4] {
                        i += 4;
                        continue;
                    }
                    let base_val = f32::from_le_bytes([
                        old_buf[i],
                        old_buf[i + 1],
                        old_buf[i + 2],
                        old_buf[i + 3],
                    ]);
                    let active_val = f32::from_le_bytes([
                        new_buf[i],
                        new_buf[i + 1],
                        new_buf[i + 2],
                        new_buf[i + 3],
                    ]);
                    if !is_non_noise_f32(base_val) || !is_non_noise_f32(active_val) {
                        i += 4;
                        continue;
                    }

                    let is_config_transition = base_val.abs() >= 1e-4
                        && target_type.is_plausible_baseline(base_val)
                        && target_type.is_meaningful_transition(base_val, active_val);
                    let is_zero_transition =
                        target_type.is_zero_baseline_transition(base_val, active_val);

                    if is_config_transition || is_zero_transition {
                        let addr = chunk_addr + i as u64;
                        self.active_records.push((addr, base_val, active_val));
                        let base_conf = if is_config_transition
                            || target_type == DifferentialTargetType::CooldownTimer
                        {
                            65
                        } else {
                            45
                        };
                        let mut cand = self.build_candidate(addr, base_val, active_val, base_conf);
                        if is_zero_transition
                            && target_type != DifferentialTargetType::CooldownTimer
                        {
                            cand.description.push_str(" [0基线瞬时量]");
                        }
                        self.candidates.push(cand);
                    }
                    i += 4;
                }
                true
            })?;
        } else {
            let addrs: Vec<u64> = self.baseline_records.iter().map(|&(a, _)| a).collect();
            let read_map = handle.read_addresses_batched(&addrs, 4);

            for &(addr, base_val) in &self.baseline_records {
                let Some(bytes) = read_map.get(&addr) else {
                    continue;
                };
                if bytes.len() < 4 {
                    continue;
                }
                let active_val = f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                if !is_non_noise_f32(active_val) {
                    continue;
                }

                if self
                    .target_type
                    .is_meaningful_transition(base_val, active_val)
                {
                    self.active_records.push((addr, base_val, active_val));
                    let cand = self.build_candidate(addr, base_val, active_val, 65);
                    self.candidates.push(cand);
                }
            }
        }

        self.candidates
            .sort_by_key(|c| std::cmp::Reverse(c.confidence_score));
        Ok(self.candidates.len())
    }

    /// 从原始缓冲区采样动作触发态（用于离线测试）。
    pub fn sample_active_from_buffer(&mut self, buffer: &[u8], base_addr: Address) -> usize {
        self.active_records.clear();
        self.candidates.clear();
        self.step2_backup = None;
        self.has_sampled_active = true;

        for &(addr, base_val) in &self.baseline_records {
            if addr < base_addr {
                continue;
            }
            let offset = (addr - base_addr) as usize;
            if offset + 4 > buffer.len() {
                continue;
            }
            let active_val = f32::from_le_bytes([
                buffer[offset],
                buffer[offset + 1],
                buffer[offset + 2],
                buffer[offset + 3],
            ]);
            if !active_val.is_finite() || active_val.is_nan() {
                continue;
            }

            if self
                .target_type
                .is_meaningful_transition(base_val, active_val)
            {
                self.active_records.push((addr, base_val, active_val));
                let cand = self.build_candidate(addr, base_val, active_val, 65);
                self.candidates.push(cand);
            }
        }

        self.candidates
            .sort_by_key(|c| std::cmp::Reverse(c.confidence_score));
        self.candidates.len()
    }

    /// 第 3 步：采样恢复态，剔除单调递增计时器与未向常态回落的噪声地址。
    pub fn sample_restored(&mut self, handle: &OwnedHandle) -> Result<usize, ProcessError> {
        self.step2_backup = Some(self.candidates.clone());
        let mut confirmed = Vec::new();
        let addrs: Vec<u64> = self.candidates.iter().map(|c| c.address).collect();
        let read_map = handle.read_addresses_batched(&addrs, 4);

        for cand in &self.candidates {
            let Some(bytes) = read_map.get(&cand.address) else {
                continue;
            };
            if bytes.len() < 4 {
                continue;
            }
            let restored_val = f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            if !restored_val.is_finite() || restored_val.is_nan() {
                continue;
            }

            let initial_dist = (cand.active_value - cand.initial_value).abs();
            let return_dist = (restored_val - cand.initial_value).abs();

            if return_dist < initial_dist * 0.5 || return_dist < 0.1 {
                let mut updated = cand.clone();
                updated.confidence_score = (updated.confidence_score + 25).min(96);
                updated.description = format!("{} [已回落常态]", updated.description);
                confirmed.push(updated);
            }
        }

        confirmed.sort_by_key(|c| std::cmp::Reverse(c.confidence_score));
        self.candidates = confirmed;
        Ok(self.candidates.len())
    }

    /// 从原始缓冲区采样恢复态（用于离线测试）。
    pub fn sample_restored_from_buffer(&mut self, buffer: &[u8], base_addr: Address) -> usize {
        self.step2_backup = Some(self.candidates.clone());
        let mut confirmed = Vec::new();

        for cand in &self.candidates {
            if cand.address < base_addr {
                continue;
            }
            let offset = (cand.address - base_addr) as usize;
            if offset + 4 > buffer.len() {
                continue;
            }
            let restored_val = f32::from_le_bytes([
                buffer[offset],
                buffer[offset + 1],
                buffer[offset + 2],
                buffer[offset + 3],
            ]);
            if !restored_val.is_finite() || restored_val.is_nan() {
                continue;
            }

            let initial_dist = (cand.active_value - cand.initial_value).abs();
            let return_dist = (restored_val - cand.initial_value).abs();

            if return_dist < initial_dist * 0.5 || return_dist < 0.1 {
                let mut updated = cand.clone();
                updated.confidence_score = (updated.confidence_score + 25).min(96);
                updated.description = format!("{} [已回落常态]", updated.description);
                confirmed.push(updated);
            }
        }

        confirmed.sort_by_key(|c| std::cmp::Reverse(c.confidence_score));
        self.candidates = confirmed;
        self.candidates.len()
    }

    fn build_candidate(
        &self,
        address: Address,
        initial: f32,
        active: f32,
        base_confidence: u8,
    ) -> DifferentialCandidate {
        let delta = active - initial;
        let mut score = base_confidence;

        if address.is_multiple_of(8) {
            score = score.saturating_add(8);
        } else if address.is_multiple_of(4) {
            score = score.saturating_add(4);
        }

        match self.target_type {
            DifferentialTargetType::MovementSpeed => {
                if ((200.0..=1200.0).contains(&initial) && active > initial)
                    || ((0.95..=1.05).contains(&initial) && (active - 1.0).abs() > 0.05)
                {
                    score = score.saturating_add(12);
                }
            }
            DifferentialTargetType::CooldownTimer => {
                if initial.abs() < 1e-4 && (0.5..=120.0).contains(&active) {
                    score = score.saturating_add(15);
                }
            }
            DifferentialTargetType::JumpVelocity => {
                if (350.0..=900.0).contains(&initial) {
                    score = score.saturating_add(12);
                }
            }
            DifferentialTargetType::AttackSpeed => {
                if (0.1..=2.5).contains(&initial) {
                    score = score.saturating_add(12);
                }
            }
            DifferentialTargetType::StatMultiplier => {
                if (0.98..=1.02).contains(&initial) {
                    score = score.saturating_add(15);
                }
            }
            DifferentialTargetType::GenericPhysics => {}
        }

        let desc = format!(
            "{} @ 0x{:X} (常态: {:.2}, 触发: {:.2}, Δ: {:+.2})",
            self.target_type.label(),
            address,
            initial,
            active,
            delta
        );

        let suggested_boost = match self.target_type {
            DifferentialTargetType::CooldownTimer => "0.0".to_string(),
            DifferentialTargetType::AttackSpeed => {
                if active < initial && initial > 0.05 {
                    format!("{:.2}", (initial * 0.7).max(0.05))
                } else {
                    let ref_val = if initial.abs() > 0.05 {
                        initial
                    } else {
                        active
                    };
                    format!("{:.2}", ref_val * 1.5)
                }
            }
            _ => {
                let ref_val = if initial.abs() > 0.1 { initial } else { active };
                format!("{:.2}", ref_val * 1.5)
            }
        };

        DifferentialCandidate {
            address,
            value_type: ValueType::Float32,
            initial_value: initial,
            active_value: active,
            delta,
            confidence_score: score.min(95),
            description: desc,
            suggested_boost,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_differential_radar_stop_and_go_movement_speed_and_undo() {
        let mut radar = DifferentialRadar::new(DifferentialTargetType::MovementSpeed);

        let mut buffer_baseline = vec![0_u8; 0x100];
        buffer_baseline[0x00..0x04].copy_from_slice(&100.0_f32.to_le_bytes());
        buffer_baseline[0x1C..0x20].copy_from_slice(&600.0_f32.to_le_bytes());
        buffer_baseline[0x24..0x28].copy_from_slice(&1.0_f32.to_le_bytes());

        let base_addr = 0x10000;
        let count = radar.sample_baseline_from_buffer(&buffer_baseline, base_addr);
        assert!(count >= 3);
        assert_eq!(radar.current_step(), 1);

        let mut buffer_active = buffer_baseline.clone();
        buffer_active[0x1C..0x20].copy_from_slice(&900.0_f32.to_le_bytes());

        let active_count = radar.sample_active_from_buffer(&buffer_active, base_addr);
        assert!(active_count >= 1);
        assert_eq!(radar.current_step(), 2);
        let speed_cand = radar
            .candidates()
            .iter()
            .find(|c| c.address == base_addr + 0x1C)
            .expect("should find move speed candidate");
        assert_eq!(speed_cand.initial_value, 600.0);
        assert_eq!(speed_cand.active_value, 900.0);
        assert_eq!(speed_cand.suggested_boost, "900.00");

        let mut buffer_restored = buffer_active.clone();
        buffer_restored[0x1C..0x20].copy_from_slice(&600.0_f32.to_le_bytes());

        let final_count = radar.sample_restored_from_buffer(&buffer_restored, base_addr);
        assert!(final_count >= 1);
        assert_eq!(radar.current_step(), 3);
        let final_speed = &radar.candidates()[0];
        assert_eq!(final_speed.address, base_addr + 0x1C);
        assert!(final_speed.confidence_score >= 90);

        // 验证两步撤销：3 -> 2 -> 1
        assert!(radar.undo_last_step());
        assert_eq!(radar.current_step(), 2);
        assert!(radar.undo_last_step());
        assert_eq!(radar.current_step(), 1);
    }

    #[test]
    fn test_differential_radar_cooldown_zero_suggestion() {
        let mut radar = DifferentialRadar::new(DifferentialTargetType::CooldownTimer);
        let base_addr = 0x30000;
        let mut base = vec![0_u8; 0x20];
        base[0x08..0x0C].copy_from_slice(&0.0_f32.to_le_bytes());
        radar.sample_baseline_from_buffer(&base, base_addr);

        let mut active = base.clone();
        active[0x08..0x0C].copy_from_slice(&8.0_f32.to_le_bytes());
        assert_eq!(radar.sample_active_from_buffer(&active, base_addr), 1);
        assert_eq!(radar.candidates()[0].suggested_boost, "0.0");

        let mut restored = active.clone();
        restored[0x08..0x0C].copy_from_slice(&2.0_f32.to_le_bytes());
        assert_eq!(radar.sample_restored_from_buffer(&restored, base_addr), 1);
    }

    #[test]
    fn test_differential_radar_eliminates_non_restoring_monotonic_counters() {
        let mut radar = DifferentialRadar::new(DifferentialTargetType::MovementSpeed);
        let base_addr = 0x20000;
        let mut base = vec![0_u8; 0x40];
        base[0x00..0x04].copy_from_slice(&600.0_f32.to_le_bytes());
        base[0x10..0x14].copy_from_slice(&500.0_f32.to_le_bytes());

        radar.sample_baseline_from_buffer(&base, base_addr);

        let mut active = base.clone();
        active[0x00..0x04].copy_from_slice(&900.0_f32.to_le_bytes());
        active[0x10..0x14].copy_from_slice(&700.0_f32.to_le_bytes());
        assert_eq!(radar.sample_active_from_buffer(&active, base_addr), 2);

        let mut restored = active.clone();
        restored[0x00..0x04].copy_from_slice(&600.0_f32.to_le_bytes());
        restored[0x10..0x14].copy_from_slice(&950.0_f32.to_le_bytes());
        let remaining = radar.sample_restored_from_buffer(&restored, base_addr);
        assert_eq!(remaining, 1);
        assert_eq!(radar.candidates()[0].address, base_addr);
    }
}

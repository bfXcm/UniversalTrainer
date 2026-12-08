//! Unified Multi-Type Iterative Scanner, Objective Evidence Enricher & Safe Bisection Verifier.
//!
//! 核心能力：
//! - 统一承载已知精确数值（多类型独立配额并发初扫）与未知数值（全量 RAM + 磁盘溢出快照）采集；
//! - 支持自定义候选类型集合（覆盖 `Int8/UInt8/Int16/UInt16/Int32/Int64/Float32/Float64`）、对齐步长与 `ValueCodec`（线性缩放 / XOR）；
//! - 取消首轮模糊比对中的 `is_reasonable_value` 硬丢弃，不再误杀 `0.0` 静止移速、负值或放大存储变量；
//! - 支持 `Decreased`、`Increased`、`Unchanged`、`Changed`、`ReturnedToInitial`、`ExactNumber`、`Between`、`IncreasedBy`、`DecreasedBy`；
//! - 用客观可验证证据（`CandidateEvidence`：模块静态段归属、相邻同类型上限字段、后台自发跳动标记）替代虚构的 99% 置信度；
//! - 提供多步可撤销试改备份栈（`WriteBackupStack`）与安全二分法真值定位器（`BisectionSession`），在剩余多个候选时快速排除 UI 显示副本且自动还原误改内存。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::codec::{CodecRule, NumericValue, ValueCodec};
use crate::process::{MemoryRegionSummary, OwnedHandle, ProcessError};
use crate::smart_scan::{AttributePreset, PlayerAction, gentle_test_value};
use crate::snapshot::{
    DEFAULT_RAM_SNAPSHOT_BUDGET, RawMemorySnapshot, SNAPSHOT_READ_CHUNK_BYTES,
    float_display_range_from_f64, is_non_noise_f32, is_non_noise_f64,
};
use crate::{Address, ModuleInfo, ValueType};

const MAX_CANDIDATES_PER_TYPE: usize = 250_000;
const MAX_UNDO_SNAPSHOTS: usize = 6;
const MAX_BACKUP_RECORDS: usize = 32;

#[derive(Clone, Debug, Default)]
struct SnapshotSlot(Option<Arc<RawMemorySnapshot>>);

impl PartialEq for SnapshotSlot {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

/// 候选地址的客观可验证内存特征（绝不虚构语义标签）。
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct CandidateEvidence {
    /// 若该地址位于某已加载模块的静态数据段内，记录 `"ModuleName+0xRVA"`；否则为 `None`（动态堆区）。
    pub static_module_label: Option<String>,
    /// 若紧邻偏移（如 `+0x04` / `-0x04` / `+0x08`）存在同类型且 `>= 当前值` 的疑似上限字段，记录 `(相对偏移, 上限值)`。
    pub adjacent_cap: Option<(i64, f64)>,
    /// 在实时观察刷新期间，玩家未执行扫描动作时该地址是否仍在后台自行跳动（如计时器/帧插值噪声）。
    pub live_drifting: bool,
}

/// 扫描收敛过程中的单条候选记录。
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ActionScanRecord {
    pub address: Address,
    pub value_type: ValueType,
    pub initial_value: f64,
    pub previous_value: f64,
    pub current_value: f64,
    pub history: Vec<f64>,
    /// 仅作为内部客观排序权重（0..=100），界面优先展示 `evidence` 中的真实内存特征。
    pub confidence_score: u8,
    #[serde(default)]
    pub raw_bytes: [u8; 8],
    #[serde(default)]
    pub initial_raw_bytes: [u8; 8],
    #[serde(default)]
    pub evidence: CandidateEvidence,
}

impl ActionScanRecord {
    pub fn new(address: Address, value_type: ValueType, value: f64) -> Self {
        Self::with_raw(address, value_type, value, [0u8; 8])
    }

    pub fn with_raw(
        address: Address,
        value_type: ValueType,
        value: f64,
        raw_bytes: [u8; 8],
    ) -> Self {
        let mut score: u8 = 50;
        if address.is_multiple_of(8) {
            score = score.saturating_add(15);
        } else if address.is_multiple_of(4) {
            score = score.saturating_add(10);
        }
        Self {
            address,
            value_type,
            initial_value: value,
            previous_value: value,
            current_value: value,
            history: vec![value],
            confidence_score: score,
            raw_bytes,
            initial_raw_bytes: raw_bytes,
            evidence: CandidateEvidence::default(),
        }
    }

    /// 格式化数值变化轨迹（例如 `"100.0 → 75.0 → 100.0"`）。
    pub fn format_history(&self) -> String {
        if self.history.len() <= 1 {
            format!("{:.1}", self.current_value)
        } else {
            let items: Vec<String> = self
                .history
                .iter()
                .rev()
                .take(6)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .map(|v| format!("{:.1}", v))
                .collect();
            items.join(" → ")
        }
    }

    /// 按指定类型的自然可读格式展示当前值。
    pub fn format_current_typed(&self) -> String {
        crate::smart_scan::format_value_for_type(self.current_value, self.value_type)
    }
}

/// 单轮扫描历史摘要。
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ActionHistoryStep {
    pub round: usize,
    pub action: PlayerAction,
    pub exact_value: Option<f64>,
    pub count_before: usize,
    pub count_after: usize,
    pub description: String,
}

/// 统一多类型迭代扫描与特征标注引擎。
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ActionScanEngine {
    pub preset: AttributePreset,
    pub candidates: Vec<ActionScanRecord>,
    pub history_steps: Vec<ActionHistoryStep>,
    pub round: usize,
    pub max_initial_candidates: usize,
    /// 可选自定义扫描类型集合（为 `None` 时自动使用 `preset.candidate_types()`）。
    #[serde(default)]
    pub custom_types: Option<Vec<ValueType>>,
    /// 扫描对齐步长（默认 4 字节；若包含 1/2 字节类型会自动降为最小类型字节宽度）。
    #[serde(default = "default_alignment_step")]
    pub alignment_step: usize,
    /// 可选编解码规则（如 `×100` 放大存储、`0~1` 归一化、`2x` SMI 或已知 XOR32 掩码）。
    #[serde(default)]
    pub active_codec: Option<ValueCodec>,
    #[serde(skip)]
    previous_snapshots: Vec<Vec<ActionScanRecord>>,
    #[serde(skip)]
    raw_snapshot: SnapshotSlot,
    #[serde(skip)]
    undo_initial_snapshot: SnapshotSlot,
    #[serde(skip)]
    snapshot_slot_count: usize,
    #[serde(skip)]
    last_scanned_bytes: u64,
    #[serde(skip)]
    last_truncated: bool,
}

const fn default_alignment_step() -> usize {
    4
}

impl Default for ActionScanEngine {
    fn default() -> Self {
        Self::new(AttributePreset::HealthOrMana)
    }
}

impl ActionScanEngine {
    pub fn new(preset: AttributePreset) -> Self {
        Self {
            preset,
            candidates: Vec::new(),
            history_steps: Vec::new(),
            round: 0,
            max_initial_candidates: MAX_CANDIDATES_PER_TYPE,
            custom_types: None,
            alignment_step: 4,
            active_codec: None,
            previous_snapshots: Vec::new(),
            raw_snapshot: SnapshotSlot(None),
            undo_initial_snapshot: SnapshotSlot(None),
            snapshot_slot_count: 0,
            last_scanned_bytes: 0,
            last_truncated: false,
        }
    }

    pub fn effective_types(&self) -> Vec<ValueType> {
        if let Some(custom) = &self.custom_types
            && !custom.is_empty()
        {
            return custom.clone();
        }
        self.preset.candidate_types().to_vec()
    }

    pub fn effective_step(&self, types: &[ValueType]) -> usize {
        let min_type_size = types.iter().map(|t| t.byte_size()).min().unwrap_or(4);
        self.alignment_step.max(1).min(min_type_size).max(1)
    }

    pub fn is_active(&self) -> bool {
        self.round > 0 || !self.candidates.is_empty() || self.raw_snapshot.0.is_some()
    }

    pub fn has_raw_snapshot(&self) -> bool {
        self.raw_snapshot.0.is_some()
    }

    pub fn can_undo(&self) -> bool {
        !self.previous_snapshots.is_empty() || self.undo_initial_snapshot.0.is_some()
    }

    pub fn last_scanned_bytes(&self) -> u64 {
        self.last_scanned_bytes
    }

    pub fn was_truncated(&self) -> bool {
        self.last_truncated
    }

    pub fn is_disk_backed(&self) -> bool {
        self.raw_snapshot
            .0
            .as_ref()
            .is_some_and(|s| s.is_disk_backed())
    }

    pub fn reset(&mut self) {
        self.candidates.clear();
        self.history_steps.clear();
        self.round = 0;
        self.previous_snapshots.clear();
        self.raw_snapshot.0 = None;
        self.undo_initial_snapshot.0 = None;
        self.snapshot_slot_count = 0;
        self.last_scanned_bytes = 0;
        self.last_truncated = false;
    }

    pub fn candidate_count(&self) -> usize {
        if self.raw_snapshot.0.is_some() {
            self.snapshot_slot_count
        } else {
            self.candidates.len()
        }
    }

    pub fn start_scan(
        &mut self,
        handle: &OwnedHandle,
        preset: AttributePreset,
        initial_exact: Option<f64>,
    ) -> Result<usize, ProcessError> {
        self.start_scan_cancellable(handle, preset, initial_exact, None)
    }

    /// 支持外部取消令牌的初始扫描入口（全量模糊快照或多类型独立配额精确初扫）。
    pub fn start_scan_cancellable(
        &mut self,
        handle: &OwnedHandle,
        preset: AttributePreset,
        initial_exact: Option<f64>,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<usize, ProcessError> {
        self.reset();
        self.preset = preset;

        let mut regions = handle.enumerate_memory_regions()?;
        regions.sort_by_key(|r| match r.region_type {
            0x20000 => 0,   // MEM_PRIVATE
            0x1000000 => 1, // MEM_IMAGE (.data)
            _ => 2,
        });
        let writable_regions: Vec<MemoryRegionSummary> = regions
            .into_iter()
            .filter(|r| {
                r.readable && r.writable && (r.region_type == 0x20000 || r.region_type == 0x1000000)
            })
            .collect();

        let types = self.effective_types();
        let stride = self.effective_step(&types);
        let codec = self.active_codec.clone();

        // 1. 模糊初扫：捕获全量可写内存块快照
        let Some(exact) = initial_exact else {
            let snap = RawMemorySnapshot::capture(
                handle,
                &writable_regions,
                DEFAULT_RAM_SNAPSHOT_BUDGET,
                cancel_flag,
                None,
            )?;
            let total_bytes = snap.total_bytes();
            let slot_count =
                ((total_bytes / (stride as u64)) as usize).saturating_mul(types.len().max(1));
            let disk_note = if snap.is_disk_backed() {
                "，含磁盘临时缓存"
            } else {
                ""
            };
            self.last_scanned_bytes = total_bytes;
            self.snapshot_slot_count = slot_count;
            self.raw_snapshot.0 = Some(Arc::new(snap));
            self.round = 1;
            self.history_steps.push(ActionHistoryStep {
                round: 0,
                action: PlayerAction::Changed,
                exact_value: None,
                count_before: 0,
                count_after: slot_count,
                description: format!(
                    "初始快照: {} ({} MiB{})",
                    preset.short_name(),
                    total_bytes / (1024 * 1024),
                    disk_note
                ),
            });
            return Ok(slot_count);
        };

        // 2. 精确初扫：各候选类型独立配额，杜绝 Int32 抢满配额导致 Float32/Float64 饿死
        let per_type_cap = self.max_initial_candidates.max(10_000);
        let mut per_type_counts = vec![0usize; types.len()];
        let mut scanned_bytes = 0u64;
        let mut truncated = false;
        let float_range = float_display_range_from_f64(exact);

        for region in writable_regions {
            if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
                break;
            }
            let total_size = region.region_size as usize;
            let mut offset = 0usize;
            while offset < total_size {
                if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
                    break;
                }
                let remaining = total_size - offset;
                let base_chunk = remaining.min(SNAPSHOT_READ_CHUNK_BYTES);
                let read_len = remaining.min(base_chunk + 8);
                let chunk_addr = region.base_address + offset as u64;
                if let Ok(buffer) = handle.read_memory(chunk_addr, read_len) {
                    scanned_bytes = scanned_bytes.saturating_add(base_chunk as u64);
                    let scan_limit = base_chunk.min(buffer.len());

                    let mut i = 0usize;
                    while i < scan_limit {
                        for (t_idx, &vt) in types.iter().enumerate() {
                            if per_type_counts[t_idx] >= per_type_cap {
                                truncated = true;
                                continue;
                            }
                            let step_bytes = vt.byte_size();
                            // 按类型自然对齐过滤，消除错位乱码误报
                            if step_bytes >= 2
                                && !(chunk_addr + i as u64).is_multiple_of(step_bytes.min(4) as u64)
                            {
                                continue;
                            }
                            if i + step_bytes > buffer.len() {
                                continue;
                            }
                            let slice = &buffer[i..i + step_bytes];
                            if let Some((val, raw8)) = Self::match_exact_slice_with_codec(
                                slice,
                                vt,
                                exact,
                                float_range,
                                codec.as_ref(),
                            ) {
                                let addr = chunk_addr + i as u64;
                                self.candidates
                                    .push(ActionScanRecord::with_raw(addr, vt, val, raw8));
                                per_type_counts[t_idx] += 1;
                            }
                        }
                        i += stride;
                    }
                }
                offset += base_chunk;
            }
        }

        self.sort_candidates_objectively();
        self.last_scanned_bytes = scanned_bytes;
        self.last_truncated = truncated;
        self.round = 1;
        self.history_steps.push(ActionHistoryStep {
            round: 0,
            action: PlayerAction::ExactNumber,
            exact_value: Some(exact),
            count_before: 0,
            count_after: self.candidates.len(),
            description: format!("精确初采 ({exact})"),
        });

        Ok(self.candidates.len())
    }

    #[inline]
    fn match_exact_slice_with_codec(
        slice: &[u8],
        vt: ValueType,
        exact: f64,
        float_range: Option<(f64, f64)>,
        codec: Option<&ValueCodec>,
    ) -> Option<(f64, [u8; 8])> {
        if let Some(c) = codec
            && c.rule != CodecRule::Identity
        {
            let type_codec = ValueCodec::new(vt.to_storage_type(), c.rule.clone());
            let decoded = type_codec.decode(slice).ok()?.as_f64();
            if !decoded.is_finite() {
                return None;
            }
            let matched = if vt.is_float() || matches!(c.rule, CodecRule::Linear { .. }) {
                if let Some((lo, hi)) = float_range {
                    decoded >= lo && decoded <= hi
                } else {
                    (decoded - exact).abs() <= 1e-3
                }
            } else {
                exact.fract().abs() <= 1e-6 && (decoded - exact).abs() <= 0.5
            };
            if matched {
                let mut raw8 = [0u8; 8];
                raw8[..slice.len()].copy_from_slice(slice);
                return Some((decoded, raw8));
            }
            return None;
        }
        Self::match_exact_slice(slice, vt, exact, float_range)
    }

    #[inline]
    fn match_exact_slice(
        slice: &[u8],
        vt: ValueType,
        exact: f64,
        float_range: Option<(f64, f64)>,
    ) -> Option<(f64, [u8; 8])> {
        let mut raw8 = [0u8; 8];
        match vt {
            ValueType::Int8 => {
                if exact.fract().abs() > 1e-6 || exact < i8::MIN as f64 || exact > i8::MAX as f64 {
                    return None;
                }
                let v = slice[0] as i8;
                if v == exact.round() as i8 {
                    raw8[0] = slice[0];
                    Some((v as f64, raw8))
                } else {
                    None
                }
            }
            ValueType::UInt8 => {
                if exact.fract().abs() > 1e-6 || exact < 0.0 || exact > u8::MAX as f64 {
                    return None;
                }
                let v = slice[0];
                if v == exact.round() as u8 {
                    raw8[0] = v;
                    Some((v as f64, raw8))
                } else {
                    None
                }
            }
            ValueType::Int16 => {
                if exact.fract().abs() > 1e-6 || exact < i16::MIN as f64 || exact > i16::MAX as f64
                {
                    return None;
                }
                let v = i16::from_le_bytes(slice[0..2].try_into().ok()?);
                if v == exact.round() as i16 {
                    raw8[..2].copy_from_slice(&slice[0..2]);
                    Some((v as f64, raw8))
                } else {
                    None
                }
            }
            ValueType::UInt16 => {
                if exact.fract().abs() > 1e-6 || exact < 0.0 || exact > u16::MAX as f64 {
                    return None;
                }
                let v = u16::from_le_bytes(slice[0..2].try_into().ok()?);
                if v == exact.round() as u16 {
                    raw8[..2].copy_from_slice(&slice[0..2]);
                    Some((v as f64, raw8))
                } else {
                    None
                }
            }
            ValueType::Int32 => {
                if exact.fract().abs() > 1e-6 || exact < i32::MIN as f64 || exact > i32::MAX as f64
                {
                    return None;
                }
                let expected = exact.round() as i32;
                let v = i32::from_le_bytes(slice[0..4].try_into().ok()?);
                if v == expected {
                    raw8[..4].copy_from_slice(&slice[0..4]);
                    Some((v as f64, raw8))
                } else {
                    None
                }
            }
            ValueType::Int64 => {
                if exact.fract().abs() > 1e-6 {
                    return None;
                }
                let v = i64::from_le_bytes(slice[0..8].try_into().ok()?);
                let matched = ((v as f64 - exact).abs() <= 0.001 && v.abs() <= (1_i64 << 53))
                    || (v == exact as i64);
                if matched {
                    raw8.copy_from_slice(&slice[0..8]);
                    Some((v as f64, raw8))
                } else {
                    None
                }
            }
            ValueType::Float32 => {
                let (lo, hi) = float_range?;
                let f = f32::from_le_bytes(slice[0..4].try_into().ok()?);
                let f64v = f64::from(f);
                if is_non_noise_f32(f) && f64v >= lo && f64v <= hi {
                    raw8[..4].copy_from_slice(&slice[0..4]);
                    Some((f64v, raw8))
                } else {
                    None
                }
            }
            ValueType::Float64 => {
                let (lo, hi) = float_range?;
                let f = f64::from_le_bytes(slice[0..8].try_into().ok()?);
                if is_non_noise_f64(f) && f >= lo && f <= hi {
                    raw8.copy_from_slice(&slice[0..8]);
                    Some((f, raw8))
                } else {
                    None
                }
            }
        }
    }

    /// 供离线单元测试直接从缓冲区抽样。
    pub fn sample_from_buffer(
        &mut self,
        buffer: &[u8],
        base_addr: Address,
        vt: ValueType,
        exact: Option<f64>,
    ) {
        let step = vt.byte_size();
        let float_range = exact.and_then(float_display_range_from_f64);

        let mut i = 0;
        while i + step <= buffer.len() && self.candidates.len() < self.max_initial_candidates {
            if let Some(target) = exact {
                if let Some((val, raw8)) =
                    Self::match_exact_slice(&buffer[i..i + step], vt, target, float_range)
                {
                    let addr = base_addr + i as u64;
                    self.candidates
                        .push(ActionScanRecord::with_raw(addr, vt, val, raw8));
                }
            } else if let Some(val) = Self::parse_value_from_slice(&buffer[i..i + step], vt) {
                let non_noise = if vt.is_float() {
                    val.abs() >= 1e-4
                } else {
                    val != 0.0
                };
                if non_noise {
                    let mut raw8 = [0u8; 8];
                    raw8[..step].copy_from_slice(&buffer[i..i + step]);
                    let addr = base_addr + i as u64;
                    self.candidates
                        .push(ActionScanRecord::with_raw(addr, vt, val, raw8));
                }
            }
            i += step;
        }
    }

    pub fn apply_action(
        &mut self,
        handle: &OwnedHandle,
        action: PlayerAction,
        exact_value: Option<f64>,
    ) -> Result<usize, ProcessError> {
        self.apply_action_ext_cancellable(handle, action, exact_value, None, None)
    }

    pub fn apply_action_cancellable(
        &mut self,
        handle: &OwnedHandle,
        action: PlayerAction,
        exact_value: Option<f64>,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<usize, ProcessError> {
        self.apply_action_ext_cancellable(handle, action, exact_value, None, cancel_flag)
    }

    /// 完整支持区间上下界 `(primary_value, secondary_value)`、增减步长与回到初值筛选。
    pub fn apply_action_ext_cancellable(
        &mut self,
        handle: &OwnedHandle,
        action: PlayerAction,
        primary_value: Option<f64>,
        secondary_value: Option<f64>,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<usize, ProcessError> {
        let count_before = self.candidate_count();
        let float_range = primary_value.and_then(float_display_range_from_f64);
        let mut next_candidates = Vec::new();
        let mut truncated = false;
        let codec = self.active_codec.clone();

        if let Some(snap) = self.raw_snapshot.0.take() {
            // 从第 0 轮全量原始块快照流式对比目标进程实时内存（不硬丢弃 0 基线或范围外缩放值）
            self.undo_initial_snapshot.0 = Some(Arc::clone(&snap));
            let types = self.effective_types();
            let stride = self.effective_step(&types);
            let per_type_cap = self.max_initial_candidates.max(10_000);
            let mut per_type_counts = vec![0usize; types.len()];
            let mut scanned_bytes = 0u64;

            snap.for_each_chunk(|chunk_addr, old_buf| {
                if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
                    return false;
                }
                let Ok(new_buf) = handle.read_memory(chunk_addr, old_buf.len()) else {
                    return true;
                };
                let len = old_buf.len().min(new_buf.len());
                scanned_bytes = scanned_bytes.saturating_add(len as u64);

                let mut i = 0usize;
                while i < len {
                    for (t_idx, &vt) in types.iter().enumerate() {
                        if per_type_counts[t_idx] >= per_type_cap {
                            truncated = true;
                            continue;
                        }
                        let step = vt.byte_size();
                        if step >= 2 && !(chunk_addr + i as u64).is_multiple_of(step.min(4) as u64)
                        {
                            continue;
                        }
                        if i + step > len {
                            continue;
                        }
                        let old_slice = &old_buf[i..i + step];
                        let new_slice = &new_buf[i..i + step];

                        if matches!(
                            action,
                            PlayerAction::Decreased
                                | PlayerAction::Increased
                                | PlayerAction::Changed
                                | PlayerAction::IncreasedBy
                                | PlayerAction::DecreasedBy
                        ) && old_slice == new_slice
                        {
                            continue;
                        }

                        let Some(old_val) =
                            Self::decode_slice_with_codec(old_slice, vt, codec.as_ref())
                        else {
                            continue;
                        };
                        let Some(new_val) =
                            Self::decode_slice_with_codec(new_slice, vt, codec.as_ref())
                        else {
                            continue;
                        };

                        if vt.is_float() {
                            let old_ok = old_val == 0.0 || old_val.abs() >= 1e-4;
                            let new_ok = new_val == 0.0 || new_val.abs() >= 1e-4;
                            if !old_ok || !new_ok {
                                continue;
                            }
                        }

                        let matched = if action == PlayerAction::ExactNumber {
                            primary_value.is_some_and(|t| {
                                Self::match_exact_slice_with_codec(
                                    new_slice,
                                    vt,
                                    t,
                                    float_range,
                                    codec.as_ref(),
                                )
                                .is_some()
                            })
                        } else {
                            Self::evaluate_action_match_full(
                                old_slice,
                                old_slice,
                                new_slice,
                                old_val,
                                old_val,
                                new_val,
                                vt,
                                action,
                                primary_value,
                                secondary_value,
                                codec.is_some(),
                            )
                        };

                        if matched {
                            let mut init8 = [0u8; 8];
                            let mut raw8 = [0u8; 8];
                            init8[..step].copy_from_slice(old_slice);
                            raw8[..step].copy_from_slice(new_slice);
                            let mut rec = ActionScanRecord::with_raw(
                                chunk_addr + i as u64,
                                vt,
                                old_val,
                                raw8,
                            );
                            rec.initial_raw_bytes = init8;
                            rec.previous_value = old_val;
                            rec.current_value = new_val;
                            rec.history.push(new_val);
                            rec.confidence_score =
                                Self::compute_objective_rank_score(&rec, self.preset);
                            next_candidates.push(rec);
                            per_type_counts[t_idx] += 1;
                        }
                    }
                    i += stride;
                }
                true
            })?;
            self.last_scanned_bytes = scanned_bytes;
        } else {
            self.undo_initial_snapshot.0 = None;
            self.previous_snapshots.push(self.candidates.clone());
            if self.previous_snapshots.len() > MAX_UNDO_SNAPSHOTS {
                self.previous_snapshots.remove(0);
            }

            next_candidates.reserve(self.candidates.len());
            let addrs: Vec<u64> = self.candidates.iter().map(|c| c.address).collect();
            let read_map = handle.read_addresses_batched(&addrs, 8);

            for cand in &self.candidates {
                if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
                    break;
                }
                let byte_len = cand.value_type.byte_size();
                let Some(bytes) = read_map.get(&cand.address) else {
                    continue;
                };
                if bytes.len() < byte_len {
                    continue;
                }

                let Some(new_val) = Self::decode_slice_with_codec(
                    &bytes[..byte_len],
                    cand.value_type,
                    codec.as_ref(),
                ) else {
                    continue;
                };

                let matches = if action == PlayerAction::ExactNumber {
                    primary_value.is_some_and(|t| {
                        Self::match_exact_slice_with_codec(
                            &bytes[..byte_len],
                            cand.value_type,
                            t,
                            float_range,
                            codec.as_ref(),
                        )
                        .is_some()
                    })
                } else {
                    Self::evaluate_action_match_full(
                        &cand.initial_raw_bytes[..byte_len],
                        &cand.raw_bytes[..byte_len],
                        &bytes[..byte_len],
                        cand.initial_value,
                        cand.current_value,
                        new_val,
                        cand.value_type,
                        action,
                        primary_value,
                        secondary_value,
                        codec.is_some(),
                    )
                };

                if matches {
                    let mut updated = cand.clone();
                    updated.previous_value = cand.current_value;
                    updated.current_value = new_val;
                    updated.raw_bytes = [0u8; 8];
                    updated.raw_bytes[..byte_len].copy_from_slice(&bytes[..byte_len]);
                    updated.history.push(new_val);
                    // 用户显式执行筛选通过后重置后台自发跳动标记，留待后续静止观察重新检验
                    updated.evidence.live_drifting = false;
                    updated.confidence_score =
                        Self::compute_objective_rank_score(&updated, self.preset);
                    next_candidates.push(updated);
                }
            }
        }

        self.candidates = next_candidates;
        self.sort_candidates_objectively();
        self.last_truncated = truncated;
        let count_after = self.candidates.len();

        let step_desc = match action {
            PlayerAction::Decreased => format!("第{}轮 减少", self.round),
            PlayerAction::Increased => format!("第{}轮 增加", self.round),
            PlayerAction::Unchanged => format!("第{}轮 未变", self.round),
            PlayerAction::Changed => format!("第{}轮 变动", self.round),
            PlayerAction::ReturnedToInitial => format!("第{}轮 回初值", self.round),
            PlayerAction::ExactNumber => {
                format!("第{}轮 ={}", self.round, primary_value.unwrap_or(0.0))
            }
            PlayerAction::Between => format!(
                "第{}轮 [{}..{}]",
                self.round,
                primary_value.unwrap_or(0.0),
                secondary_value.unwrap_or(0.0)
            ),
            PlayerAction::IncreasedBy => {
                format!("第{}轮 +{}", self.round, primary_value.unwrap_or(0.0))
            }
            PlayerAction::DecreasedBy => {
                format!("第{}轮 -{}", self.round, primary_value.unwrap_or(0.0))
            }
        };

        self.history_steps.push(ActionHistoryStep {
            round: self.round,
            action,
            exact_value: primary_value,
            count_before,
            count_after,
            description: step_desc,
        });

        self.round += 1;
        Ok(count_after)
    }

    /// 对当前排名前 `max_inspect` 的候选补充真实可验证特征（模块静态段归属 + 相邻上限字段检测），并重新按客观质量排序。
    pub fn enrich_top_candidates_live(
        &mut self,
        handle: &OwnedHandle,
        modules: &[ModuleInfo],
        max_inspect: usize,
    ) {
        if self.candidates.is_empty() {
            return;
        }
        let inspect_n = self.candidates.len().min(max_inspect);
        for cand in &mut self.candidates[..inspect_n] {
            cand.evidence.static_module_label = modules
                .iter()
                .find(|m| cand.address >= m.base_address && cand.address < m.base_address + m.size)
                .map(|m| format!("{}+0x{:X}", m.name, cand.address - m.base_address));

            // 探测相邻 ±4 / ±8 字节是否存在同类型疑似上限（例如 Current=75, +0x04 Max=100）
            let size = cand.value_type.byte_size() as i64;
            if matches!(size, 2 | 4 | 8) && cand.current_value > 0.0 {
                let mut found_cap = None;
                for &delta_off in &[size, -size, size * 2] {
                    let neighbor_addr = (cand.address as i128 + delta_off as i128) as u64;
                    if let Ok(bytes) = handle.read_memory(neighbor_addr, size as usize)
                        && let Some(nv) = Self::decode_slice_with_codec(
                            &bytes,
                            cand.value_type,
                            self.active_codec.as_ref(),
                        )
                        && nv >= cand.current_value
                        && nv <= (cand.current_value * 20.0).max(cand.current_value + 1000.0)
                    {
                        found_cap = Some((delta_off, nv));
                        break;
                    }
                }
                cand.evidence.adjacent_cap = found_cap;
            }
            cand.confidence_score = Self::compute_objective_rank_score(cand, self.preset);
        }
        self.sort_candidates_objectively();
    }

    /// 实时刷新前 `limit` 个可见候选的当前值；若数值在玩家未点击筛选时自行跳变，标记 `live_drifting` 以帮助玩家一眼识别背景计时器噪点。
    pub fn refresh_visible_candidates_live(&mut self, handle: &OwnedHandle, limit: usize) {
        if self.candidates.is_empty() || limit == 0 {
            return;
        }
        let count = self.candidates.len().min(limit);
        let addrs: Vec<u64> = self.candidates[..count].iter().map(|c| c.address).collect();
        let read_map = handle.read_addresses_batched(&addrs, 8);
        let codec = self.active_codec.clone();

        for cand in &mut self.candidates[..count] {
            let len = cand.value_type.byte_size();
            if let Some(bytes) = read_map.get(&cand.address)
                && bytes.len() >= len
                && let Some(live_val) =
                    Self::decode_slice_with_codec(&bytes[..len], cand.value_type, codec.as_ref())
                && (live_val - cand.current_value).abs() > 1e-3
            {
                cand.evidence.live_drifting = true;
                cand.current_value = live_val;
                cand.raw_bytes[..len].copy_from_slice(&bytes[..len]);
            }
        }
    }

    fn compute_objective_rank_score(cand: &ActionScanRecord, preset: AttributePreset) -> u8 {
        let mut score: i32 = 50;
        if cand.address.is_multiple_of(8) {
            score += 10;
        } else if cand.address.is_multiple_of(4) {
            score += 8;
        }
        if cand.evidence.static_module_label.is_some() {
            score += 15;
        }
        if cand.evidence.adjacent_cap.is_some() {
            score += 15;
        }
        if preset.is_reasonable_value(cand.current_value) {
            score += 10;
        } else {
            score -= 15;
        }
        if cand.evidence.live_drifting {
            score -= 25;
        }
        score.clamp(5, 98) as u8
    }

    fn sort_candidates_objectively(&mut self) {
        self.candidates.sort_by(|a, b| {
            a.evidence
                .live_drifting
                .cmp(&b.evidence.live_drifting)
                .then_with(|| b.confidence_score.cmp(&a.confidence_score))
                .then_with(|| a.address.cmp(&b.address))
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_action_match_full(
        init_slice: &[u8],
        old_slice: &[u8],
        new_slice: &[u8],
        init_val: f64,
        old_val: f64,
        new_val: f64,
        vt: ValueType,
        action: PlayerAction,
        primary_value: Option<f64>,
        secondary_value: Option<f64>,
        has_custom_codec: bool,
    ) -> bool {
        if !has_custom_codec
            && vt == ValueType::Int64
            && old_slice.len() >= 8
            && new_slice.len() >= 8
            && init_slice.len() >= 8
            && old_slice.iter().any(|&b| b != 0)
        {
            let init_i = i64::from_le_bytes(init_slice[..8].try_into().unwrap());
            let a = i64::from_le_bytes(old_slice[..8].try_into().unwrap());
            let b = i64::from_le_bytes(new_slice[..8].try_into().unwrap());
            return match action {
                PlayerAction::Decreased => b < a,
                PlayerAction::Increased => b > a,
                PlayerAction::Unchanged => b == a,
                PlayerAction::Changed => b != a,
                PlayerAction::ReturnedToInitial => b == init_i,
                PlayerAction::ExactNumber => {
                    primary_value.is_some_and(|t| t.fract().abs() < 1e-6 && b == t as i64)
                }
                PlayerAction::Between => primary_value
                    .zip(secondary_value)
                    .is_some_and(|(lo, hi)| (b as f64) >= lo.min(hi) && (b as f64) <= lo.max(hi)),
                PlayerAction::IncreasedBy => {
                    primary_value.is_some_and(|d| b.saturating_sub(a) == d.round() as i64)
                }
                PlayerAction::DecreasedBy => {
                    primary_value.is_some_and(|d| a.saturating_sub(b) == d.round() as i64)
                }
            };
        }

        match action {
            PlayerAction::ReturnedToInitial => {
                Self::evaluate_action_match(init_val, new_val, PlayerAction::Unchanged, None)
            }
            PlayerAction::Between => {
                if let (Some(a), Some(b)) = (primary_value, secondary_value) {
                    new_val.is_finite() && new_val >= a.min(b) && new_val <= a.max(b)
                } else {
                    false
                }
            }
            PlayerAction::IncreasedBy => {
                if let Some(delta) = primary_value {
                    let eps = if vt.is_float() {
                        (delta.abs() * 0.02).max(1e-3)
                    } else {
                        1e-4
                    };
                    new_val.is_finite() && ((new_val - old_val) - delta).abs() <= eps
                } else {
                    false
                }
            }
            PlayerAction::DecreasedBy => {
                if let Some(delta) = primary_value {
                    let eps = if vt.is_float() {
                        (delta.abs() * 0.02).max(1e-3)
                    } else {
                        1e-4
                    };
                    new_val.is_finite() && ((old_val - new_val) - delta).abs() <= eps
                } else {
                    false
                }
            }
            other => Self::evaluate_action_match(old_val, new_val, other, primary_value),
        }
    }

    pub fn evaluate_action_match(
        old_val: f64,
        new_val: f64,
        action: PlayerAction,
        exact_value: Option<f64>,
    ) -> bool {
        if !new_val.is_finite() || new_val.is_nan() {
            return false;
        }

        const EPSILON: f64 = 0.001;
        match action {
            PlayerAction::Decreased => new_val < old_val - EPSILON,
            PlayerAction::Increased => new_val > old_val + EPSILON,
            PlayerAction::Unchanged | PlayerAction::ReturnedToInitial => {
                (new_val - old_val).abs() <= EPSILON
            }
            PlayerAction::Changed => (new_val - old_val).abs() > EPSILON,
            PlayerAction::ExactNumber => {
                exact_value.is_some_and(|target| (new_val - target).abs() <= EPSILON)
            }
            PlayerAction::Between => false,
            PlayerAction::IncreasedBy => {
                exact_value.is_some_and(|d| ((new_val - old_val) - d).abs() <= EPSILON)
            }
            PlayerAction::DecreasedBy => {
                exact_value.is_some_and(|d| ((old_val - new_val) - d).abs() <= EPSILON)
            }
        }
    }

    /// 撤销最近一次动作筛选，恢复上一轮候选列表或第 0 轮全量原始块快照。
    pub fn undo_last_step(&mut self) -> bool {
        if let Some(prev) = self.previous_snapshots.pop() {
            self.candidates = prev;
            self.history_steps.pop();
            self.round = self.round.saturating_sub(1).max(1);
            true
        } else if let Some(snap) = self.undo_initial_snapshot.0.take() {
            self.candidates.clear();
            self.raw_snapshot.0 = Some(snap);
            self.history_steps.pop();
            self.round = 1;
            true
        } else {
            false
        }
    }

    pub fn decode_slice_with_codec(
        bytes: &[u8],
        vt: ValueType,
        codec: Option<&ValueCodec>,
    ) -> Option<f64> {
        if let Some(c) = codec
            && c.rule != CodecRule::Identity
        {
            let tc = ValueCodec::new(vt.to_storage_type(), c.rule.clone());
            let v = tc.decode(bytes).ok()?.as_f64();
            return v.is_finite().then_some(v);
        }
        Self::parse_value_from_slice(bytes, vt)
    }

    pub fn encode_value_with_codec(
        display_val: f64,
        vt: ValueType,
        codec: Option<&ValueCodec>,
    ) -> Option<Vec<u8>> {
        if !display_val.is_finite() {
            return None;
        }
        if let Some(c) = codec
            && c.rule != CodecRule::Identity
        {
            let tc = ValueCodec::new(vt.to_storage_type(), c.rule.clone());
            let num = match vt {
                ValueType::Int8 | ValueType::Int16 | ValueType::Int32 | ValueType::Int64 => {
                    NumericValue::Integer(display_val.round() as i64)
                }
                ValueType::UInt8 | ValueType::UInt16 => {
                    if display_val < 0.0 {
                        return None;
                    }
                    NumericValue::Unsigned(display_val.round() as u64)
                }
                ValueType::Float32 | ValueType::Float64 => NumericValue::Float(display_val),
            };
            return tc.encode(&num).ok();
        }

        match vt {
            ValueType::Int8 => Some(vec![
                display_val.round().clamp(i8::MIN as f64, i8::MAX as f64) as i8 as u8,
            ]),
            ValueType::UInt8 => Some(vec![display_val.round().clamp(0.0, u8::MAX as f64) as u8]),
            ValueType::Int16 => Some(
                (display_val.round().clamp(i16::MIN as f64, i16::MAX as f64) as i16)
                    .to_le_bytes()
                    .to_vec(),
            ),
            ValueType::UInt16 => Some(
                (display_val.round().clamp(0.0, u16::MAX as f64) as u16)
                    .to_le_bytes()
                    .to_vec(),
            ),
            ValueType::Int32 => Some(
                (display_val.round().clamp(i32::MIN as f64, i32::MAX as f64) as i32)
                    .to_le_bytes()
                    .to_vec(),
            ),
            ValueType::Int64 => Some((display_val.round() as i64).to_le_bytes().to_vec()),
            ValueType::Float32 => Some((display_val as f32).to_le_bytes().to_vec()),
            ValueType::Float64 => Some(display_val.to_le_bytes().to_vec()),
        }
    }

    pub fn parse_value_from_slice(bytes: &[u8], vt: ValueType) -> Option<f64> {
        match vt {
            ValueType::Int8 => (!bytes.is_empty()).then(|| (bytes[0] as i8) as f64),
            ValueType::UInt8 => (!bytes.is_empty()).then(|| bytes[0] as f64),
            ValueType::Int16 => (bytes.len() >= 2)
                .then(|| i16::from_le_bytes(bytes[0..2].try_into().unwrap()) as f64),
            ValueType::UInt16 => (bytes.len() >= 2)
                .then(|| u16::from_le_bytes(bytes[0..2].try_into().unwrap()) as f64),
            ValueType::Int32 => (bytes.len() >= 4)
                .then(|| i32::from_le_bytes(bytes[0..4].try_into().unwrap()) as f64),
            ValueType::Float32 => {
                if bytes.len() >= 4 {
                    let f = f32::from_le_bytes(bytes[0..4].try_into().ok()?);
                    f.is_finite().then_some(f as f64)
                } else {
                    None
                }
            }
            ValueType::Int64 => (bytes.len() >= 8)
                .then(|| i64::from_le_bytes(bytes[0..8].try_into().unwrap()) as f64),
            ValueType::Float64 => {
                if bytes.len() >= 8 {
                    let f = f64::from_le_bytes(bytes[0..8].try_into().ok()?);
                    f.is_finite().then_some(f)
                } else {
                    None
                }
            }
        }
    }
}

/// 单条内存试改备份记录（用于多步安全撤销）。
#[derive(Clone, Debug, PartialEq)]
pub struct WriteBackupRecord {
    pub pid: u32,
    pub address: Address,
    pub original_bytes: Vec<u8>,
    pub label: String,
}

/// 多步内存试改备份栈（最多保存 32 次试改，支持逐条撤销或一键全部还原）。
#[derive(Clone, Debug, Default)]
pub struct WriteBackupStack {
    records: Vec<WriteBackupRecord>,
}

impl WriteBackupStack {
    pub fn push(&mut self, rec: WriteBackupRecord) {
        if self.records.len() >= MAX_BACKUP_RECORDS {
            self.records.remove(0);
        }
        self.records.push(rec);
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn clear(&mut self) {
        self.records.clear();
    }

    pub fn revert_last(&mut self, handle: &OwnedHandle) -> Result<String, ProcessError> {
        let Some(rec) = self.records.pop() else {
            return Ok(String::from("没有可撤销的试改记录"));
        };
        handle.write_memory(rec.address, &rec.original_bytes)?;
        Ok(format!("已恢复 {} 原始内存字节", rec.label))
    }

    pub fn revert_all(&mut self, handle: &OwnedHandle) -> usize {
        let mut restored = 0usize;
        while let Some(rec) = self.records.pop() {
            if handle
                .write_memory(rec.address, &rec.original_bytes)
                .is_ok()
            {
                restored += 1;
            }
        }
        restored
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BisectionOutcome {
    /// 游戏内数值已产生变化 -> 真值位于当前试改的前半批，还原其余并保留前半批
    TookEffect,
    /// 游戏内无变化（或仅改了无关缓存）-> 立即还原当前前半批原始字节，并切换到后半批
    NoEffect,
}

/// 安全二分法定位真值会话：
/// 当收敛剩余 2..=64 个候选（含 UI 显示副本与真实逻辑变量）时，
/// 自动备份并温和试改当前池的一半地址，通过 1~6 次二分点击精准锁定唯一真实地址，且全程零残留还原误改地址。
#[derive(Clone, Debug)]
pub struct BisectionSession {
    remaining: Vec<ActionScanRecord>,
    active_backups: Vec<(Address, Vec<u8>)>,
    codec: Option<ValueCodec>,
    step: usize,
    applied: bool,
}

impl BisectionSession {
    pub fn start(candidates: Vec<ActionScanRecord>, codec: Option<ValueCodec>) -> Option<Self> {
        if candidates.len() < 2 {
            return None;
        }
        let capped: Vec<ActionScanRecord> = candidates.into_iter().take(64).collect();
        Some(Self {
            remaining: capped,
            active_backups: Vec::new(),
            codec,
            step: 1,
            applied: false,
        })
    }

    pub fn remaining(&self) -> &[ActionScanRecord] {
        &self.remaining
    }

    pub fn step(&self) -> usize {
        self.step
    }

    pub fn is_applied(&self) -> bool {
        self.applied
    }

    pub fn is_resolved(&self) -> bool {
        self.remaining.len() <= 1
    }

    pub fn active_half_len(&self) -> usize {
        (self.remaining.len() / 2).max(1)
    }

    /// 备份并温和试改当前候选池的前半部分。
    pub fn apply_test_to_first_half(
        &mut self,
        handle: &OwnedHandle,
    ) -> Result<usize, ProcessError> {
        self.restore_active_backups(handle);
        if self.remaining.len() <= 1 {
            return Ok(0);
        }
        let mid = self.active_half_len();
        let mut modified = 0usize;

        for cand in &self.remaining[..mid] {
            let size = cand.value_type.byte_size();
            let Ok(orig) = handle.read_memory(cand.address, size) else {
                continue;
            };
            let cur = ActionScanEngine::decode_slice_with_codec(
                &orig,
                cand.value_type,
                self.codec.as_ref(),
            )
            .unwrap_or(cand.current_value);
            let gentle_str = gentle_test_value(cur, cand.value_type);
            let Ok(test_f64) = gentle_str.parse::<f64>() else {
                continue;
            };
            let Some(new_bytes) = ActionScanEngine::encode_value_with_codec(
                test_f64,
                cand.value_type,
                self.codec.as_ref(),
            ) else {
                continue;
            };
            if handle.write_memory(cand.address, &new_bytes).is_ok() {
                self.active_backups.push((cand.address, orig));
                modified += 1;
            }
        }
        self.applied = modified > 0;
        Ok(modified)
    }

    /// 记录玩家在游戏内的观察结果：无论生效与否，均先恢复原字节保证零内存污染，再缩减一半候选池。
    pub fn record_outcome(&mut self, handle: &OwnedHandle, outcome: BisectionOutcome) -> usize {
        self.restore_active_backups(handle);
        if self.remaining.len() <= 1 {
            return self.remaining.len();
        }
        let mid = self.active_half_len();
        match outcome {
            BisectionOutcome::TookEffect => {
                self.remaining.truncate(mid);
            }
            BisectionOutcome::NoEffect => {
                self.remaining = self.remaining.split_off(mid);
            }
        }
        self.step += 1;
        self.remaining.len()
    }

    /// 退出二分试改并无条件还原所有已试改地址的原始字节。
    pub fn abort_and_restore(&mut self, handle: &OwnedHandle) {
        self.restore_active_backups(handle);
    }

    fn restore_active_backups(&mut self, handle: &OwnedHandle) {
        for (addr, orig) in self.active_backups.drain(..).rev() {
            let _ = handle.write_memory(addr, &orig);
        }
        self.applied = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_action_transition_evaluation() {
        assert!(ActionScanEngine::evaluate_action_match(
            100.0,
            85.0,
            PlayerAction::Decreased,
            None
        ));
        assert!(!ActionScanEngine::evaluate_action_match(
            100.0,
            105.0,
            PlayerAction::Decreased,
            None
        ));
        assert!(ActionScanEngine::evaluate_action_match(
            85.0,
            100.0,
            PlayerAction::Increased,
            None
        ));
        assert!(ActionScanEngine::evaluate_action_match(
            100.0,
            100.0,
            PlayerAction::Unchanged,
            None
        ));
        assert!(ActionScanEngine::evaluate_action_match(
            100.0,
            105.0,
            PlayerAction::Changed,
            None
        ));
        assert!(ActionScanEngine::evaluate_action_match(
            100.0,
            250.0,
            PlayerAction::ExactNumber,
            Some(250.0)
        ));
    }

    #[test]
    fn test_action_scan_record_history_format() {
        let mut record = ActionScanRecord::new(0x140001000, ValueType::Float32, 100.0);
        assert_eq!(record.format_history(), "100.0");

        record.current_value = 80.0;
        record.history.push(80.0);
        assert_eq!(record.format_history(), "100.0 → 80.0");

        record.current_value = 120.0;
        record.history.push(120.0);
        assert_eq!(record.format_history(), "100.0 → 80.0 → 120.0");
    }

    #[test]
    fn test_sample_from_buffer_and_filtering() {
        let mut engine = ActionScanEngine::new(AttributePreset::HealthOrMana);
        let mut buf = Vec::new();
        buf.extend_from_slice(&100.0_f32.to_le_bytes());
        buf.extend_from_slice(&50.0_f32.to_le_bytes());
        buf.extend_from_slice(&200.0_f32.to_le_bytes());

        engine.sample_from_buffer(&buf, 0x1000, ValueType::Float32, None);
        assert_eq!(engine.candidates.len(), 3);
        assert_eq!(engine.candidates[0].current_value, 100.0);
    }

    #[test]
    fn test_undo_last_step() {
        let mut engine = ActionScanEngine::new(AttributePreset::HealthOrMana);
        engine
            .candidates
            .push(ActionScanRecord::new(0x1000, ValueType::Float32, 100.0));
        engine
            .candidates
            .push(ActionScanRecord::new(0x1004, ValueType::Float32, 200.0));
        engine.round = 1;

        engine.previous_snapshots.push(engine.candidates.clone());
        engine.candidates.retain(|c| c.address == 0x1000);
        engine.round = 2;
        engine.history_steps.push(ActionHistoryStep {
            round: 1,
            action: PlayerAction::Decreased,
            exact_value: None,
            count_before: 2,
            count_after: 1,
            description: "第 1 轮 [减少]".to_string(),
        });

        assert_eq!(engine.candidates.len(), 1);
        assert!(engine.undo_last_step());
        assert_eq!(engine.candidates.len(), 2);
        assert_eq!(engine.round, 1);
        assert_eq!(engine.history_steps.len(), 0);
    }

    #[test]
    fn test_bisection_isolates_true_logic_address_and_restores_ui_copies() {
        let pid = std::process::id();
        let handle = OwnedHandle::open_memory(pid, true).expect("open self");

        // 模拟 4 个同时为 100 的候选：索引 0, 1, 3 为 UI 假副本，索引 2 为真实血量地址
        let mut slots: [i32; 4] = [100, 100, 100, 100];
        let base_ptr = slots.as_mut_ptr();
        let records: Vec<ActionScanRecord> = (0..4)
            .map(|idx| {
                let addr = base_ptr.wrapping_add(idx) as u64;
                ActionScanRecord::new(addr, ValueType::Int32, 100.0)
            })
            .collect();
        let true_addr = records[2].address;

        let mut bisect = BisectionSession::start(records, None).expect("start bisection");

        // 第 1 步：试改前半批 [slots[0], slots[1]] -> 真值在 slots[2]，游戏内不生效
        let mod_n = bisect.apply_test_to_first_half(&handle).unwrap();
        assert_eq!(mod_n, 2);
        assert_ne!(unsafe { std::ptr::read_volatile(&slots[0]) }, 100);
        assert_eq!(unsafe { std::ptr::read_volatile(&slots[2]) }, 100);

        // 玩家反馈“无变化” -> 必须把 slots[0], slots[1] 还原为 100，并切换到后半批 [slots[2], slots[3]]
        let rem = bisect.record_outcome(&handle, BisectionOutcome::NoEffect);
        assert_eq!(rem, 2);
        assert_eq!(unsafe { std::ptr::read_volatile(&slots[0]) }, 100);
        assert_eq!(unsafe { std::ptr::read_volatile(&slots[1]) }, 100);

        // 第 2 步：试改当前前半批 [slots[2]] -> 命中真值，玩家反馈“已生效”
        bisect.apply_test_to_first_half(&handle).unwrap();
        assert_ne!(unsafe { std::ptr::read_volatile(&slots[2]) }, 100);
        let rem2 = bisect.record_outcome(&handle, BisectionOutcome::TookEffect);
        assert_eq!(rem2, 1);
        assert!(bisect.is_resolved());
        assert_eq!(bisect.remaining()[0].address, true_addr);
        // 确认所有试改过的内存在未锁定前均已干净还原为原始 100
        assert_eq!(slots, [100, 100, 100, 100]);
    }

    #[test]
    fn action_scan_fuzzy_and_exact_find_float_after_large_int_noise_heap() {
        use windows::Win32::System::Memory::{
            MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAllocEx, VirtualFreeEx,
        };

        let pid = std::process::id();
        let handle = OwnedHandle::open_memory(pid, true).expect("open self");

        let noise_size = 16 * 1024 * 1024;
        let block = unsafe {
            VirtualAllocEx(
                handle.raw(),
                None,
                noise_size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        assert!(!block.is_null());
        unsafe {
            let ints = std::slice::from_raw_parts_mut(block as *mut i32, noise_size / 4);
            ints.fill(42);
        }

        let hp_addr = block as u64 + (noise_size as u64 - 0x40);
        handle
            .write_memory(hp_addr, &99.6_f32.to_le_bytes())
            .unwrap();

        let mut exact_engine = ActionScanEngine::new(AttributePreset::HealthOrMana);
        exact_engine
            .start_scan(&handle, AttributePreset::HealthOrMana, Some(100.0))
            .expect("exact start");
        handle
            .write_memory(hp_addr, &74.8_f32.to_le_bytes())
            .unwrap();
        exact_engine
            .apply_action(&handle, PlayerAction::Decreased, None)
            .expect("decreased");
        assert!(
            exact_engine
                .candidates
                .iter()
                .any(|c| c.address == hp_addr && c.value_type == ValueType::Float32)
        );

        handle
            .write_memory(hp_addr, &100.0_f32.to_le_bytes())
            .unwrap();
        let mut fuzzy_engine = ActionScanEngine::new(AttributePreset::HealthOrMana);
        let init_slots = fuzzy_engine
            .start_scan(&handle, AttributePreset::HealthOrMana, None)
            .expect("fuzzy start");
        assert!(fuzzy_engine.has_raw_snapshot());
        assert!(init_slots > 32_768);

        handle
            .write_memory(hp_addr, &60.0_f32.to_le_bytes())
            .unwrap();
        fuzzy_engine
            .apply_action(&handle, PlayerAction::Decreased, None)
            .expect("fuzzy decreased");
        handle
            .write_memory(hp_addr, &100.0_f32.to_le_bytes())
            .unwrap();
        fuzzy_engine
            .apply_action(&handle, PlayerAction::ReturnedToInitial, None)
            .expect("fuzzy returned to initial");

        assert!(
            fuzzy_engine
                .candidates
                .iter()
                .any(|c| c.address == hp_addr && c.value_type == ValueType::Float32)
        );

        let _ = unsafe { VirtualFreeEx(handle.raw(), block, 0, MEM_RELEASE) };
    }
}

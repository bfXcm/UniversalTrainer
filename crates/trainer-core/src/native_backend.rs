//! 原生 Windows 内存扫描与读写后端 (`NativeBackend`)，实现 `MemoryBackend` 统一契约。
//!
//! 为桌面 UI 与后台采集守护提供进程内直接扫描能力：
//! - 支持全 8 种物理数值类型（`Int8/UInt8/Int16/UInt16/Int32/Int64/Float32/Float64`）；
//! - 多线程分块扫描全量可写内存，实时原子更新扫描进度；
//! - 未知初始值扫描采用混合 RAM + 磁盘临时文件全量块快照（并支持撤销回退至初始全量快照）；
//! - 二次筛选完整支持 `Exact`、`Changed`、`Unchanged`、`Increased`、`Decreased`、`Between`、`IncreasedBy`、`DecreasedBy`、`UnchangedFromFirst`、`ChangedFromFirst`；
//! - 支持 `ValueCodec` 编解码校验（含 XOR32/64 原始位模式精确比对与线性变换 $y = ax + b$）。

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::backend::MemoryBackend;
use crate::codec::{CodecRule, NumericValue, StorageType, ValueCodec};
use crate::process::{MemoryRegionSummary, OwnedHandle, ProcessError};
use crate::snapshot::{
    DEFAULT_RAM_SNAPSHOT_BUDGET, RawMemorySnapshot, SNAPSHOT_READ_CHUNK_BYTES, float_display_range,
    is_non_noise_f32, is_non_noise_f64,
};
use crate::{
    Address, CoreError, NextScanFilter, ProcessId, ProcessIdentity, ScanMode, ScanProgress,
    ScanRequest, ScanResult, TargetPointerWidth, ValueType,
};

const MAX_EXACT_RESULTS: usize = 2_000_000;
const NEXT_SCAN_BATCH_SIZE: usize = 65_536;
const FLOAT_EPSILON: f64 = 1e-4;
const MAX_UNDO_DEPTH: usize = 5;

type CandidateSlot = (Address, [u8; 8], [u8; 8]); // (address, initial_raw, current_raw)

#[derive(Clone, Copy, Debug)]
enum ParsedTarget {
    Int8(i8),
    UInt8(u8),
    Int16(i16),
    UInt16(u16),
    Int32(i32),
    Int64(i64),
    Float32Range {
        min: f64,
        max: f64,
    },
    Float64Range {
        min: f64,
        max: f64,
    },
    /// 用于 XOR 编码等可能产生特殊浮点位模式的精确位匹配
    RawBits32(u32),
    RawBits64(u64),
}

#[derive(Clone, Copy, Debug)]
enum FilterOperand {
    None,
    Exact(ParsedTarget),
    Between { min: f64, max: f64 },
    Delta(f64),
}

struct AttachedTarget {
    identity: ProcessIdentity,
    pointer_width: TargetPointerWidth,
    handle: Arc<OwnedHandle>,
}

enum ScanStorage {
    Candidates(Vec<CandidateSlot>),
    Snapshot {
        snapshot: Arc<RawMemorySnapshot>,
        step: usize,
    },
}

struct ActiveScanSession {
    value_type: ValueType,
    storage: ScanStorage,
    undo_stack: Vec<Vec<CandidateSlot>>,
    initial_snapshot_backup: Option<(Arc<RawMemorySnapshot>, usize)>,
}

impl ActiveScanSession {
    fn result_count(&self) -> usize {
        match &self.storage {
            ScanStorage::Candidates(c) => c.len(),
            ScanStorage::Snapshot { snapshot, step } => {
                let stride = (*step).max(1) as u64;
                (snapshot.total_bytes() / stride).min(usize::MAX as u64) as usize
            }
        }
    }

    fn is_snapshot(&self) -> bool {
        matches!(self.storage, ScanStorage::Snapshot { .. })
    }
}

struct NativeBackendState {
    attached: Option<AttachedTarget>,
    codec: Option<ValueCodec>,
    scan: Option<ActiveScanSession>,
}

/// 纯用户态 Windows 原生扫描后端
pub struct NativeBackend {
    state: Mutex<NativeBackendState>,
    cancel_flag: Arc<AtomicBool>,
    live_total_bytes: Arc<AtomicU64>,
    live_scanned_bytes: Arc<AtomicU64>,
    live_results_found: Arc<AtomicU64>,
    last_truncated: AtomicBool,
    last_disk_backed: AtomicBool,
}

impl Default for NativeBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeBackend {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(NativeBackendState {
                attached: None,
                codec: None,
                scan: None,
            }),
            cancel_flag: Arc::new(AtomicBool::new(false)),
            live_total_bytes: Arc::new(AtomicU64::new(0)),
            live_scanned_bytes: Arc::new(AtomicU64::new(0)),
            live_results_found: Arc::new(AtomicU64::new(0)),
            last_truncated: AtomicBool::new(false),
            last_disk_backed: AtomicBool::new(false),
        }
    }

    /// 绑定目标进程（校验进程句柄与创建时间，防 PID 复用）
    pub fn attach(&self, identity: ProcessIdentity) -> Result<(), CoreError> {
        let handle = OwnedHandle::open_memory(identity.pid, true)
            .map_err(|e| CoreError::ProcessAttachmentFailed(e.to_string()))?;
        self.attach_with_handle(identity, handle)
    }

    /// 使用已打开句柄绑定目标进程并校验创建时间与架构
    pub fn attach_with_handle(
        &self,
        identity: ProcessIdentity,
        handle: OwnedHandle,
    ) -> Result<(), CoreError> {
        let actual_ctime = handle
            .creation_time_100ns()
            .map_err(|e| CoreError::ProcessAttachmentFailed(e.to_string()))?;
        if identity.creation_time_100ns != 0 && actual_ctime != identity.creation_time_100ns {
            return Err(CoreError::ProcessIdentityMismatch);
        }
        let pointer_width = identity.architecture.pointer_width();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.attached = Some(AttachedTarget {
            identity,
            pointer_width,
            handle: Arc::new(handle),
        });
        guard.scan = None;
        self.reset_counters();
        Ok(())
    }

    pub fn detach(&self) {
        self.cancel_flag.store(true, Ordering::Release);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.attached = None;
        guard.scan = None;
        self.reset_counters();
    }

    fn reset_counters(&self) {
        self.live_total_bytes.store(0, Ordering::Release);
        self.live_scanned_bytes.store(0, Ordering::Release);
        self.live_results_found.store(0, Ordering::Release);
        self.last_truncated.store(false, Ordering::Release);
        self.last_disk_backed.store(false, Ordering::Release);
    }

    pub fn is_attached_to(&self, pid: ProcessId, creation_time_100ns: u64) -> bool {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.attached.as_ref().is_some_and(|t| {
            t.identity.pid == pid && t.identity.creation_time_100ns == creation_time_100ns
        })
    }

    pub fn set_codec(&self, codec: Option<ValueCodec>) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.codec = codec;
    }

    pub fn codec(&self) -> Option<ValueCodec> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .codec
            .clone()
    }

    pub fn reset_scan(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.scan = None;
        self.reset_counters();
    }

    pub fn result_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .scan
            .as_ref()
            .map(ActiveScanSession::result_count)
            .unwrap_or(0)
    }

    pub fn is_snapshot_mode(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .scan
            .as_ref()
            .is_some_and(ActiveScanSession::is_snapshot)
    }

    pub fn was_truncated(&self) -> bool {
        self.last_truncated.load(Ordering::Acquire)
    }

    pub fn is_disk_backed(&self) -> bool {
        self.last_disk_backed.load(Ordering::Acquire)
    }

    pub fn can_undo(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .scan
            .as_ref()
            .is_some_and(|s| {
                !s.undo_stack.is_empty()
                    || (!s.is_snapshot() && s.initial_snapshot_backup.is_some())
            })
    }

    /// 撤销最近一次二次筛选，恢复上一轮候选列表或初始全量快照。
    pub fn undo_scan(&self) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(session) = guard.scan.as_mut() else {
            return false;
        };
        if let Some(prev) = session.undo_stack.pop() {
            let count = prev.len() as u64;
            session.storage = ScanStorage::Candidates(prev);
            self.live_results_found.store(count, Ordering::Release);
            self.last_truncated.store(false, Ordering::Release);
            return true;
        }
        if !session.is_snapshot()
            && let Some((snap, step)) = session.initial_snapshot_backup.take()
        {
            let slots = snap.total_bytes() / (step.max(1) as u64);
            let disk = snap.is_disk_backed();
            session.storage = ScanStorage::Snapshot {
                snapshot: snap,
                step,
            };
            self.live_results_found.store(slots, Ordering::Release);
            self.last_disk_backed.store(disk, Ordering::Release);
            self.last_truncated.store(false, Ordering::Release);
            return true;
        }
        false
    }

    /// 获取实时扫描进度（扫描进行中亦可无锁读取）。
    pub fn last_progress(&self) -> ScanProgress {
        ScanProgress {
            total_addresses: self.live_total_bytes.load(Ordering::Acquire),
            scanned_addresses: self.live_scanned_bytes.load(Ordering::Acquire),
            results_found: self.live_results_found.load(Ordering::Acquire),
        }
    }

    /// 分页读取当前候选地址及其缓存值（支持可选编解码转换）。
    pub fn get_results_page(&self, offset: usize, limit: usize) -> Vec<ScanResult> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(scan) = &guard.scan else {
            return Vec::new();
        };
        if limit == 0 {
            return Vec::new();
        }
        let codec = guard.codec.as_ref();
        match &scan.storage {
            ScanStorage::Candidates(candidates) => {
                if offset >= candidates.len() {
                    return Vec::new();
                }
                let end = offset.saturating_add(limit).min(candidates.len());
                candidates[offset..end]
                    .iter()
                    .map(|&(address, _init, raw)| ScanResult {
                        address,
                        value: Some(format_bytes(raw, scan.value_type, codec)),
                    })
                    .collect()
            }
            ScanStorage::Snapshot { snapshot, step } => {
                let val_size = scan.value_type.byte_size();
                let stride = (*step).max(1);
                let mut results = Vec::new();
                let mut skipped = 0usize;
                let _ = snapshot.for_each_chunk(|base_addr, data| {
                    let mut i = 0usize;
                    while i + val_size <= data.len() {
                        if skipped < offset {
                            skipped += 1;
                            i += stride;
                            continue;
                        }
                        if results.len() >= limit {
                            return false;
                        }
                        let mut raw8 = [0u8; 8];
                        raw8[..val_size].copy_from_slice(&data[i..i + val_size]);
                        results.push(ScanResult {
                            address: base_addr + i as u64,
                            value: Some(format_bytes(raw8, scan.value_type, codec)),
                        });
                        i += stride;
                    }
                    true
                });
                results
            }
        }
    }

    /// 分页读取当前候选地址，并向目标进程批量回读实时最新内存值（用于扫描结果表动态刷新）。
    pub fn get_results_page_live(&self, offset: usize, limit: usize) -> Vec<ScanResult> {
        let (handle, value_type, codec, page_addrs) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(target) = &guard.attached else {
                return Vec::new();
            };
            let Some(scan) = &guard.scan else {
                return Vec::new();
            };
            let ScanStorage::Candidates(candidates) = &scan.storage else {
                drop(guard);
                return self.get_results_page(offset, limit);
            };
            if offset >= candidates.len() || limit == 0 {
                return Vec::new();
            }
            let end = offset.saturating_add(limit).min(candidates.len());
            let items: Vec<(Address, [u8; 8])> = candidates[offset..end]
                .iter()
                .map(|&(a, _init, cur)| (a, cur))
                .collect();
            (
                Arc::clone(&target.handle),
                scan.value_type,
                guard.codec.clone(),
                items,
            )
        };

        let val_size = value_type.byte_size();
        let addrs: Vec<u64> = page_addrs.iter().map(|&(a, _)| a).collect();
        let live_map = handle.read_addresses_batched(&addrs, val_size);

        page_addrs
            .into_iter()
            .map(|(address, fallback_raw)| {
                let raw = if let Some(bytes) = live_map.get(&address)
                    && bytes.len() >= val_size
                {
                    let mut r = [0u8; 8];
                    r[..val_size].copy_from_slice(&bytes[..val_size]);
                    r
                } else {
                    fallback_raw
                };
                ScanResult {
                    address,
                    value: Some(format_bytes(raw, value_type, codec.as_ref())),
                }
            })
            .collect()
    }

    fn validate_codec_for_type(
        value_type: ValueType,
        codec: Option<&ValueCodec>,
    ) -> Result<(), CoreError> {
        if let Some(c) = codec
            && c.rule != CodecRule::Identity
            && c.storage.byte_size() != value_type.byte_size()
        {
            return Err(CoreError::InvalidScanRequest(format!(
                "编解码存储位宽 ({:?}, {} 字节) 与扫描类型 ({:?}, {} 字节) 不一致",
                c.storage,
                c.storage.byte_size(),
                value_type,
                value_type.byte_size()
            )));
        }
        Ok(())
    }

    fn parse_filter_operand(
        value_type: ValueType,
        filter: NextScanFilter,
        value: Option<&str>,
        codec: Option<&ValueCodec>,
    ) -> Result<FilterOperand, CoreError> {
        match filter {
            NextScanFilter::Exact => {
                let s = value.ok_or_else(|| {
                    CoreError::InvalidScanRequest("精确二次过滤必须提供数值".into())
                })?;
                Ok(FilterOperand::Exact(Self::parse_target_value(
                    value_type, s, codec,
                )?))
            }
            NextScanFilter::Between => {
                let s = value.ok_or_else(|| {
                    CoreError::InvalidScanRequest("区间筛选需要提供“最小值..最大值”".into())
                })?;
                let (lo, hi) = parse_range_str(s)?;
                Ok(FilterOperand::Between { min: lo, max: hi })
            }
            NextScanFilter::IncreasedBy | NextScanFilter::DecreasedBy => {
                let s = value.ok_or_else(|| {
                    CoreError::InvalidScanRequest("增减步长筛选需要提供变化量 Δ".into())
                })?;
                let delta: f64 = s
                    .trim()
                    .parse()
                    .map_err(|e| CoreError::InvalidScanRequest(format!("无效变化量 Δ: {e}")))?;
                if !delta.is_finite() || delta < 0.0 {
                    return Err(CoreError::InvalidScanRequest(
                        "变化量 Δ 必须为非负有限数".into(),
                    ));
                }
                Ok(FilterOperand::Delta(delta))
            }
            NextScanFilter::Changed
            | NextScanFilter::Unchanged
            | NextScanFilter::Increased
            | NextScanFilter::Decreased
            | NextScanFilter::UnchangedFromFirst
            | NextScanFilter::ChangedFromFirst => Ok(FilterOperand::None),
        }
    }

    fn parse_target_value(
        value_type: ValueType,
        raw_str: &str,
        codec: Option<&ValueCodec>,
    ) -> Result<ParsedTarget, CoreError> {
        let trimmed = raw_str.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidScanRequest("扫描数值不能为空".into()));
        }

        Self::validate_codec_for_type(value_type, codec)?;

        if let Some(c) = codec
            && c.rule != CodecRule::Identity
        {
            let encoded = match c.storage {
                StorageType::I8 | StorageType::I16 | StorageType::I32 | StorageType::I64 => {
                    let parsed: i64 = trimmed
                        .parse()
                        .map_err(|e| CoreError::InvalidScanRequest(format!("整数解析失败: {e}")))?;
                    c.encode(&NumericValue::Integer(parsed))
                }
                StorageType::U8 | StorageType::U16 | StorageType::U32 | StorageType::U64 => {
                    let parsed: u64 = trimmed.parse().map_err(|e| {
                        CoreError::InvalidScanRequest(format!("无符号整数解析失败: {e}"))
                    })?;
                    c.encode(&NumericValue::Unsigned(parsed))
                }
                StorageType::F32 | StorageType::F64 => {
                    let parsed: f64 = trimmed.parse().map_err(|e| {
                        CoreError::InvalidScanRequest(format!("浮点数解析失败: {e}"))
                    })?;
                    c.encode(&NumericValue::Float(parsed))
                }
            }
            .map_err(|e| CoreError::InvalidScanRequest(format!("编解码转换失败: {e}")))?;

            if matches!(c.rule, CodecRule::Xor32 { .. } | CodecRule::Xor64 { .. }) {
                return match value_type {
                    ValueType::Int32 | ValueType::Float32 => Ok(ParsedTarget::RawBits32(
                        u32::from_le_bytes(encoded[..4].try_into().unwrap()),
                    )),
                    ValueType::Int64 | ValueType::Float64 => Ok(ParsedTarget::RawBits64(
                        u64::from_le_bytes(encoded[..8].try_into().unwrap()),
                    )),
                    ValueType::Int8 => Ok(ParsedTarget::Int8(encoded[0] as i8)),
                    ValueType::UInt8 => Ok(ParsedTarget::UInt8(encoded[0])),
                    ValueType::Int16 => Ok(ParsedTarget::Int16(i16::from_le_bytes(
                        encoded[..2].try_into().unwrap(),
                    ))),
                    ValueType::UInt16 => Ok(ParsedTarget::UInt16(u16::from_le_bytes(
                        encoded[..2].try_into().unwrap(),
                    ))),
                };
            }

            return match value_type {
                ValueType::Int8 => Ok(ParsedTarget::Int8(encoded[0] as i8)),
                ValueType::UInt8 => Ok(ParsedTarget::UInt8(encoded[0])),
                ValueType::Int16 => Ok(ParsedTarget::Int16(i16::from_le_bytes(
                    encoded[..2].try_into().unwrap(),
                ))),
                ValueType::UInt16 => Ok(ParsedTarget::UInt16(u16::from_le_bytes(
                    encoded[..2].try_into().unwrap(),
                ))),
                ValueType::Int32 => Ok(ParsedTarget::Int32(i32::from_le_bytes(
                    encoded[..4].try_into().unwrap(),
                ))),
                ValueType::Int64 => Ok(ParsedTarget::Int64(i64::from_le_bytes(
                    encoded[..8].try_into().unwrap(),
                ))),
                ValueType::Float32 => {
                    let v = f64::from(f32::from_le_bytes(encoded[..4].try_into().unwrap()));
                    let eps = (v.abs() * 1e-4).max(FLOAT_EPSILON);
                    Ok(ParsedTarget::Float32Range {
                        min: v - eps,
                        max: v + eps,
                    })
                }
                ValueType::Float64 => {
                    let v = f64::from_le_bytes(encoded[..8].try_into().unwrap());
                    let eps = (v.abs() * 1e-5).max(FLOAT_EPSILON);
                    Ok(ParsedTarget::Float64Range {
                        min: v - eps,
                        max: v + eps,
                    })
                }
            };
        }

        match value_type {
            ValueType::Int8 => trimmed
                .parse::<i8>()
                .map(ParsedTarget::Int8)
                .map_err(|e| CoreError::InvalidScanRequest(format!("Int8 解析失败: {e}"))),
            ValueType::UInt8 => trimmed
                .parse::<u8>()
                .map(ParsedTarget::UInt8)
                .map_err(|e| CoreError::InvalidScanRequest(format!("UInt8 解析失败: {e}"))),
            ValueType::Int16 => trimmed
                .parse::<i16>()
                .map(ParsedTarget::Int16)
                .map_err(|e| CoreError::InvalidScanRequest(format!("Int16 解析失败: {e}"))),
            ValueType::UInt16 => trimmed
                .parse::<u16>()
                .map(ParsedTarget::UInt16)
                .map_err(|e| CoreError::InvalidScanRequest(format!("UInt16 解析失败: {e}"))),
            ValueType::Int32 => trimmed
                .parse::<i32>()
                .map(ParsedTarget::Int32)
                .map_err(|e| CoreError::InvalidScanRequest(format!("Int32 解析失败: {e}"))),
            ValueType::Int64 => trimmed
                .parse::<i64>()
                .map(ParsedTarget::Int64)
                .map_err(|e| CoreError::InvalidScanRequest(format!("Int64 解析失败: {e}"))),
            ValueType::Float32 => {
                let (min, max) = float_display_range(trimmed).ok_or_else(|| {
                    CoreError::InvalidScanRequest(format!("Float32 解析失败: {trimmed}"))
                })?;
                Ok(ParsedTarget::Float32Range { min, max })
            }
            ValueType::Float64 => {
                let (min, max) = float_display_range(trimmed).ok_or_else(|| {
                    CoreError::InvalidScanRequest(format!("Float64 解析失败: {trimmed}"))
                })?;
                Ok(ParsedTarget::Float64Range { min, max })
            }
        }
    }
}

impl MemoryBackend for NativeBackend {
    fn read_memory(&self, address: Address, size: usize) -> Result<Vec<u8>, CoreError> {
        let (handle, pw) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let target = guard
                .attached
                .as_ref()
                .ok_or_else(|| CoreError::ProcessAttachmentFailed("尚未附加任何目标进程".into()))?;
            (Arc::clone(&target.handle), target.pointer_width)
        };
        if !pw.is_valid_address(address) {
            return Err(CoreError::InvalidAddress(address));
        }
        handle
            .read_memory(address, size)
            .map_err(|e| CoreError::MemoryReadFailed(e.to_string()))
    }

    fn write_memory(&self, address: Address, data: &[u8]) -> Result<(), CoreError> {
        let (handle, pw) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let target = guard
                .attached
                .as_ref()
                .ok_or_else(|| CoreError::ProcessAttachmentFailed("尚未附加任何目标进程".into()))?;
            (Arc::clone(&target.handle), target.pointer_width)
        };
        if !pw.is_valid_address(address) {
            return Err(CoreError::InvalidAddress(address));
        }
        handle
            .write_memory(address, data)
            .map_err(|e| CoreError::Backend(e.to_string()))
    }

    fn first_scan(&self, request: &ScanRequest) -> Result<(), CoreError> {
        let (handle, pointer_width, codec) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let target = guard
                .attached
                .as_ref()
                .ok_or_else(|| CoreError::ProcessAttachmentFailed("尚未附加目标进程".into()))?;
            if target.identity.pid != request.identity.pid
                || (request.identity.creation_time_100ns != 0
                    && target.identity.creation_time_100ns != request.identity.creation_time_100ns)
            {
                return Err(CoreError::ProcessIdentityMismatch);
            }
            (
                Arc::clone(&target.handle),
                target.pointer_width,
                guard.codec.clone(),
            )
        };

        Self::validate_codec_for_type(request.value_type, codec.as_ref())?;
        self.cancel_flag.store(false, Ordering::Release);
        self.reset_counters();

        let parsed_exact = match request.mode {
            ScanMode::Exact => {
                let val_str = request.value.as_deref().ok_or_else(|| {
                    CoreError::InvalidScanRequest("精确扫描模式需要提供目标数值".into())
                })?;
                Some(Self::parse_target_value(
                    request.value_type,
                    val_str,
                    codec.as_ref(),
                )?)
            }
            ScanMode::UnknownInitial => None,
        };

        let val_size = request.value_type.byte_size();
        let step = request.alignment.unwrap_or(val_size as u32).max(1) as usize;

        let mut regions = handle
            .enumerate_memory_regions()
            .map_err(|e| CoreError::MemoryReadFailed(e.to_string()))?;
        regions.sort_by_key(|r| match r.region_type {
            0x20000 => 0,
            0x1000000 => 1,
            _ => 2,
        });

        let candidate_regions: Vec<MemoryRegionSummary> = regions
            .into_iter()
            .filter(|r| {
                r.readable
                    && r.writable
                    && r.region_size >= val_size as u64
                    && pointer_width.is_valid_address(r.base_address)
                    && (request.mapped_memory
                        || r.region_type == 0x20000
                        || r.region_type == 0x1000000)
            })
            .collect();

        let total_addresses: u64 = candidate_regions.iter().map(|r| r.region_size).sum();
        self.live_total_bytes
            .store(total_addresses, Ordering::Release);

        // 分支 1：未知初始值模式 -> 全量块快照
        let Some(exact_target) = parsed_exact else {
            let snapshot = RawMemorySnapshot::capture(
                &handle,
                &candidate_regions,
                DEFAULT_RAM_SNAPSHOT_BUDGET,
                Some(&self.cancel_flag),
                Some(&self.live_scanned_bytes),
            )
            .map_err(|e| CoreError::MemoryReadFailed(e.to_string()))?;

            let logical_slots = snapshot.total_bytes() / (step as u64);
            self.live_results_found
                .store(logical_slots, Ordering::Release);
            self.last_disk_backed
                .store(snapshot.is_disk_backed(), Ordering::Release);
            self.last_truncated.store(false, Ordering::Release);

            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.scan = Some(ActiveScanSession {
                value_type: request.value_type,
                storage: ScanStorage::Snapshot {
                    snapshot: Arc::new(snapshot),
                    step,
                },
                undo_stack: Vec::new(),
                initial_snapshot_backup: None,
            });
            return Ok(());
        };

        // 分支 2：精确初扫 -> 拆分为 4 MiB 工作单元并多线程并行扫描
        let mut work_units: Vec<(u64, usize, usize)> = Vec::new();
        let overlap = val_size.saturating_sub(step);
        for reg in &candidate_regions {
            let mut offset = 0u64;
            while offset < reg.region_size {
                let remaining = (reg.region_size - offset) as usize;
                let base_chunk = remaining.min(SNAPSHOT_READ_CHUNK_BYTES);
                if base_chunk < val_size {
                    break;
                }
                let read_len = remaining.min(base_chunk + overlap);
                let scan_limit = if remaining > base_chunk {
                    base_chunk
                } else {
                    read_len.saturating_sub(val_size) + 1
                };
                work_units.push((
                    reg.base_address.saturating_add(offset),
                    read_len,
                    scan_limit,
                ));
                offset = offset.saturating_add(base_chunk as u64);
            }
        }

        let worker_count = std::thread::available_parallelism()
            .map(|n| n.get().clamp(1, 8))
            .unwrap_or(4)
            .min(work_units.len().max(1));

        let next_unit = AtomicUsize::new(0);
        let truncated_flag = AtomicBool::new(false);
        let merged_results: Mutex<Vec<CandidateSlot>> = Mutex::new(Vec::new());

        std::thread::scope(|scope| {
            for _ in 0..worker_count {
                let h = Arc::clone(&handle);
                let cancel = Arc::clone(&self.cancel_flag);
                let scanned_counter = Arc::clone(&self.live_scanned_bytes);
                let found_counter = Arc::clone(&self.live_results_found);
                let work_ref = &work_units;
                let next_ref = &next_unit;
                let trunc_ref = &truncated_flag;
                let merged_ref = &merged_results;
                let vt = request.value_type;

                scope.spawn(move || {
                    let mut local_hits: Vec<CandidateSlot> = Vec::new();
                    loop {
                        if cancel.load(Ordering::Acquire) || trunc_ref.load(Ordering::Acquire) {
                            break;
                        }
                        let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        if idx >= work_ref.len() {
                            break;
                        }
                        let (chunk_addr, read_len, scan_limit) = work_ref[idx];
                        let Ok(buf) = h.read_memory(chunk_addr, read_len) else {
                            continue;
                        };
                        scanned_counter.fetch_add(buf.len() as u64, Ordering::Relaxed);

                        let mut i = 0usize;
                        let max_i = scan_limit.min(buf.len().saturating_sub(val_size) + 1);
                        while i < max_i && i + val_size <= buf.len() {
                            let mut raw8 = [0u8; 8];
                            raw8[..val_size].copy_from_slice(&buf[i..i + val_size]);
                            if matches_exact_bytes(raw8, vt, exact_target) {
                                let cur = found_counter.fetch_add(1, Ordering::Relaxed);
                                if cur >= MAX_EXACT_RESULTS as u64 {
                                    trunc_ref.store(true, Ordering::Release);
                                    break;
                                }
                                local_hits.push((chunk_addr + i as u64, raw8, raw8));
                            }
                            i += step;
                        }
                    }

                    if !local_hits.is_empty() {
                        let mut guard = merged_ref.lock().unwrap_or_else(|e| e.into_inner());
                        guard.extend(local_hits);
                    }
                });
            }
        });

        let mut candidates = merged_results
            .into_inner()
            .unwrap_or_else(|e| e.into_inner());
        candidates.sort_unstable_by_key(|&(addr, _, _)| addr);
        if candidates.len() > MAX_EXACT_RESULTS {
            candidates.truncate(MAX_EXACT_RESULTS);
            truncated_flag.store(true, Ordering::Release);
        }

        let results_found = candidates.len() as u64;
        self.live_results_found
            .store(results_found, Ordering::Release);
        self.last_truncated
            .store(truncated_flag.load(Ordering::Acquire), Ordering::Release);

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.scan = Some(ActiveScanSession {
            value_type: request.value_type,
            storage: ScanStorage::Candidates(candidates),
            undo_stack: Vec::new(),
            initial_snapshot_backup: None,
        });
        Ok(())
    }

    fn next_scan(&self, filter: NextScanFilter, value: Option<&str>) -> Result<(), CoreError> {
        let (handle, value_type, codec, prev_is_snapshot) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let target = guard
                .attached
                .as_ref()
                .ok_or_else(|| CoreError::ProcessAttachmentFailed("尚未附加目标进程".into()))?;
            let session = guard
                .scan
                .as_ref()
                .ok_or_else(|| CoreError::InvalidScanRequest("请先执行首轮扫描".into()))?;
            (
                Arc::clone(&target.handle),
                session.value_type,
                guard.codec.clone(),
                session.is_snapshot(),
            )
        };

        Self::validate_codec_for_type(value_type, codec.as_ref())?;
        let operand = Self::parse_filter_operand(value_type, filter, value, codec.as_ref())?;
        self.cancel_flag.store(false, Ordering::Release);

        let val_size = value_type.byte_size();
        let mut truncated = false;

        // 分支 A：上一轮为全量原始块快照（UnknownInitial）
        if prev_is_snapshot {
            let snapshot_pair = {
                let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                match guard.scan.as_ref().map(|s| &s.storage) {
                    Some(ScanStorage::Snapshot { snapshot, step }) => {
                        Some((Arc::clone(snapshot), *step))
                    }
                    _ => None,
                }
            };
            let Some((snapshot, step)) = snapshot_pair else {
                return Err(CoreError::InvalidScanRequest("扫描会话状态已失效".into()));
            };

            let total_bytes = snapshot.total_bytes();
            self.live_total_bytes.store(total_bytes, Ordering::Release);
            self.live_scanned_bytes.store(0, Ordering::Release);
            self.live_results_found.store(0, Ordering::Release);

            let mut next_candidates: Vec<CandidateSlot> = Vec::new();
            let stride = step.max(1);
            let cancel = &self.cancel_flag;

            snapshot
                .for_each_chunk(|chunk_addr, old_buf| {
                    if cancel.load(Ordering::Acquire) {
                        return false;
                    }
                    let Ok(new_buf) = handle.read_memory(chunk_addr, old_buf.len()) else {
                        return true;
                    };
                    let len = old_buf.len().min(new_buf.len());
                    self.live_scanned_bytes
                        .fetch_add(len as u64, Ordering::Relaxed);

                    let mut i = 0usize;
                    while i + val_size <= len {
                        let mut old_raw = [0u8; 8];
                        let mut new_raw = [0u8; 8];
                        old_raw[..val_size].copy_from_slice(&old_buf[i..i + val_size]);
                        new_raw[..val_size].copy_from_slice(&new_buf[i..i + val_size]);

                        if is_valid_raw_value(new_raw, value_type)
                            && evaluate_next_match(
                                old_raw,
                                old_raw,
                                new_raw,
                                value_type,
                                filter,
                                operand,
                                codec.as_ref(),
                            )
                        {
                            if next_candidates.len() >= MAX_EXACT_RESULTS {
                                truncated = true;
                                return false;
                            }
                            next_candidates.push((chunk_addr + i as u64, old_raw, new_raw));
                        }
                        i += stride;
                    }
                    self.live_results_found
                        .store(next_candidates.len() as u64, Ordering::Relaxed);
                    true
                })
                .map_err(|e| CoreError::MemoryReadFailed(e.to_string()))?;

            let results_found = next_candidates.len() as u64;
            self.live_results_found
                .store(results_found, Ordering::Release);
            self.last_truncated.store(truncated, Ordering::Release);
            self.last_disk_backed.store(false, Ordering::Release);

            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.scan = Some(ActiveScanSession {
                value_type,
                storage: ScanStorage::Candidates(next_candidates),
                undo_stack: Vec::new(),
                initial_snapshot_backup: Some((snapshot, step)),
            });
            return Ok(());
        }

        // 分支 B：候选列表二次筛选（保留撤销栈与 initial_raw 基准）
        let (prev_candidates, initial_backup) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(session) = guard.scan.as_ref() else {
                return Err(CoreError::InvalidScanRequest("请先执行首轮扫描".into()));
            };
            match &session.storage {
                ScanStorage::Candidates(c) => (c.clone(), session.initial_snapshot_backup.clone()),
                ScanStorage::Snapshot { .. } => {
                    return Err(CoreError::InvalidScanRequest(
                        "扫描会话已变更，请重试".into(),
                    ));
                }
            }
        };

        let total_addresses = (prev_candidates.len() * val_size) as u64;
        self.live_total_bytes
            .store(total_addresses, Ordering::Release);
        self.live_scanned_bytes.store(0, Ordering::Release);
        self.live_results_found.store(0, Ordering::Release);

        let mut next_candidates = Vec::with_capacity(prev_candidates.len().min(MAX_EXACT_RESULTS));

        for chunk in prev_candidates.chunks(NEXT_SCAN_BATCH_SIZE) {
            if self.cancel_flag.load(Ordering::Acquire) {
                break;
            }
            let addrs: Vec<u64> = chunk.iter().map(|&(a, _, _)| a).collect();
            let read_map = handle.read_addresses_batched(&addrs, val_size);

            for &(addr, init_raw, old_raw) in chunk {
                let Some(bytes) = read_map.get(&addr) else {
                    continue;
                };
                if bytes.len() < val_size {
                    continue;
                }
                self.live_scanned_bytes
                    .fetch_add(val_size as u64, Ordering::Relaxed);

                let mut new_raw = [0u8; 8];
                new_raw[..val_size].copy_from_slice(&bytes[..val_size]);

                if !is_valid_raw_value(new_raw, value_type) {
                    continue;
                }

                if evaluate_next_match(
                    init_raw,
                    old_raw,
                    new_raw,
                    value_type,
                    filter,
                    operand,
                    codec.as_ref(),
                ) {
                    next_candidates.push((addr, init_raw, new_raw));
                }
            }
            self.live_results_found
                .store(next_candidates.len() as u64, Ordering::Relaxed);
        }

        let results_found = next_candidates.len() as u64;
        self.live_results_found
            .store(results_found, Ordering::Release);
        self.last_truncated.store(false, Ordering::Release);

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut undo_stack = guard.scan.take().map(|s| s.undo_stack).unwrap_or_default();
        undo_stack.push(prev_candidates);
        if undo_stack.len() > MAX_UNDO_DEPTH {
            undo_stack.remove(0);
        }
        guard.scan = Some(ActiveScanSession {
            value_type,
            storage: ScanStorage::Candidates(next_candidates),
            undo_stack,
            initial_snapshot_backup: initial_backup,
        });
        Ok(())
    }

    fn cancel_scan(&self) -> Result<(), CoreError> {
        self.cancel_flag.store(true, Ordering::Release);
        Ok(())
    }
}

pub fn parse_range_str(raw: &str) -> Result<(f64, f64), CoreError> {
    let trimmed = raw.trim();
    let split = trimmed
        .split_once("..")
        .or_else(|| trimmed.split_once('~'))
        .or_else(|| trimmed.split_once(','))
        .or_else(|| trimmed.split_once(' '));
    let Some((a_str, b_str)) = split else {
        return Err(CoreError::InvalidScanRequest(format!(
            "区间格式无效: '{trimmed}'（示例: 50..120 或 0.0~1.0）"
        )));
    };
    let a: f64 = a_str
        .trim()
        .trim_start_matches('=')
        .parse()
        .map_err(|e| CoreError::InvalidScanRequest(format!("区间下界无效: {e}")))?;
    let b: f64 = b_str
        .trim()
        .trim_start_matches('=')
        .parse()
        .map_err(|e| CoreError::InvalidScanRequest(format!("区间上界无效: {e}")))?;
    if !a.is_finite() || !b.is_finite() {
        return Err(CoreError::InvalidScanRequest("区间边界必须为有限数".into()));
    }
    Ok((a.min(b), a.max(b)))
}

fn evaluate_next_match(
    init_raw: [u8; 8],
    old_raw: [u8; 8],
    new_raw: [u8; 8],
    value_type: ValueType,
    filter: NextScanFilter,
    operand: FilterOperand,
    codec: Option<&ValueCodec>,
) -> bool {
    match (filter, operand) {
        (NextScanFilter::Exact, FilterOperand::Exact(t)) => {
            matches_exact_bytes(new_raw, value_type, t)
        }
        (NextScanFilter::Changed, _) => compare_values(old_raw, new_raw, value_type, codec)
            .is_some_and(|ord| ord != std::cmp::Ordering::Equal),
        (NextScanFilter::Unchanged, _) => compare_values(old_raw, new_raw, value_type, codec)
            .is_some_and(|ord| ord == std::cmp::Ordering::Equal),
        (NextScanFilter::Increased, _) => compare_values(old_raw, new_raw, value_type, codec)
            .is_some_and(|ord| ord == std::cmp::Ordering::Greater),
        (NextScanFilter::Decreased, _) => compare_values(old_raw, new_raw, value_type, codec)
            .is_some_and(|ord| ord == std::cmp::Ordering::Less),
        (NextScanFilter::UnchangedFromFirst, _) => {
            compare_values(init_raw, new_raw, value_type, codec)
                .is_some_and(|ord| ord == std::cmp::Ordering::Equal)
        }
        (NextScanFilter::ChangedFromFirst, _) => {
            compare_values(init_raw, new_raw, value_type, codec)
                .is_some_and(|ord| ord != std::cmp::Ordering::Equal)
        }
        (NextScanFilter::Between, FilterOperand::Between { min, max }) => {
            decode_as_f64(new_raw, value_type, codec).is_some_and(|v| v >= min && v <= max)
        }
        (NextScanFilter::IncreasedBy, FilterOperand::Delta(delta)) => {
            let (Some(old_v), Some(new_v)) = (
                decode_as_f64(old_raw, value_type, codec),
                decode_as_f64(new_raw, value_type, codec),
            ) else {
                return false;
            };
            let eps = if value_type.is_float() {
                (delta.abs() * 0.02).max(1e-3)
            } else {
                1e-6
            };
            ((new_v - old_v) - delta).abs() <= eps
        }
        (NextScanFilter::DecreasedBy, FilterOperand::Delta(delta)) => {
            let (Some(old_v), Some(new_v)) = (
                decode_as_f64(old_raw, value_type, codec),
                decode_as_f64(new_raw, value_type, codec),
            ) else {
                return false;
            };
            let eps = if value_type.is_float() {
                (delta.abs() * 0.02).max(1e-3)
            } else {
                1e-6
            };
            ((old_v - new_v) - delta).abs() <= eps
        }
        _ => false,
    }
}

fn decode_as_f64(raw: [u8; 8], vt: ValueType, codec: Option<&ValueCodec>) -> Option<f64> {
    if let Some(c) = codec
        && c.rule != CodecRule::Identity
    {
        let v = c.decode(&raw[..vt.byte_size()]).ok()?.as_f64();
        return v.is_finite().then_some(v);
    }
    match vt {
        ValueType::Int8 => Some((raw[0] as i8) as f64),
        ValueType::UInt8 => Some(raw[0] as f64),
        ValueType::Int16 => Some(i16::from_le_bytes(raw[..2].try_into().unwrap()) as f64),
        ValueType::UInt16 => Some(u16::from_le_bytes(raw[..2].try_into().unwrap()) as f64),
        ValueType::Int32 => Some(i32::from_le_bytes(raw[..4].try_into().unwrap()) as f64),
        ValueType::Int64 => Some(i64::from_le_bytes(raw) as f64),
        ValueType::Float32 => {
            let f = f32::from_le_bytes(raw[..4].try_into().unwrap());
            is_non_noise_f32(f).then_some(f64::from(f))
        }
        ValueType::Float64 => {
            let f = f64::from_le_bytes(raw);
            is_non_noise_f64(f).then_some(f)
        }
    }
}

fn is_valid_raw_value(raw: [u8; 8], vt: ValueType) -> bool {
    match vt {
        ValueType::Int8
        | ValueType::UInt8
        | ValueType::Int16
        | ValueType::UInt16
        | ValueType::Int32
        | ValueType::Int64 => true,
        ValueType::Float32 => is_non_noise_f32(f32::from_le_bytes(raw[..4].try_into().unwrap())),
        ValueType::Float64 => is_non_noise_f64(f64::from_le_bytes(raw)),
    }
}

fn matches_exact_bytes(raw: [u8; 8], vt: ValueType, target: ParsedTarget) -> bool {
    match (vt, target) {
        (ValueType::Int8, ParsedTarget::Int8(expected)) => (raw[0] as i8) == expected,
        (ValueType::UInt8, ParsedTarget::UInt8(expected)) => raw[0] == expected,
        (ValueType::Int16, ParsedTarget::Int16(expected)) => {
            i16::from_le_bytes(raw[..2].try_into().unwrap()) == expected
        }
        (ValueType::UInt16, ParsedTarget::UInt16(expected)) => {
            u16::from_le_bytes(raw[..2].try_into().unwrap()) == expected
        }
        (ValueType::Int32, ParsedTarget::Int32(expected)) => {
            i32::from_le_bytes(raw[..4].try_into().unwrap()) == expected
        }
        (ValueType::Int64, ParsedTarget::Int64(expected)) => i64::from_le_bytes(raw) == expected,
        (ValueType::Int32 | ValueType::Float32, ParsedTarget::RawBits32(bits)) => {
            u32::from_le_bytes(raw[..4].try_into().unwrap()) == bits
        }
        (ValueType::Int64 | ValueType::Float64, ParsedTarget::RawBits64(bits)) => {
            u64::from_le_bytes(raw) == bits
        }
        (ValueType::Float32, ParsedTarget::Float32Range { min, max }) => {
            let v = f32::from_le_bytes(raw[..4].try_into().unwrap());
            v.is_finite() && f64::from(v) >= min && f64::from(v) <= max
        }
        (ValueType::Float64, ParsedTarget::Float64Range { min, max }) => {
            let v = f64::from_le_bytes(raw);
            v.is_finite() && v >= min && v <= max
        }
        _ => false,
    }
}

/// 比较前后两轮值（若启用非 Identity 编解码，先解码到显示数值域再比对增减）
fn compare_values(
    old_raw: [u8; 8],
    new_raw: [u8; 8],
    vt: ValueType,
    codec: Option<&ValueCodec>,
) -> Option<std::cmp::Ordering> {
    if let Some(c) = codec
        && c.rule != CodecRule::Identity
    {
        let size = vt.byte_size();
        let old_dec = c.decode(&old_raw[..size]).ok()?;
        let new_dec = c.decode(&new_raw[..size]).ok()?;
        return compare_numeric(old_dec, new_dec);
    }

    match vt {
        ValueType::Int8 => Some((new_raw[0] as i8).cmp(&(old_raw[0] as i8))),
        ValueType::UInt8 => Some(new_raw[0].cmp(&old_raw[0])),
        ValueType::Int16 => {
            let a = i16::from_le_bytes(old_raw[..2].try_into().unwrap());
            let b = i16::from_le_bytes(new_raw[..2].try_into().unwrap());
            Some(b.cmp(&a))
        }
        ValueType::UInt16 => {
            let a = u16::from_le_bytes(old_raw[..2].try_into().unwrap());
            let b = u16::from_le_bytes(new_raw[..2].try_into().unwrap());
            Some(b.cmp(&a))
        }
        ValueType::Int32 => {
            let a = i32::from_le_bytes(old_raw[..4].try_into().unwrap());
            let b = i32::from_le_bytes(new_raw[..4].try_into().unwrap());
            Some(b.cmp(&a))
        }
        ValueType::Int64 => {
            let a = i64::from_le_bytes(old_raw);
            let b = i64::from_le_bytes(new_raw);
            Some(b.cmp(&a))
        }
        ValueType::Float32 => {
            let a = f32::from_le_bytes(old_raw[..4].try_into().unwrap());
            let b = f32::from_le_bytes(new_raw[..4].try_into().unwrap());
            if !is_non_noise_f32(a) || !is_non_noise_f32(b) {
                return None;
            }
            compare_floats(f64::from(a), f64::from(b))
        }
        ValueType::Float64 => {
            let a = f64::from_le_bytes(old_raw);
            let b = f64::from_le_bytes(new_raw);
            if !is_non_noise_f64(a) || !is_non_noise_f64(b) {
                return None;
            }
            compare_floats(a, b)
        }
    }
}

fn compare_numeric(old: NumericValue, new: NumericValue) -> Option<std::cmp::Ordering> {
    match (old, new) {
        (NumericValue::Integer(a), NumericValue::Integer(b)) => Some(b.cmp(&a)),
        (NumericValue::Unsigned(a), NumericValue::Unsigned(b)) => Some(b.cmp(&a)),
        _ => compare_floats(old.as_f64(), new.as_f64()),
    }
}

fn compare_floats(old: f64, new: f64) -> Option<std::cmp::Ordering> {
    if !old.is_finite() || !new.is_finite() {
        return None;
    }
    let diff = new - old;
    if diff.abs() <= FLOAT_EPSILON {
        Some(std::cmp::Ordering::Equal)
    } else if diff > 0.0 {
        Some(std::cmp::Ordering::Greater)
    } else {
        Some(std::cmp::Ordering::Less)
    }
}

fn format_bytes(raw: [u8; 8], vt: ValueType, codec: Option<&ValueCodec>) -> String {
    if let Some(c) = codec
        && c.rule != CodecRule::Identity
        && let Ok(decoded) = c.decode(&raw[..vt.byte_size()])
    {
        return match decoded {
            NumericValue::Integer(i) => i.to_string(),
            NumericValue::Unsigned(u) => u.to_string(),
            NumericValue::Float(f) => format!("{f:.4}"),
        };
    }

    match vt {
        ValueType::Int8 => (raw[0] as i8).to_string(),
        ValueType::UInt8 => raw[0].to_string(),
        ValueType::Int16 => i16::from_le_bytes(raw[..2].try_into().unwrap()).to_string(),
        ValueType::UInt16 => u16::from_le_bytes(raw[..2].try_into().unwrap()).to_string(),
        ValueType::Int32 => i32::from_le_bytes(raw[..4].try_into().unwrap()).to_string(),
        ValueType::Int64 => i64::from_le_bytes(raw).to_string(),
        ValueType::Float32 => {
            format!("{:.3}", f32::from_le_bytes(raw[..4].try_into().unwrap()))
        }
        ValueType::Float64 => format!("{:.4}", f64::from_le_bytes(raw)),
    }
}

/// 根据 `ValueType` 映射默认 `StorageType`
pub const fn default_storage_type(vt: ValueType) -> StorageType {
    vt.to_storage_type()
}

pub fn format_process_error(err: &ProcessError) -> String {
    err.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::ProcessManager;
    use windows::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAllocEx, VirtualFreeEx,
    };

    #[test]
    fn native_backend_exact_and_unknown_scans_converge() {
        let pid = std::process::id();
        let identity = ProcessManager::inspect(pid).expect("self details").identity;
        let handle = OwnedHandle::open_memory(pid, true).expect("open self");

        let page = unsafe {
            VirtualAllocEx(
                handle.raw(),
                None,
                4096,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        assert!(!page.is_null());
        let addr_i32 = page as u64 + 0x40;
        let addr_i64 = page as u64 + 0x80;
        let addr_f32 = page as u64 + 0xC0;
        let addr_u16 = page as u64 + 0xE0;

        handle
            .write_memory(addr_i32, &7744_5566_i32.to_le_bytes())
            .unwrap();
        let unique_i64 = 9_007_199_254_740_993_i64;
        handle
            .write_memory(addr_i64, &unique_i64.to_le_bytes())
            .unwrap();
        handle
            .write_memory(addr_f32, &99.7_f32.to_le_bytes())
            .unwrap();
        handle
            .write_memory(addr_u16, &43210_u16.to_le_bytes())
            .unwrap();

        let backend = NativeBackend::new();
        backend.attach(identity.clone()).expect("attach");

        // 1. Int32 精确初扫 -> DecreasedBy(66) -> 回到初值 UnchangedFromFirst -> Undo
        let req_i32 = ScanRequest {
            session_id: "test-i32".into(),
            identity: identity.clone(),
            value_type: ValueType::Int32,
            mode: ScanMode::Exact,
            value: Some("77445566".into()),
            value2: None,
            alignment: Some(4),
            mapped_memory: false,
        };
        backend.first_scan(&req_i32).expect("first_scan");
        let after_first = backend.result_count();
        assert!(after_first >= 1);

        handle
            .write_memory(addr_i32, &7744_5500_i32.to_le_bytes())
            .unwrap();
        backend
            .next_scan(NextScanFilter::DecreasedBy, Some("66"))
            .expect("next_scan decreased by 66");
        let page0 = backend.get_results_page_live(0, 100);
        assert!(
            page0
                .iter()
                .any(|r| r.address == addr_i32 && r.value.as_deref() == Some("77445500")),
            "must locate updated i32 target via DecreasedBy"
        );

        // 恢复原值并验证 UnchangedFromFirst
        handle
            .write_memory(addr_i32, &7744_5566_i32.to_le_bytes())
            .unwrap();
        backend
            .next_scan(NextScanFilter::UnchangedFromFirst, None)
            .expect("next_scan unchanged from first");
        assert!(
            backend
                .get_results_page(0, 100)
                .iter()
                .any(|r| r.address == addr_i32)
        );

        assert!(backend.undo_scan());
        assert!(backend.undo_scan());
        assert_eq!(backend.result_count(), after_first);

        // 2. UInt16 扫描 + Between 过滤验证
        let req_u16 = ScanRequest {
            session_id: "test-u16".into(),
            identity: identity.clone(),
            value_type: ValueType::UInt16,
            mode: ScanMode::Exact,
            value: Some("43210".into()),
            value2: None,
            alignment: Some(2),
            mapped_memory: false,
        };
        backend.first_scan(&req_u16).expect("first_scan u16");
        handle
            .write_memory(addr_u16, &43300_u16.to_le_bytes())
            .unwrap();
        backend
            .next_scan(NextScanFilter::Between, Some("43250..43350"))
            .expect("between u16");
        assert!(
            backend
                .get_results_page(0, 200)
                .iter()
                .any(|r| r.address == addr_u16)
        );

        // 3. Float32 取整显示匹配
        let req_f32 = ScanRequest {
            session_id: "test-f32-rounded".into(),
            identity: identity.clone(),
            value_type: ValueType::Float32,
            mode: ScanMode::Exact,
            value: Some("100".into()),
            value2: None,
            alignment: Some(4),
            mapped_memory: false,
        };
        backend
            .first_scan(&req_f32)
            .expect("first_scan f32 rounded");
        handle
            .write_memory(addr_f32, &85.3_f32.to_le_bytes())
            .unwrap();
        backend
            .next_scan(NextScanFilter::Exact, Some("85"))
            .expect("next_scan f32 truncated");
        let page_f32 = backend.get_results_page(0, 100);
        assert!(page_f32.iter().any(|r| r.address == addr_f32));

        // 4. Int64 扫描验证无 53 位精度截断
        let req_i64 = ScanRequest {
            session_id: "test-i64".into(),
            identity: identity.clone(),
            value_type: ValueType::Int64,
            mode: ScanMode::Exact,
            value: Some(unique_i64.to_string()),
            value2: None,
            alignment: Some(8),
            mapped_memory: false,
        };
        backend.first_scan(&req_i64).expect("first_scan i64");
        assert!(
            backend
                .get_results_page(0, 100)
                .iter()
                .any(|r| r.address == addr_i64)
        );

        let _ = unsafe { VirtualFreeEx(handle.raw(), page, 0, MEM_RELEASE) };
    }

    #[test]
    fn native_backend_unknown_initial_finds_value_after_large_noise_heap() {
        let pid = std::process::id();
        let identity = ProcessManager::inspect(pid).expect("self details").identity;
        let handle = OwnedHandle::open_memory(pid, true).expect("open self");

        let noise_size = 24 * 1024 * 1024;
        let noise_block = unsafe {
            VirtualAllocEx(
                handle.raw(),
                None,
                noise_size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        assert!(!noise_block.is_null());
        unsafe {
            std::ptr::write_bytes(noise_block as *mut u8, 0x33, noise_size);
        }

        let target_addr = noise_block as u64 + (noise_size as u64 - 0x100);
        handle
            .write_memory(target_addr, &1000_i32.to_le_bytes())
            .unwrap();

        let backend = NativeBackend::new();
        backend.attach(identity.clone()).expect("attach");

        let req_unknown = ScanRequest {
            session_id: "test-uiv-large".into(),
            identity,
            value_type: ValueType::Int32,
            mode: ScanMode::UnknownInitial,
            value: None,
            value2: None,
            alignment: Some(4),
            mapped_memory: false,
        };
        backend
            .first_scan(&req_unknown)
            .expect("unknown initial scan");
        assert!(backend.is_snapshot_mode());

        handle
            .write_memory(target_addr, &750_i32.to_le_bytes())
            .unwrap();
        backend
            .next_scan(NextScanFilter::Decreased, None)
            .expect("next_scan decreased");
        assert!(
            backend.can_undo(),
            "must support undoing back to initial snapshot"
        );

        handle
            .write_memory(target_addr, &600_i32.to_le_bytes())
            .unwrap();
        backend
            .next_scan(NextScanFilter::Decreased, None)
            .expect("next_scan decreased 2");

        let total_hits = backend.result_count();
        let all_hits = backend.get_results_page(0, total_hits);
        assert!(all_hits.iter().any(|r| r.address == target_addr));

        backend
            .next_scan(NextScanFilter::Exact, Some("600"))
            .expect("next_scan exact 600");
        let exact_hits = backend.get_results_page(0, backend.result_count());
        assert!(exact_hits.iter().any(|r| r.address == target_addr));

        let _ = unsafe { VirtualFreeEx(handle.raw(), noise_block, 0, MEM_RELEASE) };
    }
}

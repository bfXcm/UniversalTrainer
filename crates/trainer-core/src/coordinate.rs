//! 角色空间坐标探测、多轮收敛与瞬移读写模块。
//!
//! 支持：
//! - `Float32x3` (12 字节)：Unity / UE4 / Godot 3D / Source 等标准单精度 3D 世界坐标；
//! - `Float64x3` (24 字节)：UE5 Large World Coordinates (LWC) 双精度 3D 世界坐标；
//! - `Float32x2` (8 字节)：2D 横版/俯视角单精度平面坐标（读写仅触碰 8 字节，不破坏 `+0x08` 邻近字段）；
//! - `Auto3D`：同一轮快照同时探测 `3×f32` 与 `3×f64`；
//! - 多步撤销栈（`undo_last_step`）：误按快捷键或过滤为空时可退回上一轮候选或静止基准。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::Address;
use crate::process::{MemoryRegionSummary, OwnedHandle, ProcessError};
use crate::snapshot::{
    DEFAULT_RAM_SNAPSHOT_BUDGET, RawMemorySnapshot, is_non_noise_f32, is_non_noise_f64,
};

const MAX_COORD_CANDIDATES: usize = 50_000;
const MAX_COORD_UNDO_DEPTH: usize = 8;
const MAX_F32_WORLD_ABS: f32 = 1_000_000.0;
const MAX_F64_WORLD_ABS: f64 = 100_000_000_000.0;

/// 空间坐标底层浮点布局。
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub enum CoordPrecision {
    /// 3 × Float32 (12 字节)
    Float32x3,
    /// 3 × Float64 (24 字节，UE5 大世界坐标 LWC)
    Float64x3,
    /// 2 × Float32 (8 字节，2D 游戏平面坐标)
    Float32x2,
    /// 自动同时探测 3 × Float32 与 3 × Float64
    #[default]
    Auto3D,
}

impl CoordPrecision {
    pub const fn byte_size(self) -> usize {
        match self {
            Self::Float32x3 | Self::Auto3D => 12,
            Self::Float64x3 => 24,
            Self::Float32x2 => 8,
        }
    }

    pub const fn overlap_window(self) -> u64 {
        match self {
            Self::Float32x3 | Self::Auto3D => 8,
            Self::Float64x3 => 16,
            Self::Float32x2 => 4,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Auto3D => "自动 3D (f32 + UE5 f64)",
            Self::Float32x3 => "3D 单精度 (3×f32, 12B)",
            Self::Float64x3 => "3D 双精度 (3×f64, UE5 LWC)",
            Self::Float32x2 => "2D 平面 (2×f32, 8B)",
        }
    }

    pub const fn short_tag(self) -> &'static str {
        match self {
            Self::Auto3D => "Auto3D",
            Self::Float32x3 => "3×f32",
            Self::Float64x3 => "3×f64",
            Self::Float32x2 => "2×f32",
        }
    }
}

/// 3D 空间坐标向量（用于 UI 展示与常规单精度读写；双精度大坐标另存于 `raw_f64`）。
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Coordinate3D {
    pub x: f32,
    pub y: f32,
    pub z: f32,
}

impl Coordinate3D {
    pub const fn new(x: f32, y: f32, z: f32) -> Self {
        Self { x, y, z }
    }

    pub const fn from_f64_lossy(raw: [f64; 3]) -> Self {
        Self {
            x: raw[0] as f32,
            y: raw[1] as f32,
            z: raw[2] as f32,
        }
    }

    pub const fn to_f64_array(&self) -> [f64; 3] {
        [self.x as f64, self.y as f64, self.z as f64]
    }

    /// 检查单精度坐标各分量是否为有效非次正规噪点的有限数值。
    pub fn is_valid(&self) -> bool {
        is_non_noise_f32(self.x)
            && is_non_noise_f32(self.y)
            && is_non_noise_f32(self.z)
            && self.x.abs() <= MAX_F32_WORLD_ABS
            && self.y.abs() <= MAX_F32_WORLD_ABS
            && self.z.abs() <= MAX_F32_WORLD_ABS
    }

    /// 计算两点之间的三维欧氏距离。
    pub fn distance_to(&self, other: &Self) -> f32 {
        let dx = self.x - other.x;
        let dy = self.y - other.y;
        let dz = self.z - other.z;
        (dx * dx + dy * dy + dz * dz).sqrt()
    }

    /// 计算平面距离（仅 X 与 Y）。
    pub fn horizontal_distance_to(&self, other: &Self) -> f32 {
        let dx = self.x - other.x;
        let dy = self.y - other.y;
        (dx * dx + dy * dy).sqrt()
    }

    pub fn to_bytes(&self) -> [u8; 12] {
        let mut bytes = [0u8; 12];
        bytes[0..4].copy_from_slice(&self.x.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.y.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.z.to_le_bytes());
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 12 {
            return None;
        }
        let x = f32::from_le_bytes(bytes[0..4].try_into().ok()?);
        let y = f32::from_le_bytes(bytes[4..8].try_into().ok()?);
        let z = f32::from_le_bytes(bytes[8..12].try_into().ok()?);
        let coord = Self { x, y, z };
        if coord.is_valid() { Some(coord) } else { None }
    }
}

fn parse_f32x2_bytes(bytes: &[u8]) -> Option<[f64; 3]> {
    if bytes.len() < 8 {
        return None;
    }
    let x = f32::from_le_bytes(bytes[0..4].try_into().ok()?);
    let y = f32::from_le_bytes(bytes[4..8].try_into().ok()?);
    if is_non_noise_f32(x)
        && is_non_noise_f32(y)
        && x.abs() <= MAX_F32_WORLD_ABS
        && y.abs() <= MAX_F32_WORLD_ABS
    {
        Some([x as f64, y as f64, 0.0])
    } else {
        None
    }
}

fn parse_f64x3_bytes(bytes: &[u8]) -> Option<[f64; 3]> {
    if bytes.len() < 24 {
        return None;
    }
    let x = f64::from_le_bytes(bytes[0..8].try_into().ok()?);
    let y = f64::from_le_bytes(bytes[8..16].try_into().ok()?);
    let z = f64::from_le_bytes(bytes[16..24].try_into().ok()?);
    if is_non_noise_f64(x)
        && is_non_noise_f64(y)
        && is_non_noise_f64(z)
        && x.abs() <= MAX_F64_WORLD_ABS
        && y.abs() <= MAX_F64_WORLD_ABS
        && z.abs() <= MAX_F64_WORLD_ABS
    {
        Some([x, y, z])
    } else {
        None
    }
}

#[inline]
fn distance_f64(a: [f64; 3], b: [f64; 3]) -> f64 {
    let dx = a[0] - b[0];
    let dy = a[1] - b[1];
    let dz = a[2] - b[2];
    (dx * dx + dy * dy + dz * dz).sqrt()
}

#[inline]
fn is_non_origin_f64(c: [f64; 3]) -> bool {
    c[0].abs() > 0.001 || c[1].abs() > 0.001 || c[2].abs() > 0.001
}

/// 已保存的传送路径点（兼容旧版 `.utt`/JSON，同时可选保留 `f64` 完整精度）。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Waypoint {
    pub name: String,
    pub coord: Coordinate3D,
    pub note: String,
    #[serde(default)]
    pub raw_f64: Option<[f64; 3]>,
    #[serde(default)]
    pub precision: Option<CoordPrecision>,
}

impl Waypoint {
    pub fn new(name: impl Into<String>, coord: Coordinate3D, note: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            coord,
            note: note.into(),
            raw_f64: None,
            precision: None,
        }
    }

    pub fn new_precise(
        name: impl Into<String>,
        raw_f64: [f64; 3],
        precision: CoordPrecision,
        note: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            coord: Coordinate3D::from_f64_lossy(raw_f64),
            note: note.into(),
            raw_f64: Some(raw_f64),
            precision: Some(precision),
        }
    }

    pub fn effective_f64(&self) -> [f64; 3] {
        self.raw_f64.unwrap_or_else(|| self.coord.to_f64_array())
    }
}

/// 坐标雷达识别出的内存候选记录。
#[derive(Clone, Debug, PartialEq)]
pub struct CoordinateCandidate {
    /// X 分量起始地址（`Float32x3`: Y=+4, Z=+8；`Float64x3`: Y=+8, Z=+16；`Float32x2`: Y=+4）。
    pub address: Address,
    pub precision: CoordPrecision,
    pub baseline_coord: Coordinate3D,
    pub active_coord: Coordinate3D,
    pub baseline_raw_f64: [f64; 3],
    pub active_raw_f64: [f64; 3],
    pub displacement: f32,
    pub confidence: f32,
}

/// 基于静止/移动状态差分的空间坐标探测器。
#[derive(Clone, Debug, Default)]
pub struct CoordinateRadar {
    pub precision: CoordPrecision,
    pub baseline_snapshot: Vec<(Address, Coordinate3D)>,
    baseline_f64_snapshot: Vec<(Address, [f64; 3])>,
    pub candidates: Vec<CoordinateCandidate>,
    raw_baseline: Option<Arc<RawMemorySnapshot>>,
    raw_baseline_slots: usize,
    has_analyzed_once: bool,
    undo_stack: Vec<Vec<CoordinateCandidate>>,
}

impl CoordinateRadar {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_precision(precision: CoordPrecision) -> Self {
        Self {
            precision,
            ..Self::default()
        }
    }

    pub fn clear(&mut self) {
        self.baseline_snapshot.clear();
        self.baseline_f64_snapshot.clear();
        self.candidates.clear();
        self.raw_baseline = None;
        self.raw_baseline_slots = 0;
        self.has_analyzed_once = false;
        self.undo_stack.clear();
    }

    pub fn has_baseline(&self) -> bool {
        self.raw_baseline.is_some()
            || !self.baseline_snapshot.is_empty()
            || !self.baseline_f64_snapshot.is_empty()
    }

    pub fn has_analyzed(&self) -> bool {
        self.has_analyzed_once
    }

    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty() || (self.has_analyzed_once && self.has_baseline())
    }

    pub fn undo_depth(&self) -> usize {
        self.undo_stack.len()
            + usize::from(
                self.undo_stack.is_empty() && self.has_analyzed_once && self.has_baseline(),
            )
    }

    /// 撤销最近一轮坐标筛选：
    /// - 若处于多轮精筛阶段，恢复上一轮候选列表；
    /// - 若处于首次移动筛选之后（即使筛选结果为 0），退回第 1 步静止基准状态以便重新移动采样。
    pub fn undo_last_step(&mut self) -> bool {
        if let Some(prev) = self.undo_stack.pop() {
            self.candidates = prev;
            return true;
        }
        if self.has_analyzed_once && self.has_baseline() {
            self.candidates.clear();
            self.has_analyzed_once = false;
            return true;
        }
        false
    }

    pub fn baseline_count(&self) -> usize {
        if self.raw_baseline.is_some() {
            self.raw_baseline_slots
        } else {
            self.baseline_snapshot.len() + self.baseline_f64_snapshot.len()
        }
    }

    /// 第 1 步：实时全量捕获可写内存快照作为静止基准。
    pub fn capture_baseline_live(
        &mut self,
        handle: &OwnedHandle,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<usize, ProcessError> {
        self.clear();
        let min_reg_size = match self.precision {
            CoordPrecision::Float64x3 => 24,
            CoordPrecision::Float32x2 => 8,
            CoordPrecision::Float32x3 | CoordPrecision::Auto3D => 12,
        };
        let mut regions = handle.enumerate_memory_regions()?;
        regions.sort_by_key(|r| match r.region_type {
            0x20000 => 0,
            0x1000000 => 1,
            _ => 2,
        });
        let writable_regions: Vec<MemoryRegionSummary> = regions
            .into_iter()
            .filter(|r| {
                r.readable
                    && r.writable
                    && r.region_size >= min_reg_size
                    && (r.region_type == 0x20000 || r.region_type == 0x1000000)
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

    /// 第 2 步：移动后流式比对内存快照，保留发生合理空间位移的向量地址（保留静止基准快照以支持一键撤销重采）。
    pub fn analyze_movement_live(
        &mut self,
        handle: &OwnedHandle,
        min_displacement: f32,
        max_displacement: f32,
        cancel_flag: Option<&AtomicBool>,
    ) -> Result<&[CoordinateCandidate], ProcessError> {
        self.candidates.clear();
        self.undo_stack.clear();
        let Some(snap) = self.raw_baseline.clone() else {
            return Ok(&self.candidates);
        };
        self.has_analyzed_once = true;

        let scan_f32x3 = matches!(
            self.precision,
            CoordPrecision::Float32x3 | CoordPrecision::Auto3D
        );
        let scan_f64x3 = matches!(
            self.precision,
            CoordPrecision::Float64x3 | CoordPrecision::Auto3D
        );
        let scan_f32x2 = self.precision == CoordPrecision::Float32x2;
        let min_d = min_displacement as f64;
        let max_d = max_displacement as f64;

        snap.for_each_chunk(|chunk_addr, old_buf| {
            if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire))
                || self.candidates.len() >= MAX_COORD_CANDIDATES
            {
                return false;
            }
            if old_buf.len() < 8 {
                return true;
            }
            let Ok(new_buf) = handle.read_memory(chunk_addr, old_buf.len()) else {
                return true;
            };
            let len = old_buf.len().min(new_buf.len());

            if scan_f32x3 && len >= 12 {
                let mut offset = 0usize;
                while offset + 12 <= len && self.candidates.len() < MAX_COORD_CANDIDATES {
                    if old_buf[offset..offset + 12] != new_buf[offset..offset + 12]
                        && let Some(base_coord) =
                            Coordinate3D::from_bytes(&old_buf[offset..offset + 12])
                        && (base_coord.x.abs() > 0.001
                            || base_coord.y.abs() > 0.001
                            || base_coord.z.abs() > 0.001)
                        && let Some(active_coord) =
                            Coordinate3D::from_bytes(&new_buf[offset..offset + 12])
                    {
                        let dist = base_coord.distance_to(&active_coord);
                        if dist >= min_displacement && dist <= max_displacement {
                            self.candidates.push(CoordinateCandidate {
                                address: chunk_addr + offset as u64,
                                precision: CoordPrecision::Float32x3,
                                baseline_coord: base_coord,
                                active_coord,
                                baseline_raw_f64: base_coord.to_f64_array(),
                                active_raw_f64: active_coord.to_f64_array(),
                                displacement: dist,
                                confidence: score_displacement(dist),
                            });
                        }
                    }
                    offset += 4;
                }
            }

            if scan_f64x3 && len >= 24 {
                let align_pad = ((8 - (chunk_addr % 8)) % 8) as usize;
                let mut offset = align_pad;
                while offset + 24 <= len && self.candidates.len() < MAX_COORD_CANDIDATES {
                    if old_buf[offset..offset + 24] != new_buf[offset..offset + 24]
                        && let Some(base_raw) = parse_f64x3_bytes(&old_buf[offset..offset + 24])
                        && is_non_origin_f64(base_raw)
                        && let Some(active_raw) = parse_f64x3_bytes(&new_buf[offset..offset + 24])
                    {
                        let dist64 = distance_f64(base_raw, active_raw);
                        if dist64 >= min_d && dist64 <= max_d {
                            let dist = dist64 as f32;
                            self.candidates.push(CoordinateCandidate {
                                address: chunk_addr + offset as u64,
                                precision: CoordPrecision::Float64x3,
                                baseline_coord: Coordinate3D::from_f64_lossy(base_raw),
                                active_coord: Coordinate3D::from_f64_lossy(active_raw),
                                baseline_raw_f64: base_raw,
                                active_raw_f64: active_raw,
                                displacement: dist,
                                confidence: score_displacement(dist),
                            });
                        }
                    }
                    offset += 8;
                }
            }

            if scan_f32x2 && len >= 8 {
                let mut offset = 0usize;
                while offset + 8 <= len && self.candidates.len() < MAX_COORD_CANDIDATES {
                    if old_buf[offset..offset + 8] != new_buf[offset..offset + 8]
                        && let Some(base_raw) = parse_f32x2_bytes(&old_buf[offset..offset + 8])
                        && is_non_origin_f64(base_raw)
                        && let Some(active_raw) = parse_f32x2_bytes(&new_buf[offset..offset + 8])
                    {
                        let dist64 = distance_f64(base_raw, active_raw);
                        if dist64 >= min_d && dist64 <= max_d {
                            let dist = dist64 as f32;
                            self.candidates.push(CoordinateCandidate {
                                address: chunk_addr + offset as u64,
                                precision: CoordPrecision::Float32x2,
                                baseline_coord: Coordinate3D::from_f64_lossy(base_raw),
                                active_coord: Coordinate3D::from_f64_lossy(active_raw),
                                baseline_raw_f64: base_raw,
                                active_raw_f64: active_raw,
                                displacement: dist,
                                confidence: score_displacement(dist),
                            });
                        }
                    }
                    offset += 4;
                }
            }

            true
        })?;

        self.finalize_candidates();
        Ok(&self.candidates)
    }

    /// 第 3+ 步：对已有候选进行多轮二次收敛（支持 `undo_last_step` 撤销）：
    /// - `expect_moved = true`：再次移动后过滤，保留发生合理位移的地址；
    /// - `expect_moved = false`：原地静止后过滤，剔除镜头/粒子/计时器等持续飘动地址。
    pub fn refine_candidates_live(
        &mut self,
        handle: &OwnedHandle,
        expect_moved: bool,
        min_displacement: f32,
        max_displacement: f32,
    ) -> Result<&[CoordinateCandidate], ProcessError> {
        if self.undo_stack.len() >= MAX_COORD_UNDO_DEPTH {
            self.undo_stack.remove(0);
        }
        self.undo_stack.push(self.candidates.clone());

        let max_item_len = self
            .candidates
            .iter()
            .map(|c| c.precision.byte_size())
            .max()
            .unwrap_or(12);
        let addrs: Vec<u64> = self.candidates.iter().map(|c| c.address).collect();
        let read_map = handle.read_addresses_batched(&addrs, max_item_len);
        let mut retained = Vec::new();
        let min_d = min_displacement as f64;
        let max_d = max_displacement as f64;

        for cand in &self.candidates {
            let Some(bytes) = read_map.get(&cand.address) else {
                continue;
            };
            let parsed_now: Option<[f64; 3]> = match cand.precision {
                CoordPrecision::Float64x3 => parse_f64x3_bytes(bytes),
                CoordPrecision::Float32x2 => parse_f32x2_bytes(bytes),
                CoordPrecision::Float32x3 | CoordPrecision::Auto3D => {
                    Coordinate3D::from_bytes(bytes).map(|c| c.to_f64_array())
                }
            };
            let Some(now_raw) = parsed_now else {
                continue;
            };
            let dist64 = distance_f64(cand.active_raw_f64, now_raw);
            let keep = if expect_moved {
                dist64 >= min_d && dist64 <= max_d
            } else {
                dist64 <= 0.05
            };
            if keep {
                let mut updated = cand.clone();
                updated.baseline_raw_f64 = cand.active_raw_f64;
                updated.active_raw_f64 = now_raw;
                updated.baseline_coord = cand.active_coord;
                updated.active_coord = Coordinate3D::from_f64_lossy(now_raw);
                updated.displacement = dist64 as f32;
                updated.confidence = (cand.confidence + 0.03).min(0.99);
                retained.push(updated);
            }
        }

        retained.sort_by(|a, b| {
            b.confidence
                .partial_cmp(&a.confidence)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        self.candidates = retained;
        Ok(&self.candidates)
    }

    /// 离线内存块接口第 1 步：摄入静止基准块（用于单元测试与离线块验证）。
    pub fn ingest_baseline(&mut self, blocks: &[crate::pointer_scan::MemoryBlock]) {
        self.clear();
        let scan_f32 = matches!(
            self.precision,
            CoordPrecision::Float32x3 | CoordPrecision::Auto3D
        );
        let scan_f64 = matches!(
            self.precision,
            CoordPrecision::Float64x3 | CoordPrecision::Auto3D
        );

        for block in blocks {
            if scan_f32 && block.data.len() >= 12 {
                let mut offset = 0;
                while offset + 12 <= block.data.len() {
                    if let Some(coord) = Coordinate3D::from_bytes(&block.data[offset..offset + 12])
                        && (coord.x.abs() > 0.001 || coord.y.abs() > 0.001 || coord.z.abs() > 0.001)
                    {
                        let addr = block.base_address + offset as u64;
                        self.baseline_snapshot.push((addr, coord));
                    }
                    offset += 4;
                }
            }
            if scan_f64 && block.data.len() >= 24 {
                let align_pad = ((8 - (block.base_address % 8)) % 8) as usize;
                let mut offset = align_pad;
                while offset + 24 <= block.data.len() {
                    if let Some(raw) = parse_f64x3_bytes(&block.data[offset..offset + 24])
                        && is_non_origin_f64(raw)
                    {
                        let addr = block.base_address + offset as u64;
                        self.baseline_f64_snapshot.push((addr, raw));
                    }
                    offset += 8;
                }
            }
        }
    }

    /// 离线内存块接口第 2 步：比对移动后的内存块列表。
    pub fn analyze_movement(
        &mut self,
        blocks: &[crate::pointer_scan::MemoryBlock],
        min_displacement: f32,
        max_displacement: f32,
    ) -> &[CoordinateCandidate] {
        self.candidates.clear();
        self.has_analyzed_once = true;

        let mut sorted_blocks: Vec<&crate::pointer_scan::MemoryBlock> = blocks.iter().collect();
        sorted_blocks.sort_unstable_by_key(|b| b.base_address);

        for &(addr, base_coord) in &self.baseline_snapshot {
            let pos = sorted_blocks.partition_point(|b| b.base_address <= addr);
            if pos == 0 {
                continue;
            }
            let blk = sorted_blocks[pos - 1];
            let offset = (addr - blk.base_address) as usize;
            if offset + 12 > blk.data.len() {
                continue;
            }
            if let Some(active_coord) = Coordinate3D::from_bytes(&blk.data[offset..offset + 12]) {
                let dist = base_coord.distance_to(&active_coord);
                if dist >= min_displacement && dist <= max_displacement {
                    self.candidates.push(CoordinateCandidate {
                        address: addr,
                        precision: CoordPrecision::Float32x3,
                        baseline_coord: base_coord,
                        active_coord,
                        baseline_raw_f64: base_coord.to_f64_array(),
                        active_raw_f64: active_coord.to_f64_array(),
                        displacement: dist,
                        confidence: score_displacement(dist),
                    });
                }
            }
        }

        let min_d = min_displacement as f64;
        let max_d = max_displacement as f64;
        for &(addr, base_raw) in &self.baseline_f64_snapshot {
            let pos = sorted_blocks.partition_point(|b| b.base_address <= addr);
            if pos == 0 {
                continue;
            }
            let blk = sorted_blocks[pos - 1];
            let offset = (addr - blk.base_address) as usize;
            if offset + 24 > blk.data.len() {
                continue;
            }
            if let Some(active_raw) = parse_f64x3_bytes(&blk.data[offset..offset + 24]) {
                let dist64 = distance_f64(base_raw, active_raw);
                if dist64 >= min_d && dist64 <= max_d {
                    let dist = dist64 as f32;
                    self.candidates.push(CoordinateCandidate {
                        address: addr,
                        precision: CoordPrecision::Float64x3,
                        baseline_coord: Coordinate3D::from_f64_lossy(base_raw),
                        active_coord: Coordinate3D::from_f64_lossy(active_raw),
                        baseline_raw_f64: base_raw,
                        active_raw_f64: active_raw,
                        displacement: dist,
                        confidence: score_displacement(dist),
                    });
                }
            }
        }

        self.finalize_candidates();
        &self.candidates
    }

    fn finalize_candidates(&mut self) {
        // 按精度与地址有序去重重叠滑窗（3×f32 去重 8B 滑窗，3×f64 去重 16B 滑窗）
        let mut by_addr = std::mem::take(&mut self.candidates);
        by_addr.sort_unstable_by(|a, b| {
            (a.precision as u8)
                .cmp(&(b.precision as u8))
                .then_with(|| a.address.cmp(&b.address))
        });
        let mut deduped: Vec<CoordinateCandidate> = Vec::with_capacity(by_addr.len());
        for cand in by_addr {
            let window = cand.precision.overlap_window();
            if let Some(last) = deduped.last_mut()
                && last.precision == cand.precision
                && cand.address.saturating_sub(last.address) < window
            {
                if cand.confidence > last.confidence {
                    *last = cand;
                }
            } else {
                deduped.push(cand);
            }
        }
        deduped.sort_by(|a, b| {
            b.confidence
                .partial_cmp(&a.confidence)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.address.cmp(&b.address))
        });
        self.candidates = deduped;
    }
}

fn score_displacement(dist: f32) -> f32 {
    if (1.0..=200.0).contains(&dist) {
        0.95
    } else if (200.0..=2000.0).contains(&dist) {
        0.85
    } else {
        0.70
    }
}

/// 读取单精度 3D 坐标（向后兼容接口）。
pub fn read_coordinate(
    handle: &OwnedHandle,
    address: Address,
) -> Result<Coordinate3D, ProcessError> {
    read_coordinate_typed(handle, address, CoordPrecision::Float32x3)
}

/// 按指定底层布局读取坐标并以双精度数组 `[x, y, z]` 返回（完整保留 UE5 `f64` 大世界精度）。
pub fn read_coordinate_f64(
    handle: &OwnedHandle,
    address: Address,
    precision: CoordPrecision,
) -> Result<[f64; 3], ProcessError> {
    match precision {
        CoordPrecision::Float64x3 => {
            let bytes = handle.read_memory(address, 24)?;
            parse_f64x3_bytes(&bytes).ok_or(ProcessError::MemoryRead { address, code: 0 })
        }
        CoordPrecision::Float32x2 => {
            let bytes = handle.read_memory(address, 8)?;
            parse_f32x2_bytes(&bytes).ok_or(ProcessError::MemoryRead { address, code: 0 })
        }
        CoordPrecision::Float32x3 | CoordPrecision::Auto3D => {
            let bytes = handle.read_memory(address, 12)?;
            Coordinate3D::from_bytes(&bytes)
                .map(|c| c.to_f64_array())
                .ok_or(ProcessError::MemoryRead { address, code: 0 })
        }
    }
}

/// 按指定底层布局读取坐标并返回 `Coordinate3D`。
pub fn read_coordinate_typed(
    handle: &OwnedHandle,
    address: Address,
    precision: CoordPrecision,
) -> Result<Coordinate3D, ProcessError> {
    read_coordinate_f64(handle, address, precision).map(Coordinate3D::from_f64_lossy)
}

/// 写入单精度 3D 坐标（向后兼容接口）。
pub fn write_coordinate(
    handle: &OwnedHandle,
    address: Address,
    coord: &Coordinate3D,
) -> Result<(), ProcessError> {
    write_coordinate_typed(handle, address, coord, CoordPrecision::Float32x3)
}

/// 按指定底层布局将双精度 `[x, y, z]` 写入目标进程内存（`Float32x2` 仅写 8 字节，不越界覆盖 `+0x08`）。
pub fn write_coordinate_f64(
    handle: &OwnedHandle,
    address: Address,
    raw_f64: [f64; 3],
    precision: CoordPrecision,
) -> Result<(), ProcessError> {
    match precision {
        CoordPrecision::Float64x3 => {
            let mut bytes = [0u8; 24];
            bytes[0..8].copy_from_slice(&raw_f64[0].to_le_bytes());
            bytes[8..16].copy_from_slice(&raw_f64[1].to_le_bytes());
            bytes[16..24].copy_from_slice(&raw_f64[2].to_le_bytes());
            handle.write_memory(address, &bytes)
        }
        CoordPrecision::Float32x2 => {
            let mut bytes = [0u8; 8];
            bytes[0..4].copy_from_slice(&(raw_f64[0] as f32).to_le_bytes());
            bytes[4..8].copy_from_slice(&(raw_f64[1] as f32).to_le_bytes());
            handle.write_memory(address, &bytes)
        }
        CoordPrecision::Float32x3 | CoordPrecision::Auto3D => {
            let c = Coordinate3D::from_f64_lossy(raw_f64);
            handle.write_memory(address, &c.to_bytes())
        }
    }
}

/// 按指定底层布局写入 `Coordinate3D`。
pub fn write_coordinate_typed(
    handle: &OwnedHandle,
    address: Address,
    coord: &Coordinate3D,
    precision: CoordPrecision,
) -> Result<(), ProcessError> {
    write_coordinate_f64(handle, address, coord.to_f64_array(), precision)
}

/// 瞬移角色至指定单精度 3D 坐标（向后兼容接口）。
pub fn teleport_to(
    handle: &OwnedHandle,
    address: Address,
    target: Coordinate3D,
) -> Result<(), ProcessError> {
    write_coordinate(handle, address, &target)
}

/// 按指定底层布局瞬移角色至指定坐标。
pub fn teleport_to_typed(
    handle: &OwnedHandle,
    address: Address,
    target: Coordinate3D,
    precision: CoordPrecision,
) -> Result<(), ProcessError> {
    write_coordinate_typed(handle, address, &target, precision)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_coordinate_roundtrip() {
        let coord = Coordinate3D::new(123.5, -456.75, 78.0);
        let bytes = coord.to_bytes();
        let decoded = Coordinate3D::from_bytes(&bytes).expect("Decoded failed");
        assert_eq!(coord, decoded);
        assert!(coord.is_valid());
    }

    #[test]
    fn test_coordinate_rejects_subnormal_int_noise() {
        let mut bytes = [0u8; 12];
        bytes[0..4].copy_from_slice(&1_i32.to_le_bytes());
        bytes[4..8].copy_from_slice(&2_i32.to_le_bytes());
        bytes[8..12].copy_from_slice(&3_i32.to_le_bytes());
        assert!(Coordinate3D::from_bytes(&bytes).is_none());
    }

    #[test]
    fn test_coordinate_distance() {
        let p1 = Coordinate3D::new(0.0, 0.0, 0.0);
        let p2 = Coordinate3D::new(3.0, 4.0, 0.0);
        assert!((p1.distance_to(&p2) - 5.0).abs() < 1e-4);
        assert!((p1.horizontal_distance_to(&p2) - 5.0).abs() < 1e-4);
    }

    #[test]
    fn test_coordinate_radar_detection_f32_and_ue5_f64() {
        let mut radar = CoordinateRadar::with_precision(CoordPrecision::Auto3D);

        let mut data1 = vec![0u8; 96];
        let c1 = Coordinate3D::new(10.0, 20.0, 5.0);
        data1[0..12].copy_from_slice(&c1.to_bytes());
        // 在 +0x20 放置 UE5 LWC 3×f64 大世界坐标
        data1[32..40].copy_from_slice(&250_000.5_f64.to_le_bytes());
        data1[40..48].copy_from_slice(&(-410_000.25_f64).to_le_bytes());
        data1[48..56].copy_from_slice(&920.0_f64.to_le_bytes());

        let blocks1 = vec![crate::pointer_scan::MemoryBlock {
            base_address: 0x1000,
            data: data1,
        }];

        radar.ingest_baseline(&blocks1);
        assert!(radar.baseline_count() >= 2);

        let mut data2 = vec![0u8; 96];
        let c2 = Coordinate3D::new(25.0, 40.0, 5.0);
        data2[0..12].copy_from_slice(&c2.to_bytes());
        data2[32..40].copy_from_slice(&250_030.5_f64.to_le_bytes());
        data2[40..48].copy_from_slice(&(-409_960.25_f64).to_le_bytes());
        data2[48..56].copy_from_slice(&920.0_f64.to_le_bytes());

        let blocks2 = vec![crate::pointer_scan::MemoryBlock {
            base_address: 0x1000,
            data: data2,
        }];

        let results = radar.analyze_movement(&blocks2, 5.0, 100.0);
        assert!(
            results
                .iter()
                .any(|r| r.address == 0x1000 && r.precision == CoordPrecision::Float32x3),
            "must detect 3xf32 coordinate at 0x1000"
        );
        let ue5_hit = results
            .iter()
            .find(|r| r.address == 0x1020 && r.precision == CoordPrecision::Float64x3)
            .expect("must detect UE5 3xf64 coordinate at 0x1020");
        assert!((ue5_hit.displacement - 50.0).abs() < 1e-2);
        assert!((ue5_hit.active_raw_f64[0] - 250_030.5).abs() < 1e-6);

        // 验证撤销回到第 1 步基准状态
        assert!(radar.undo_last_step());
        assert!(radar.candidates.is_empty());
        assert!(radar.has_baseline());
    }
}

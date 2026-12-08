//! 锚点邻域结构观察器（Neighbor Struct Inspector）。
//!
//! 围绕已确认的锚点地址（如角色生命值）读取局部连续内存，客观标注相邻字段的类型与结构特征：
//! - 相邻同源/上限字段（如 `+0x04` 处的 `MaxHP`）；
//! - 连续 3×Float32 向量（疑似世界坐标 XYZ）；
//! - 常见移速/跳跃浮点量纲、1.0 附近倍率字段与相邻整数字段；
//! - 试改建议值一律采用相对小幅调整（如 `+20%` 或 `1.5x`），禁止推荐 `99999` / `3.0` 等容易引发溢出的固定魔数。

use serde::{Deserialize, Serialize};

use crate::process::{OwnedHandle, ProcessError};
use crate::snapshot::is_non_noise_f32;
use crate::{Address, ValueType};

/// 邻域结构体成员的启发式分类标签（仅作结构观察参考，需试改验证）。
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum InferredSemantic {
    /// 与锚点紧邻且数值相等或略大的同类型字段（常见于 CurrentHP 旁的 MaxHP / CurrentAmmo 旁的 MaxAmmo）
    AdjacentCap,
    /// 行走/奔跑速度常见区间（如 150.0 ~ 1200.0f）
    MovementSpeed,
    /// 垂直跳跃初速度常见区间（如 350.0 ~ 900.0f，典型值 420.0f / 500.0f）
    JumpVelocity,
    /// 1.0f 附近浮点系数（0.8 ~ 1.25f，可能是属性倍率，也可能是 UI 透明度或缩放）
    StatMultiplier,
    /// 连续 3×Float32 空间向量 (X, Y, Z)
    CoordinateXYZ,
    /// 较大整数资源字段
    ResourcePool,
    /// 常规正整数属性字段
    CombatStat,
    /// 其他未分类数值字段
    GenericNumeric,
}

impl InferredSemantic {
    pub const fn label(self) -> &'static str {
        match self {
            Self::AdjacentCap => "相邻同源/疑似上限",
            Self::MovementSpeed => "疑似移动速度浮点",
            Self::JumpVelocity => "疑似跳跃初速度浮点",
            Self::StatMultiplier => "1.0 附近浮点系数",
            Self::CoordinateXYZ => "连续 3×f32 空间向量",
            Self::ResourcePool => "相邻较大整数字段",
            Self::CombatStat => "相邻整数字段",
            Self::GenericNumeric => "通用数值字段",
        }
    }

    pub const fn short_badge(self) -> &'static str {
        match self {
            Self::AdjacentCap => "相邻上限",
            Self::MovementSpeed => "移速候选",
            Self::JumpVelocity => "跳跃候选",
            Self::StatMultiplier => "浮点系数",
            Self::CoordinateXYZ => "三维向量",
            Self::ResourcePool => "整数池",
            Self::CombatStat => "整数字段",
            Self::GenericNumeric => "字段",
        }
    }
}

/// 邻域结构扫描发现的候选字段。
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CompanionCandidate {
    pub address: Address,
    pub offset_from_anchor: i64,
    pub value_type: ValueType,
    pub current_value: String,
    pub inferred_semantic: InferredSemantic,
    /// 局部结构匹配评分（0~95，仅作排序权重，不代表确定性置信度）。
    pub confidence_score: u8,
    pub description: String,
    /// 温和相对试改值（配合多步字节备份可随时一键撤销）。
    pub suggested_boost_value: String,
}

#[derive(Clone, Debug)]
pub struct CompanionStructScanner {
    pub scan_range_before: usize,
    pub scan_range_after: usize,
}

impl Default for CompanionStructScanner {
    fn default() -> Self {
        Self::new(0x200, 0x400)
    }
}

impl CompanionStructScanner {
    pub const fn new(scan_range_before: usize, scan_range_after: usize) -> Self {
        Self {
            scan_range_before,
            scan_range_after,
        }
    }

    /// 围绕 `anchor_address` 单次裁剪读取可读页面并分析相邻字段。
    pub fn scan_entity_around(
        &self,
        handle: &OwnedHandle,
        anchor_address: Address,
    ) -> Result<Vec<CompanionCandidate>, ProcessError> {
        let desired_start = anchor_address.saturating_sub(self.scan_range_before as u64);
        let desired_end = anchor_address.saturating_add(self.scan_range_after as u64);

        if let Some(reg) = handle.query_region_at(anchor_address)
            && reg.readable
        {
            let reg_end = reg.base_address.saturating_add(reg.region_size);
            let clip_start = reg.base_address.max(desired_start);
            let clip_end = reg_end.min(desired_end);
            if clip_start < clip_end
                && let Ok(buf) = handle.read_memory(clip_start, (clip_end - clip_start) as usize)
            {
                return Ok(Self::analyze_buffer(&buf, clip_start, anchor_address));
            }
        }

        let desired_len = (desired_end - desired_start) as usize;
        let segments = handle.read_readable_ranges_coalesced(desired_start, desired_len)?;
        for (seg_start, buf) in segments {
            let seg_end = seg_start.saturating_add(buf.len() as u64);
            if anchor_address >= seg_start && anchor_address < seg_end {
                return Ok(Self::analyze_buffer(&buf, seg_start, anchor_address));
            }
        }

        let _ = handle.read_memory(anchor_address, 4)?;
        Ok(Vec::new())
    }

    /// 对原始内存缓冲区执行邻域字段结构分析（纯函数，便于离线分析与单元测试）。
    pub fn analyze_buffer(
        buffer: &[u8],
        start_addr: Address,
        anchor_address: Address,
    ) -> Vec<CompanionCandidate> {
        let mut results = Vec::new();

        // 若锚点本身落在缓冲区内，提取其 4 字节整数/浮点快照，用于识别紧邻上限字段（如 +0x04 MaxHP）
        let (anchor_i32, anchor_f32) = if anchor_address >= start_addr {
            let off = (anchor_address - start_addr) as usize;
            if off + 4 <= buffer.len() {
                let raw: [u8; 4] = buffer[off..off + 4].try_into().unwrap();
                (
                    Some(i32::from_le_bytes(raw)),
                    Some(f32::from_le_bytes(raw)).filter(|v| is_non_noise_f32(*v)),
                )
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        let step = 4usize;
        let mut i = 0usize;
        let mut last_coord_end: Address = 0;

        while i + 4 <= buffer.len() {
            let curr_addr = start_addr + i as u64;
            let offset_from_anchor = curr_addr as i64 - anchor_address as i64;

            if offset_from_anchor == 0 {
                i += step;
                continue;
            }

            // 过滤 8 字节对齐的典型 x64 用户态指针，避免将虚表指针/组件指针拆成两个伪整数或伪浮点
            if curr_addr.is_multiple_of(8) && i + 8 <= buffer.len() {
                let raw_u64 = u64::from_le_bytes(buffer[i..i + 8].try_into().unwrap());
                if (0x0000_0100_0000_0000..=0x0000_7FFF_FFFF_FFFF).contains(&raw_u64) {
                    i += 8;
                    continue;
                }
            }

            let slice = &buffer[i..i + 4];
            if slice.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
                i += step;
                continue;
            }

            let f32_val = f32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
            let i32_val = i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);

            // 0. 紧邻同源/上限检测（±0x04 / ±0x08，如 CurrentHP=75/100 紧邻 MaxHP=100）
            let mut matched_adjacent_cap = false;
            if matches!(offset_from_anchor.abs(), 4 | 8) {
                if let Some(a_i32) = anchor_i32
                    && (1..=500_000).contains(&a_i32)
                    && i32_val >= a_i32
                    && i32_val <= a_i32.saturating_mul(10)
                {
                    let gentle = i32_val.saturating_add((i32_val / 5).max(10));
                    results.push(CompanionCandidate {
                        address: curr_addr,
                        offset_from_anchor,
                        value_type: ValueType::Int32,
                        current_value: i32_val.to_string(),
                        inferred_semantic: InferredSemantic::AdjacentCap,
                        confidence_score: 90,
                        description: format!(
                            "紧邻锚点的同量级整数字段 (偏移 {:+04X}，常见为上限值或镜像值): {}",
                            offset_from_anchor, i32_val
                        ),
                        suggested_boost_value: gentle.to_string(),
                    });
                    matched_adjacent_cap = true;
                } else if let Some(a_f32) = anchor_f32
                    && (1.0..=500_000.0).contains(&a_f32)
                    && is_non_noise_f32(f32_val)
                    && f32_val >= a_f32
                    && f32_val <= a_f32 * 10.0
                {
                    let gentle = (f32_val * 1.2).round();
                    results.push(CompanionCandidate {
                        address: curr_addr,
                        offset_from_anchor,
                        value_type: ValueType::Float32,
                        current_value: format!("{:.1}", f32_val),
                        inferred_semantic: InferredSemantic::AdjacentCap,
                        confidence_score: 88,
                        description: format!(
                            "紧邻锚点的同量级浮点字段 (偏移 {:+04X}，常见为上限值): {:.1}",
                            offset_from_anchor, f32_val
                        ),
                        suggested_boost_value: format!("{:.1}", gentle),
                    });
                    matched_adjacent_cap = true;
                }
            }

            // 1. 连续 3×Float32 空间坐标向量检测（先前枚举存在但从未实现）
            if curr_addr >= last_coord_end && i + 12 <= buffer.len() {
                let spans_anchor =
                    anchor_address >= curr_addr && anchor_address < curr_addr.saturating_add(12);
                if !spans_anchor
                    && let Some((x, y, z)) = parse_plausible_coord_triple(&buffer[i..i + 12])
                {
                    results.push(CompanionCandidate {
                        address: curr_addr,
                        offset_from_anchor,
                        value_type: ValueType::Float32,
                        current_value: format!("({:.1}, {:.1}, {:.1})", x, y, z),
                        inferred_semantic: InferredSemantic::CoordinateXYZ,
                        confidence_score: 84,
                        description: format!(
                            "连续 3×Float32 向量 (偏移 {:+04X}): X={:.1}, Y={:.1}, Z={:.1}",
                            offset_from_anchor, x, y, z
                        ),
                        suggested_boost_value: format!("{:.1}", x + 5.0),
                    });
                    last_coord_end = curr_addr + 12;
                }
            }

            // 2. Float32 单字段启发式特征（相对安全试改值 1.5x）
            if !matched_adjacent_cap && is_non_noise_f32(f32_val) && f32_val.abs() > 0.0001 {
                if (0.8..=1.25).contains(&f32_val) {
                    let is_exact_one = (f32_val - 1.0).abs() < 0.0001;
                    let score = if is_exact_one { 82 } else { 72 };
                    results.push(CompanionCandidate {
                        address: curr_addr,
                        offset_from_anchor,
                        value_type: ValueType::Float32,
                        current_value: format!("{:.2}", f32_val),
                        inferred_semantic: InferredSemantic::StatMultiplier,
                        confidence_score: score,
                        description: format!(
                            "1.0 附近浮点字段 (偏移 {:+04X}，可能为倍率或缩放系数，请小幅试改验证): {:.2}",
                            offset_from_anchor, f32_val
                        ),
                        suggested_boost_value: format!("{:.2}", f32_val * 1.5),
                    });
                } else if is_typical_move_speed(f32_val)
                    || (150.0..350.0).contains(&f32_val)
                    || (900.0..=1200.0).contains(&f32_val)
                {
                    let score = if is_typical_move_speed(f32_val) {
                        86
                    } else {
                        74
                    };
                    results.push(CompanionCandidate {
                        address: curr_addr,
                        offset_from_anchor,
                        value_type: ValueType::Float32,
                        current_value: format!("{:.1}", f32_val),
                        inferred_semantic: InferredSemantic::MovementSpeed,
                        confidence_score: score,
                        description: format!(
                            "移动速度常见区间浮点 (偏移 {:+04X}): {:.1}",
                            offset_from_anchor, f32_val
                        ),
                        suggested_boost_value: format!("{:.1}", (f32_val * 1.5).round()),
                    });
                } else if (350.0..=900.0).contains(&f32_val) {
                    let is_typical_jump =
                        (f32_val - 420.0).abs() < 1.0 || (f32_val - 500.0).abs() < 1.0;
                    results.push(CompanionCandidate {
                        address: curr_addr,
                        offset_from_anchor,
                        value_type: ValueType::Float32,
                        current_value: format!("{:.1}", f32_val),
                        inferred_semantic: InferredSemantic::JumpVelocity,
                        confidence_score: if is_typical_jump { 83 } else { 72 },
                        description: format!(
                            "跳跃初速度常见区间浮点 (偏移 {:+04X}): {:.1}",
                            offset_from_anchor, f32_val
                        ),
                        suggested_boost_value: format!("{:.1}", (f32_val * 1.5).round()),
                    });
                }
            }

            // 3. Int32 单字段特征（使用 +20% 温和相对增量，禁用 99999 / ×5 魔数）
            if !matched_adjacent_cap && (10..=99999).contains(&i32_val) {
                let gentle = i32_val.saturating_add((i32_val / 5).max(10));
                if (20..=999).contains(&i32_val) {
                    results.push(CompanionCandidate {
                        address: curr_addr,
                        offset_from_anchor,
                        value_type: ValueType::Int32,
                        current_value: i32_val.to_string(),
                        inferred_semantic: InferredSemantic::CombatStat,
                        confidence_score: 68,
                        description: format!(
                            "相邻正整数字段 (偏移 {:+04X}): {}",
                            offset_from_anchor, i32_val
                        ),
                        suggested_boost_value: gentle.to_string(),
                    });
                } else if (1000..=99999).contains(&i32_val) {
                    results.push(CompanionCandidate {
                        address: curr_addr,
                        offset_from_anchor,
                        value_type: ValueType::Int32,
                        current_value: i32_val.to_string(),
                        inferred_semantic: InferredSemantic::ResourcePool,
                        confidence_score: 64,
                        description: format!(
                            "相邻较大整数字段 (偏移 {:+04X}): {}",
                            offset_from_anchor, i32_val
                        ),
                        suggested_boost_value: gentle.to_string(),
                    });
                }
            }

            i += step;
        }

        results.sort_by(|a, b| {
            b.confidence_score
                .cmp(&a.confidence_score)
                .then_with(|| a.offset_from_anchor.abs().cmp(&b.offset_from_anchor.abs()))
        });

        results
    }
}

/// 识别结构体中疑似 `(X, Y, Z)` 的连续 3×f32 向量：
/// - 三个分量均为非次正规噪点的有限浮点数且在常见世界坐标范围内；
/// - 排除含 `1.0` 的三元组（避免将 `(1,1,1)` 缩放向量或带 `1.0x` 倍率字段的相邻三浮点数误标为坐标）；
/// - 排除含典型独立移速档位（300/450/600/800）的跨字段组合。
fn parse_plausible_coord_triple(bytes: &[u8]) -> Option<(f32, f32, f32)> {
    if bytes.len() < 12 {
        return None;
    }
    let x = f32::from_le_bytes(bytes[0..4].try_into().ok()?);
    let y = f32::from_le_bytes(bytes[4..8].try_into().ok()?);
    let z = f32::from_le_bytes(bytes[8..12].try_into().ok()?);
    if !is_non_noise_f32(x) || !is_non_noise_f32(y) || !is_non_noise_f32(z) {
        return None;
    }
    if x.abs() > 500_000.0 || y.abs() > 500_000.0 || z.abs() > 500_000.0 {
        return None;
    }
    if (x - 1.0).abs() < 1e-3 || (y - 1.0).abs() < 1e-3 || (z - 1.0).abs() < 1e-3 {
        return None;
    }
    if is_typical_move_speed(x) || is_typical_move_speed(y) || is_typical_move_speed(z) {
        return None;
    }
    let non_zero_count =
        usize::from(x.abs() >= 0.5) + usize::from(y.abs() >= 0.5) + usize::from(z.abs() >= 0.5);
    if non_zero_count < 2 {
        return None;
    }
    Some((x, y, z))
}

#[inline]
fn is_typical_move_speed(v: f32) -> bool {
    (v - 300.0).abs() < 1.0
        || (v - 450.0).abs() < 1.0
        || (v - 600.0).abs() < 1.0
        || (v - 800.0).abs() < 1.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C)]
    struct SimulatedPlayerActor {
        health: i32,        // +0x00: 100
        max_health: i32,    // +0x04: 100
        mana: i32,          // +0x08: 50
        coins: i32,         // +0x0C: 500
        pos_x: f32,         // +0x10: 12.5
        pos_y: f32,         // +0x14: 25.0
        pos_z: f32,         // +0x18: 0.0
        move_speed: f32,    // +0x1C: 600.0
        jump_velocity: f32, // +0x20: 420.0
        damage_mult: f32,   // +0x24: 1.0
        attack_power: i32,  // +0x28: 85
    }

    #[test]
    fn test_companion_scan_objective_inspector() {
        let actor = SimulatedPlayerActor {
            health: 100,
            max_health: 100,
            mana: 50,
            coins: 500,
            pos_x: 12.5,
            pos_y: 25.0,
            pos_z: 0.0,
            move_speed: 600.0,
            jump_velocity: 420.0,
            damage_mult: 1.0,
            attack_power: 85,
        };

        let slice = unsafe {
            std::slice::from_raw_parts(
                &actor as *const _ as *const u8,
                std::mem::size_of::<SimulatedPlayerActor>(),
            )
        };

        let anchor_addr = 0x7FF6_1000_0000;
        let candidates = CompanionStructScanner::analyze_buffer(slice, anchor_addr, anchor_addr);

        assert!(!candidates.is_empty(), "Should discover candidates");

        // 0. 紧邻上限 MaxHealth (+0x04 = 100) 应被识别为 AdjacentCap，且建议值为温和相对值 120 而非 99999
        let cap_cand = candidates
            .iter()
            .find(|c| c.offset_from_anchor == 0x04)
            .expect("Should find adjacent cap at +0x04");
        assert_eq!(cap_cand.inferred_semantic, InferredSemantic::AdjacentCap);
        assert_eq!(cap_cand.suggested_boost_value, "120");

        // 1. 连续 3×f32 坐标 (+0x10 = 12.5, 25.0, 0.0) 应被识别为 CoordinateXYZ
        let coord_cand = candidates
            .iter()
            .find(|c| c.inferred_semantic == InferredSemantic::CoordinateXYZ)
            .expect("Should find CoordinateXYZ at +0x10");
        assert_eq!(coord_cand.offset_from_anchor, 0x10);
        assert_eq!(coord_cand.current_value, "(12.5, 25.0, 0.0)");

        // 2. 1.0 附近系数 (+0x24) 建议试改应为温和 1.50 而非 3.0
        let mult_cand = candidates
            .iter()
            .find(|c| c.inferred_semantic == InferredSemantic::StatMultiplier)
            .expect("Should find stat multiplier");
        assert_eq!(mult_cand.offset_from_anchor, 0x24);
        assert_eq!(mult_cand.current_value, "1.00");
        assert_eq!(mult_cand.suggested_boost_value, "1.50");

        // 3. 移动速度 (+0x1C = 600.0) 建议试改应为 1.5x (900.0) 而非固定 1200
        let speed_cand = candidates
            .iter()
            .find(|c| c.inferred_semantic == InferredSemantic::MovementSpeed)
            .expect("Should find movement speed");
        assert_eq!(speed_cand.offset_from_anchor, 0x1C);
        assert_eq!(speed_cand.current_value, "600.0");
        assert_eq!(speed_cand.suggested_boost_value, "900.0");

        // 4. 跳跃速度 (+0x20 = 420.0) 与攻击整数字段 (+0x28 = 85 -> 温和试改 102)
        let jump_cand = candidates
            .iter()
            .find(|c| c.inferred_semantic == InferredSemantic::JumpVelocity)
            .expect("Should find jump velocity at +0x20");
        assert_eq!(jump_cand.offset_from_anchor, 0x20);

        let attack_cand = candidates
            .iter()
            .find(|c| c.offset_from_anchor == 0x28)
            .expect("Should find field at offset +0x28");
        assert_eq!(attack_cand.inferred_semantic, InferredSemantic::CombatStat);
        assert_eq!(attack_cand.current_value, "85");
        assert_eq!(attack_cand.suggested_boost_value, "102");
    }
}

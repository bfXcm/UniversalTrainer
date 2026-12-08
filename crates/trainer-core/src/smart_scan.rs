//! Guided scanning attribute presets, player actions, and safe relative edit suggestions.
//!
//! 关键修正：
//! - 拆分方向相反的“技能冷却计时器 (越小越快，归零无冷却)”与“动作/攻击速度倍率 (越大越快)”；
//! - 各属性模板补齐 `Float64` / `Float32` / `Int16` 等真实单机引擎常用存储类型；
//! - 废弃硬编码的 `999999` / `1200.0` / `0.05` 推荐值，改为基于实测当前值与相邻上限字段的相对安全操作。

use serde::{Deserialize, Serialize};

use crate::{Address, NextScanFilter, ValueType};

/// 常见单机游戏属性类别模板（保留旧枚举变体名称以兼容既有 `.utt` 工程表反序列化）。
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum AttributePreset {
    /// 生命值 / 护盾 / 蓝量 (常见 Float32 / Int32 / Float64)
    HealthOrMana,
    /// 体力 / 耐力 / 精力条 (常见持续变动 Float32 / Float64 / Int32)
    StaminaOrEnergy,
    /// 金币 / 弹药 / 物品数量 / 经验值 (常见 Int32 / Int64 / Float64 / Float32 / Int16)
    CurrencyOrAmmo,
    /// 技能冷却 / 装弹倒计时 (常见倒计时 Float32 / Float64 -> 0.0)
    CooldownTimer,
    /// 移动速度 / 跳跃力 (常见 Float32 / Float64，按当前值相对倍率调整)
    MovementSpeed,
    /// 攻击速度 / 动作倍率 (越大越快，与冷却倒计时严格区分)
    ActionSpeedMultiplier,
    /// 兼容旧版 `.utt` 字段标签
    AttackSpeedOrCooldown,
    /// 自定义通用数值
    Custom,
}

impl AttributePreset {
    /// 界面展示的核心预设列表（隐藏已拆分的旧版混合项 `AttackSpeedOrCooldown`）。
    pub const UI_PRESETS: [Self; 7] = [
        Self::HealthOrMana,
        Self::StaminaOrEnergy,
        Self::CurrencyOrAmmo,
        Self::CooldownTimer,
        Self::MovementSpeed,
        Self::ActionSpeedMultiplier,
        Self::Custom,
    ];

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::HealthOrMana => "生命 / 护盾 / 魔法",
            Self::StaminaOrEnergy => "体力 / 耐力 / 能量条",
            Self::CurrencyOrAmmo => "金币 / 弹药 / 道具 / 经验",
            Self::CooldownTimer => "技能冷却 / 倒计时",
            Self::MovementSpeed => "移动速度 / 跳跃高度",
            Self::ActionSpeedMultiplier => "攻击速度 / 动作倍率",
            Self::AttackSpeedOrCooldown => "攻速或冷却 (旧版兼容)",
            Self::Custom => "自定义通用数值",
        }
    }

    pub const fn short_name(self) -> &'static str {
        match self {
            Self::HealthOrMana => "生命/护盾",
            Self::StaminaOrEnergy => "体力/耐力",
            Self::CurrencyOrAmmo => "金币/弹药",
            Self::CooldownTimer => "技能冷却",
            Self::MovementSpeed => "移速/跳跃",
            Self::ActionSpeedMultiplier | Self::AttackSpeedOrCooldown => "攻速/倍率",
            Self::Custom => "通用数值",
        }
    }

    /// 该属性在主流单机引擎（Unity / Unreal / GameMaker / RPG Maker / Native）中的候选存储类型。
    pub const fn candidate_types(self) -> &'static [ValueType] {
        match self {
            Self::HealthOrMana | Self::StaminaOrEnergy => {
                &[ValueType::Float32, ValueType::Int32, ValueType::Float64]
            }
            Self::CurrencyOrAmmo => &[
                ValueType::Int32,
                ValueType::Int64,
                ValueType::Float64,
                ValueType::Float32,
            ],
            Self::CooldownTimer
            | Self::MovementSpeed
            | Self::ActionSpeedMultiplier
            | Self::AttackSpeedOrCooldown => &[ValueType::Float32, ValueType::Float64],
            Self::Custom => &[
                ValueType::Int32,
                ValueType::Float32,
                ValueType::Float64,
                ValueType::Int64,
            ],
        }
    }

    /// 采集操作提示（告诉玩家在游戏内做什么动作最容易筛出真实地址）。
    pub const fn capture_guide(self) -> &'static str {
        match self {
            Self::HealthOrMana => {
                "操作建议：有数字直接搜精确值；无数字血条先采初始快照 -> 挨打掉血按“减少” -> 原地不动按“未变”排噪 -> 吃药回血按“增加”"
            }
            Self::StaminaOrEnergy => {
                "操作建议：满耐力静止采初始快照 -> 冲刺/翻滚消耗后按“减少” -> 恢复满耐力后按“回到初始值”"
            }
            Self::CurrencyOrAmmo => {
                "操作建议：输入当前数量采集 -> 花钱/开枪消耗后搜新数量（或按“减少”）；金币/材料建议单次加值而非死锁，避免卡死背包"
            }
            Self::CooldownTimer => {
                "操作建议：技能就绪时采初始 -> 释放技能瞬间按“增加” -> 冷却读秒中连按 2 次“减少” -> 冷却结束按“回到初始值”"
            }
            Self::MovementSpeed => {
                "操作建议：普通行走/站立采初始 -> 按住冲刺或穿加速装备时按“增加/变动” -> 停止冲刺恢复原状按“回到初始值”"
            }
            Self::ActionSpeedMultiplier | Self::AttackSpeedOrCooldown => {
                "操作建议：无攻速增益时采初始 -> 触发加速技能/装备攻速词条时按“增加” -> 增益结束按“回到初始值”"
            }
            Self::Custom => {
                "操作建议：已知数字用精确初采，未知数字用全量快照，随后结合游戏内增/减/未变/回到初始值收敛"
            }
        }
    }

    /// 粗粒度合理性辅助（仅用于候选排序参考，绝不再用于在首扫时硬丢弃 0 基线或缩放/混淆值）。
    pub fn is_reasonable_value(self, val_f64: f64) -> bool {
        if !val_f64.is_finite() {
            return false;
        }
        match self {
            Self::HealthOrMana | Self::StaminaOrEnergy => (0.0..=100_000_000.0).contains(&val_f64),
            Self::MovementSpeed => (0.0..=10_000.0).contains(&val_f64),
            Self::CooldownTimer => (0.0..=3600.0).contains(&val_f64),
            Self::ActionSpeedMultiplier | Self::AttackSpeedOrCooldown => {
                (0.01..=1000.0).contains(&val_f64)
            }
            Self::CurrencyOrAmmo => (0.0..=9_000_000_000.0).contains(&val_f64),
            Self::Custom => true,
        }
    }

    /// 根据候选地址的**实时当前值**、**数值类型**以及可选的**相邻上限值**，生成安全、不越界的修改动作建议。
    pub fn suggest_safe_edits(
        self,
        vt: ValueType,
        current_value: f64,
        adjacent_cap: Option<f64>,
    ) -> Vec<SafeEditSuggestion> {
        let mut out = Vec::new();
        let cur_str = format_value_for_type(current_value, vt);

        match self {
            Self::HealthOrMana | Self::StaminaOrEnergy => {
                if let Some(cap) = adjacent_cap
                    && cap >= current_value
                    && cap > 0.0
                {
                    let cap_str = format_value_for_type(cap, vt);
                    out.push(SafeEditSuggestion {
                        label: format!("锁满上限 ({cap_str})"),
                        target_value: cap_str,
                        should_freeze: true,
                        description: "按相邻上限字段锁定，避免超出角色真实上限引发异常",
                    });
                }
                out.push(SafeEditSuggestion {
                    label: format!("锁定当前 ({cur_str})"),
                    target_value: cur_str,
                    should_freeze: true,
                    description: "将当前数值原位锁定（兼容 0~1 归一化血条与常规数值）",
                });
                let gentle = gentle_test_value(current_value, vt);
                out.push(SafeEditSuggestion {
                    label: format!("温和试改 ({gentle})"),
                    target_value: gentle,
                    should_freeze: false,
                    description: "单次小幅改值并备份原字节，验证游戏界面/逻辑是否响应",
                });
            }
            Self::CurrencyOrAmmo => {
                let plus_small = add_delta_for_type(current_value, 100.0, vt);
                out.push(SafeEditSuggestion {
                    label: format!("单次 +100 ({plus_small})"),
                    target_value: plus_small,
                    should_freeze: false,
                    description: "单次增加 100（不持续锁定，避免卡死商店结算或背包合并）",
                });
                if !matches!(vt, ValueType::Int8 | ValueType::UInt8) {
                    let plus_large = add_delta_for_type(current_value, 1000.0, vt);
                    out.push(SafeEditSuggestion {
                        label: format!("单次 +1000 ({plus_large})"),
                        target_value: plus_large,
                        should_freeze: false,
                        description: "单次增加 1000（支持一键撤销回原值）",
                    });
                }
                out.push(SafeEditSuggestion {
                    label: format!("锁定当前 ({cur_str})"),
                    target_value: cur_str,
                    should_freeze: true,
                    description: "适用于武器当前弹夹数量锁定（无限弹药免换弹）",
                });
            }
            Self::CooldownTimer => {
                let zero_str = if vt.is_float() {
                    String::from("0.0")
                } else {
                    String::from("0")
                };
                out.push(SafeEditSuggestion {
                    label: String::from("锁定归零 (无冷却)"),
                    target_value: zero_str.clone(),
                    should_freeze: true,
                    description: "持续将倒计时计时器清零以消除冷却等待",
                });
                out.push(SafeEditSuggestion {
                    label: String::from("单次归零试改"),
                    target_value: zero_str,
                    should_freeze: false,
                    description: "单次写入 0 测试当前技能是否立即就绪",
                });
            }
            Self::MovementSpeed | Self::ActionSpeedMultiplier | Self::AttackSpeedOrCooldown => {
                let base = if current_value.abs() > 1e-3 {
                    current_value
                } else {
                    1.0
                };
                let x1_5 = format_value_for_type(base * 1.5, vt);
                let x2_0 = format_value_for_type(base * 2.0, vt);
                out.push(SafeEditSuggestion {
                    label: format!("试改 1.5x ({x1_5})"),
                    target_value: x1_5,
                    should_freeze: false,
                    description: "按当前实测基准放大 1.5 倍（同时兼容 Unity m/s、UE cm/s 与 1.0x 倍率）",
                });
                out.push(SafeEditSuggestion {
                    label: format!("锁定 2.0x ({x2_0})"),
                    target_value: x2_0,
                    should_freeze: true,
                    description: "按当前实测基准锁定 2.0 倍速度，避免硬编码数值导致穿模飞出地图",
                });
            }
            Self::Custom => {
                let gentle = gentle_test_value(current_value, vt);
                out.push(SafeEditSuggestion {
                    label: format!("温和试改 ({gentle})"),
                    target_value: gentle,
                    should_freeze: false,
                    description: "备份原字节后小幅修改，验证是否为真实逻辑地址",
                });
                out.push(SafeEditSuggestion {
                    label: format!("锁定当前 ({cur_str})"),
                    target_value: cur_str,
                    should_freeze: true,
                    description: "锁定当前实时数值",
                });
            }
        }
        out
    }
}

/// 基于候选当前值的安全修改建议（替代固定硬编码魔法数字）。
#[derive(Clone, Debug, PartialEq)]
pub struct SafeEditSuggestion {
    pub label: String,
    pub target_value: String,
    pub should_freeze: bool,
    pub description: &'static str,
}

pub fn format_value_for_type(val: f64, vt: ValueType) -> String {
    match vt {
        ValueType::Int8 => (val.round().clamp(i8::MIN as f64, i8::MAX as f64) as i8).to_string(),
        ValueType::UInt8 => (val.round().clamp(0.0, u8::MAX as f64) as u8).to_string(),
        ValueType::Int16 => {
            (val.round().clamp(i16::MIN as f64, i16::MAX as f64) as i16).to_string()
        }
        ValueType::UInt16 => (val.round().clamp(0.0, u16::MAX as f64) as u16).to_string(),
        ValueType::Int32 => {
            (val.round().clamp(i32::MIN as f64, i32::MAX as f64) as i32).to_string()
        }
        ValueType::Int64 => (val.round() as i64).to_string(),
        ValueType::Float32 | ValueType::Float64 => {
            if val.abs() > 0.0 && val.abs() <= 2.0 {
                format!("{val:.3}")
            } else if val.fract().abs() < 1e-3 {
                format!("{val:.1}")
            } else {
                format!("{val:.2}")
            }
        }
    }
}

pub fn gentle_test_value(cur: f64, vt: ValueType) -> String {
    if vt.is_float() {
        // 识别 0.0~1.0 归一化比例血条：不盲目 +10，改为温和 +0.15 (上限 1.0) 或若已为 1.0 则试改 0.85
        if (0.0..=1.0).contains(&cur) && cur > 0.0 {
            let next = if cur >= 0.95 {
                (cur - 0.15).max(0.1)
            } else {
                (cur + 0.15).min(1.0)
            };
            return format!("{next:.3}");
        }
        let delta = (cur.abs() * 0.2).max(2.0);
        format_value_for_type(cur + delta, vt)
    } else {
        let step = if matches!(vt, ValueType::Int8 | ValueType::UInt8) {
            5.0
        } else {
            (cur.abs() * 0.2).round().clamp(10.0, 200.0)
        };
        add_delta_for_type(cur, step, vt)
    }
}

fn add_delta_for_type(cur: f64, delta: f64, vt: ValueType) -> String {
    format_value_for_type(cur + delta, vt)
}

/// 玩家在扫描过程中执行的状态动作语义
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum PlayerAction {
    /// 数值减少 (掉血 / 消耗耐力 / 花钱 / 冷却读秒递减)
    Decreased,
    /// 数值增加 (回血 / 拾取金币 / 触发技能冷却跳升 / 开启加速)
    Increased,
    /// 数值未变 (站立不动排噪)
    Unchanged,
    /// 数值变动 (不确定方向)
    Changed,
    /// 回到首次采样时的初始数值 (满血恢复 / 停止冲刺 / 冷却归位)
    ReturnedToInitial,
    /// 已知当前精确数值
    ExactNumber,
    /// 落在指定区间 `[min, max]`
    Between,
    /// 相比上一轮精确增加了 Δ
    IncreasedBy,
    /// 相比上一轮精确减少了 Δ
    DecreasedBy,
}

impl PlayerAction {
    pub const fn to_scan_filter(self) -> NextScanFilter {
        match self {
            Self::Decreased => NextScanFilter::Decreased,
            Self::Increased => NextScanFilter::Increased,
            Self::Unchanged => NextScanFilter::Unchanged,
            Self::Changed => NextScanFilter::Changed,
            Self::ReturnedToInitial => NextScanFilter::UnchangedFromFirst,
            Self::ExactNumber => NextScanFilter::Exact,
            Self::Between => NextScanFilter::Between,
            Self::IncreasedBy => NextScanFilter::IncreasedBy,
            Self::DecreasedBy => NextScanFilter::DecreasedBy,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Decreased => "数值减少",
            Self::Increased => "数值增加",
            Self::Unchanged => "数值未变 (排噪)",
            Self::Changed => "数值变动",
            Self::ReturnedToInitial => "回到初始值",
            Self::ExactNumber => "等于精确数值",
            Self::Between => "介于区间范围",
            Self::IncreasedBy => "增加了指定值",
            Self::DecreasedBy => "减少了指定值",
        }
    }
}

/// 兼容保留结构体（不再使用虚构百分比打分作为误导性结论）
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SmartCandidate {
    pub address: Address,
    pub value_type: ValueType,
    pub current_value: String,
    pub confidence_score: u8,
    pub notes: String,
}

impl SmartCandidate {
    pub fn new(address: Address, value_type: ValueType, current_value: String) -> Self {
        Self {
            address,
            value_type,
            current_value,
            confidence_score: 50,
            notes: String::new(),
        }
    }

    pub fn evaluate_confidence(&mut self, preset: AttributePreset) {
        let mut score: u8 = 50;
        if self.address.is_multiple_of(4) {
            score = score.saturating_add(15);
        }
        if self.address.is_multiple_of(8) {
            score = score.saturating_add(10);
        }
        if let Ok(num) = self.current_value.trim().parse::<f64>() {
            if preset.is_reasonable_value(num) {
                score = score.saturating_add(20);
                self.notes = format!("对齐正常，当前值 {num}");
            } else {
                score = score.saturating_sub(20);
                self.notes = format!("当前值 {num} 超出常规未混淆区间");
            }
        }
        self.confidence_score = score.min(100);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn player_action_to_next_scan_filter_mapping() {
        assert_eq!(
            PlayerAction::Decreased.to_scan_filter(),
            NextScanFilter::Decreased
        );
        assert_eq!(
            PlayerAction::Increased.to_scan_filter(),
            NextScanFilter::Increased
        );
        assert_eq!(
            PlayerAction::Unchanged.to_scan_filter(),
            NextScanFilter::Unchanged
        );
        assert_eq!(
            PlayerAction::Changed.to_scan_filter(),
            NextScanFilter::Changed
        );
        assert_eq!(
            PlayerAction::ReturnedToInitial.to_scan_filter(),
            NextScanFilter::UnchangedFromFirst
        );
        assert_eq!(
            PlayerAction::ExactNumber.to_scan_filter(),
            NextScanFilter::Exact
        );
    }

    #[test]
    fn safe_edit_suggestions_adapt_to_normalized_and_engine_scales() {
        // 1. 0.0~1.0 归一化比例血条绝不能推荐 999999
        let norm_hp =
            AttributePreset::HealthOrMana.suggest_safe_edits(ValueType::Float32, 0.75, Some(1.0));
        assert_eq!(norm_hp[0].target_value, "1.000");
        assert!(norm_hp[0].should_freeze);
        assert!(
            norm_hp.iter().all(|s| !s.target_value.contains("999999")),
            "must never suggest 999999 for normalized 0..1 health"
        );

        // 2. Unity 5.5 m/s 移速应按比例推荐 8.25 / 11.0，绝不推荐 UE 1200.0
        let unity_spd =
            AttributePreset::MovementSpeed.suggest_safe_edits(ValueType::Float32, 5.5, None);
        assert_eq!(unity_spd[0].target_value, "8.25");
        assert_eq!(unity_spd[1].target_value, "11.0");

        // 3. 冷却倒计时与攻速倍率彻底分离：冷却推荐 0.0，攻速推荐 1.5x / 2.0x
        let cd = AttributePreset::CooldownTimer.suggest_safe_edits(ValueType::Float32, 4.2, None);
        assert_eq!(cd[0].target_value, "0.0");
        let atk_spd = AttributePreset::ActionSpeedMultiplier.suggest_safe_edits(
            ValueType::Float32,
            1.0,
            None,
        );
        assert_eq!(atk_spd[0].target_value, "1.500");
    }
}

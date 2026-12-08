//! 单体锁定目标追踪与数值修改模块 (Target Sentinel & Targeted Modifier).
//!
//! 通过追踪当前锁定目标 (Lock-on Target) 或准星目标 (Crosshair Entity) 的动态指针，
//! 支持将目标实体的生命值写入指定值（默认为 0），并包含防止误修改玩家自身的地址比对保护。

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::process::OwnedHandle;
use crate::{Address, ModuleInfo, PointerPath, TargetPointerWidth, ValueType};

/// 单体目标操作错误类型
#[derive(Debug, Error, PartialEq)]
pub enum SentinelError {
    #[error("无法读取或解引用目标指针: {0}")]
    ResolveFailed(String),
    #[error("当前未锁定任何有效实体 (目标指针为空)")]
    NoTargetLocked,
    #[error("触发安全保护：检测到目标实体为玩家自身，已拦截写入")]
    SuicidePrevented,
    #[error("写入目标生命值失败: {0}")]
    WriteFailed(String),
    #[error("不支持的生命值数值类型: {0:?}")]
    UnsupportedValueType(ValueType),
    #[error("无效的修改数值配置: {0}")]
    InvalidValue(String),
}

/// 锁定目标实体状态快照
#[derive(Clone, Debug, PartialEq)]
pub struct TargetEntitySnapshot {
    /// 目标实体的物理基地址
    pub entity_address: Address,
    /// 目标实体的当前生命值物理地址
    pub health_address: Address,
    /// 当前读取到的生命值数值字符串
    pub current_health: String,
    /// 目标最大生命值 (若配置了偏移)
    pub max_health: Option<String>,
    /// 是否确认非玩家自身 (已通过防自杀安全检查)
    pub is_safe_to_kill: bool,
}

/// 单体目标追踪配置
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TargetSentinelConfig {
    /// 描述名称 (如 "当前锁定敌人")
    pub name: String,
    /// 当前锁定目标的动态多级指针路径 (例如从 World 或 PlayerController 追踪到 TargetEntity)
    pub target_pointer_path: PointerPath,
    /// 目标实体内部当前生命值的相对偏移 (如 0x18 或 0x130)
    pub health_offset: i64,
    /// 最大生命值相对偏移 (可选)
    pub max_health_offset: Option<i64>,
    /// 生命值数值类型 (通常为 Float32 或 Int32)
    pub health_value_type: ValueType,
    /// 玩家自身多级指针 (用于防误伤比对，防止在丢失锁定或切图时修改玩家自己)
    pub player_pointer_path: Option<PointerPath>,
    /// 修改时写入的目标数值 (默认为 0)
    pub kill_value_str: String,
}

impl Default for TargetSentinelConfig {
    fn default() -> Self {
        Self {
            name: String::from("当前锁定目标"),
            target_pointer_path: PointerPath::new("Game.exe", 0x1000, vec![0x28, 0x0]),
            health_offset: 0x18,
            max_health_offset: Some(0x1C),
            health_value_type: ValueType::Float32,
            player_pointer_path: None,
            kill_value_str: String::from("0"),
        }
    }
}

/// 单体目标追踪与修改控制器
pub struct TargetSentinel {
    pub config: TargetSentinelConfig,
}

impl TargetSentinel {
    pub fn new(config: TargetSentinelConfig) -> Self {
        Self { config }
    }

    /// 探测并获取当前锁定目标的实时状态快照
    pub fn inspect_target<F>(
        &self,
        modules: &[ModuleInfo],
        pointer_width: TargetPointerWidth,
        mut read_mem: F,
    ) -> Result<TargetEntitySnapshot, SentinelError>
    where
        F: FnMut(Address, usize) -> Result<Vec<u8>, String>,
    {
        // 1. 构建多级指针解引用闭包
        let mut read_ptr_fn = |addr: Address,
                               pw: TargetPointerWidth|
         -> Result<Address, crate::CoreError> {
            let size = pw.byte_width();
            let bytes = read_mem(addr, size).map_err(|_| crate::CoreError::InvalidAddress(addr))?;
            if bytes.len() < size {
                return Err(crate::CoreError::InvalidAddress(addr));
            }
            let raw_val = match pw {
                TargetPointerWidth::Bits32 => {
                    u32::from_le_bytes(bytes[..4].try_into().unwrap()) as u64
                }
                TargetPointerWidth::Bits64 => u64::from_le_bytes(bytes[..8].try_into().unwrap()),
            };
            if raw_val == 0 {
                return Err(crate::CoreError::NullPointer);
            }
            Ok(raw_val)
        };

        // 2. 解引用获得当前锁定目标基地址
        let target_entity_addr = self
            .config
            .target_pointer_path
            .resolve(modules, pointer_width, &mut read_ptr_fn)
            .map_err(|e| match e {
                crate::CoreError::NullPointer => SentinelError::NoTargetLocked,
                other => SentinelError::ResolveFailed(format!("{other}")),
            })?;

        if target_entity_addr == 0 {
            return Err(SentinelError::NoTargetLocked);
        }

        // 3. 防自杀检查：若配置了玩家指针，确保目标实体不是玩家本人
        let mut is_safe = true;
        if let Some(player_path) = &self.config.player_pointer_path
            && let Ok(player_entity_addr) =
                player_path.resolve(modules, pointer_width, &mut read_ptr_fn)
            && player_entity_addr != 0
            && player_entity_addr == target_entity_addr
        {
            is_safe = false;
        }

        // 4. 读取目标当前生命值（带地址合法性校验）
        let health_addr = Self::checked_offset_addr(
            target_entity_addr,
            self.config.health_offset,
            pointer_width,
        )?;
        let hp_val_str =
            Self::read_health_string(health_addr, self.config.health_value_type, &mut read_mem)
                .map_err(SentinelError::ResolveFailed)?;

        // 5. 可选读取目标最大生命值（统一支持 Float32 / Int32 / Float64 / Int64 与长度保护）
        let max_hp_str = if let Some(max_offset) = self.config.max_health_offset {
            let max_addr =
                Self::checked_offset_addr(target_entity_addr, max_offset, pointer_width)?;
            Self::read_health_string(max_addr, self.config.health_value_type, &mut read_mem).ok()
        } else {
            None
        };

        Ok(TargetEntitySnapshot {
            entity_address: target_entity_addr,
            health_address: health_addr,
            current_health: hp_val_str,
            max_health: max_hp_str,
            is_safe_to_kill: is_safe,
        })
    }

    fn checked_offset_addr(
        base: Address,
        offset: i64,
        pointer_width: TargetPointerWidth,
    ) -> Result<Address, SentinelError> {
        let raw = i128::from(base) + i128::from(offset);
        if raw <= 0 || raw > i128::from(pointer_width.max_address()) {
            return Err(SentinelError::ResolveFailed(format!(
                "实体偏移地址越界: 0x{base:X} + {offset}"
            )));
        }
        let addr = raw as u64;
        if !pointer_width.is_valid_address(addr) {
            return Err(SentinelError::ResolveFailed(format!(
                "无效实体字段地址: 0x{addr:X}"
            )));
        }
        Ok(addr)
    }

    fn read_health_string<R>(
        addr: Address,
        vt: ValueType,
        read_mem: &mut R,
    ) -> Result<String, String>
    where
        R: FnMut(Address, usize) -> Result<Vec<u8>, String>,
    {
        let size = vt.byte_size();
        let bytes = read_mem(addr, size)?;
        if bytes.len() < size {
            return Err(format!("读取 {vt:?} 生命值字节不足 {size}"));
        }
        match vt {
            ValueType::Int8 => Ok((bytes[0] as i8).to_string()),
            ValueType::UInt8 => Ok(bytes[0].to_string()),
            ValueType::Int16 => Ok(i16::from_le_bytes(bytes[..2].try_into().unwrap()).to_string()),
            ValueType::UInt16 => Ok(u16::from_le_bytes(bytes[..2].try_into().unwrap()).to_string()),
            ValueType::Float32 => {
                let val = f32::from_le_bytes(bytes[..4].try_into().unwrap());
                if !val.is_finite() {
                    return Err("Float32 生命值非有限数".into());
                }
                Ok(format!("{val:.1}"))
            }
            ValueType::Int32 => Ok(i32::from_le_bytes(bytes[..4].try_into().unwrap()).to_string()),
            ValueType::Float64 => {
                let val = f64::from_le_bytes(bytes[..8].try_into().unwrap());
                if !val.is_finite() {
                    return Err("Float64 生命值非有限数".into());
                }
                Ok(format!("{val:.1}"))
            }
            ValueType::Int64 => Ok(i64::from_le_bytes(bytes[..8].try_into().unwrap()).to_string()),
        }
    }

    /// 执行将当前锁定目标生命值置零或设置为配置数值
    pub fn execute_kill<R, W>(
        &self,
        modules: &[ModuleInfo],
        pointer_width: TargetPointerWidth,
        read_mem: R,
        mut write_mem: W,
    ) -> Result<TargetEntitySnapshot, SentinelError>
    where
        R: FnMut(Address, usize) -> Result<Vec<u8>, String>,
        W: FnMut(Address, &[u8]) -> Result<(), String>,
    {
        // 1. 解析并校验写入值，拒绝静默回退 0 导致误写入
        let raw_kill = self.config.kill_value_str.trim();
        let kill_bytes = match self.config.health_value_type {
            ValueType::Int8 => {
                let val: i8 = raw_kill
                    .parse()
                    .map_err(|_| SentinelError::InvalidValue(format!("无效 Int8: {raw_kill}")))?;
                vec![val as u8]
            }
            ValueType::UInt8 => {
                let val: u8 = raw_kill
                    .parse()
                    .map_err(|_| SentinelError::InvalidValue(format!("无效 UInt8: {raw_kill}")))?;
                vec![val]
            }
            ValueType::Int16 => {
                let val: i16 = raw_kill
                    .parse()
                    .map_err(|_| SentinelError::InvalidValue(format!("无效 Int16: {raw_kill}")))?;
                val.to_le_bytes().to_vec()
            }
            ValueType::UInt16 => {
                let val: u16 = raw_kill
                    .parse()
                    .map_err(|_| SentinelError::InvalidValue(format!("无效 UInt16: {raw_kill}")))?;
                val.to_le_bytes().to_vec()
            }
            ValueType::Float32 => {
                let val: f32 = raw_kill.parse().map_err(|_| {
                    SentinelError::InvalidValue(format!("无效 Float32: {raw_kill}"))
                })?;
                if !val.is_finite() {
                    return Err(SentinelError::InvalidValue("Float32 不能为 NaN/Inf".into()));
                }
                val.to_le_bytes().to_vec()
            }
            ValueType::Int32 => {
                let val: i32 = raw_kill
                    .parse()
                    .map_err(|_| SentinelError::InvalidValue(format!("无效 Int32: {raw_kill}")))?;
                val.to_le_bytes().to_vec()
            }
            ValueType::Float64 => {
                let val: f64 = raw_kill.parse().map_err(|_| {
                    SentinelError::InvalidValue(format!("无效 Float64: {raw_kill}"))
                })?;
                if !val.is_finite() {
                    return Err(SentinelError::InvalidValue("Float64 不能为 NaN/Inf".into()));
                }
                val.to_le_bytes().to_vec()
            }
            ValueType::Int64 => {
                let val: i64 = raw_kill
                    .parse()
                    .map_err(|_| SentinelError::InvalidValue(format!("无效 Int64: {raw_kill}")))?;
                val.to_le_bytes().to_vec()
            }
        };

        // 2. 获取目标状态快照
        let snapshot = self.inspect_target(modules, pointer_width, read_mem)?;

        // 3. 严格安全门禁：若目标等于玩家自身，强制拦截！
        if !snapshot.is_safe_to_kill {
            return Err(SentinelError::SuicidePrevented);
        }

        // 4. 写入校验后的目标生命值字节
        write_mem(snapshot.health_address, &kill_bytes).map_err(SentinelError::WriteFailed)?;

        Ok(snapshot)
    }

    /// 基于真实 Windows 句柄探测当前锁定目标状态
    #[cfg(windows)]
    pub fn inspect_target_live(
        &self,
        handle: &OwnedHandle,
        modules: &[ModuleInfo],
        pointer_width: TargetPointerWidth,
    ) -> Result<TargetEntitySnapshot, SentinelError> {
        let read_fn =
            |addr: Address, size: usize| handle.read_memory(addr, size).map_err(|e| format!("{e}"));
        self.inspect_target(modules, pointer_width, read_fn)
    }

    /// 基于真实 Windows 句柄执行生命值置零
    #[cfg(windows)]
    pub fn execute_kill_live(
        &self,
        handle: &OwnedHandle,
        modules: &[ModuleInfo],
        pointer_width: TargetPointerWidth,
    ) -> Result<TargetEntitySnapshot, SentinelError> {
        let read_fn =
            |addr: Address, size: usize| handle.read_memory(addr, size).map_err(|e| format!("{e}"));
        let write_fn = |addr: Address, bytes: &[u8]| {
            handle.write_memory(addr, bytes).map_err(|e| format!("{e}"))
        };

        self.execute_kill(modules, pointer_width, read_fn, write_fn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn inspect_and_kill_target_with_float_health() {
        // 模拟环境内存分布：
        // 模块 Base: 0x140000000
        // [0x140000000 + 0x1000] -> 存放当前锁定实体基地址指针 0x200010000
        // [0x200010000 + 0x20] (hp_offset) -> 目标当前生命值 5000.0f
        // [0x200010000 + 0x24] (max_hp_offset) -> 目标最大生命值 5000.0f
        let mut mem: HashMap<Address, Vec<u8>> = HashMap::new();
        mem.insert(0x140001000, 0x200010000_u64.to_le_bytes().to_vec());
        mem.insert(0x200010020, 5000.0_f32.to_le_bytes().to_vec());
        mem.insert(0x200010024, 5000.0_f32.to_le_bytes().to_vec());

        let modules = vec![ModuleInfo {
            name: "Game.exe".into(),
            base_address: 0x140000000,
            size: 0x500000,
        }];

        let config = TargetSentinelConfig {
            name: "Boss 锁定实体".into(),
            target_pointer_path: PointerPath::new("Game.exe", 0x1000, vec![0x0]),
            health_offset: 0x20,
            max_health_offset: Some(0x24),
            health_value_type: ValueType::Float32,
            player_pointer_path: None,
            kill_value_str: "0.0".into(),
        };

        let sentinel = TargetSentinel::new(config);

        // 1. 检查目标当前状态
        let snapshot = sentinel
            .inspect_target(&modules, TargetPointerWidth::Bits64, |addr, size| {
                mem.get(&addr)
                    .map(|v| v[..size].to_vec())
                    .ok_or("not found".into())
            })
            .expect("should inspect target");

        assert_eq!(snapshot.entity_address, 0x200010000);
        assert_eq!(snapshot.current_health, "5000.0");
        assert_eq!(snapshot.max_health.as_deref(), Some("5000.0"));
        assert!(snapshot.is_safe_to_kill);

        // 2. 执行置零写入
        let mut write_log = Vec::new();
        let killed = sentinel
            .execute_kill(
                &modules,
                TargetPointerWidth::Bits64,
                |addr, size| {
                    mem.get(&addr)
                        .map(|v| v[..size].to_vec())
                        .ok_or("not found".into())
                },
                |addr, data| {
                    write_log.push((addr, data.to_vec()));
                    Ok(())
                },
            )
            .expect("should execute kill");

        assert_eq!(killed.health_address, 0x200010020);
        assert_eq!(write_log.len(), 1);
        assert_eq!(write_log[0].0, 0x200010020);
        assert_eq!(write_log[0].1, 0.0_f32.to_le_bytes().to_vec());
    }

    #[test]
    fn suicide_prevention_triggers_when_targeting_player() {
        let player_addr = 0x300050000_u64;

        // 模拟当前锁定的目标就是玩家自身（例如丢失视野或在自身身上）
        let mut mem: HashMap<Address, Vec<u8>> = HashMap::new();
        mem.insert(0x140001000, player_addr.to_le_bytes().to_vec()); // target pointer
        mem.insert(0x140002000, player_addr.to_le_bytes().to_vec()); // player pointer
        mem.insert(player_addr + 0x18, 100.0_f32.to_le_bytes().to_vec());

        let modules = vec![ModuleInfo {
            name: "Game.exe".into(),
            base_address: 0x140000000,
            size: 0x500000,
        }];

        let config = TargetSentinelConfig {
            name: "当前目标".into(),
            target_pointer_path: PointerPath::new("Game.exe", 0x1000, vec![0x0]),
            health_offset: 0x18,
            max_health_offset: None,
            health_value_type: ValueType::Float32,
            player_pointer_path: Some(PointerPath::new("Game.exe", 0x2000, vec![0x0])),
            kill_value_str: "0.0".into(),
        };

        let sentinel = TargetSentinel::new(config);

        // 写入必须被严格拦截并返回 SuicidePrevented
        let result = sentinel.execute_kill(
            &modules,
            TargetPointerWidth::Bits64,
            |addr, size| {
                mem.get(&addr)
                    .map(|v| v[..size].to_vec())
                    .ok_or("not found".into())
            },
            |_addr, _data| Ok(()),
        );

        assert_eq!(result, Err(SentinelError::SuicidePrevented));
    }
}

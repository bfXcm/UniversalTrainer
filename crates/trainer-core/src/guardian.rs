//! 生命值自动回填与受击保护模块 (God Mode & Invulnerability Helper).
//!
//! 支持双轨生命值联动（动态检测最大生命值）、受击阈值自动回填，
//! 以及可选的受击状态位/计时器数值写入。

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::hook::{CodeCaveHook, HookError};
use crate::process::OwnedHandle;
use crate::{Address, AddressTarget, CoreError, ModuleInfo, TargetPointerWidth, ValueType};

/// x86_64 通用 64 位寄存器枚举
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum X64Register {
    Rax,
    Rcx,
    Rdx,
    Rbx,
    Rsp,
    Rbp,
    Rsi,
    Rdi,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
}

impl X64Register {
    /// 返回寄存器硬件编码 (0..15)
    pub const fn index(self) -> u8 {
        match self {
            Self::Rax => 0,
            Self::Rcx => 1,
            Self::Rdx => 2,
            Self::Rbx => 3,
            Self::Rsp => 4,
            Self::Rbp => 5,
            Self::Rsi => 6,
            Self::Rdi => 7,
            Self::R8 => 8,
            Self::R9 => 9,
            Self::R10 => 10,
            Self::R11 => 11,
            Self::R12 => 12,
            Self::R13 => 13,
            Self::R14 => 14,
            Self::R15 => 15,
        }
    }

    const fn is_ext(self) -> bool {
        self.index() >= 8
    }

    const fn low3(self) -> u8 {
        self.index() & 7
    }

    /// 编码 `cmp self, src` (64 位，opcode `0x39 /r`)
    pub fn encode_cmp_with_reg(self, src: Self) -> [u8; 3] {
        let rex = 0x48 | if src.is_ext() { 0x04 } else { 0 } | if self.is_ext() { 0x01 } else { 0 };
        let modrm = 0xC0 | (src.low3() << 3) | self.low3();
        [rex, 0x39, modrm]
    }

    /// 计算作为 `cmp r/m64, rax` 时的 (REX 前缀, ModR/M 字节)
    pub fn encode_cmp_with_rax(self) -> (u8, u8) {
        let [rex, _, modrm] = self.encode_cmp_with_reg(Self::Rax);
        (rex, modrm)
    }

    /// 编码 `push r64`
    pub fn encode_push(self) -> Vec<u8> {
        if self.is_ext() {
            vec![0x41, 0x50 | self.low3()]
        } else {
            vec![0x50 | self.low3()]
        }
    }

    /// 编码 `pop r64` (不影响 RFLAGS)
    pub fn encode_pop(self) -> Vec<u8> {
        if self.is_ext() {
            vec![0x41, 0x58 | self.low3()]
        } else {
            vec![0x58 | self.low3()]
        }
    }

    /// 编码 `mov r64, imm64`
    pub fn encode_mov_imm64(self, imm: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(10);
        out.push(if self.is_ext() { 0x49 } else { 0x48 });
        out.push(0xB8 | self.low3());
        out.extend_from_slice(&imm.to_le_bytes());
        out
    }

    /// 编码 `xor reg32, reg32` (将寄存器快速清零)
    pub fn encode_zero_32(self) -> Vec<u8> {
        let modrm = 0xC0 | (self.low3() << 3) | self.low3();
        if self.is_ext() {
            vec![0x45, 0x31, modrm]
        } else {
            vec![0x31, modrm]
        }
    }
}

/// 实体保护动作
#[derive(Clone, Debug, PartialEq)]
pub enum ProtectionAction {
    /// 将伤害寄存器清零 (例如伤害在 EDX 中，清零后原扣血指令执行 sub [rcx+hp], 0，主角不掉血)
    ZeroDamage(X64Register),
    /// 将特定内存字段重置为固定数值 (例如锁定生命值为固定值: mov dword ptr [entity_reg + offset], value)
    SetDwordField { offset: i32, value: i32 },
    /// 自定义注入机器码
    Custom(Vec<u8>),
}

impl ProtectionAction {
    pub fn emit_bytes(&self, entity_reg: X64Register) -> Vec<u8> {
        match self {
            Self::ZeroDamage(reg) => reg.encode_zero_32(),
            Self::SetDwordField { offset, value } => {
                let mut bytes = Vec::new();
                if entity_reg.is_ext() {
                    bytes.push(0x41);
                }
                bytes.push(0xC7);
                if (-128..=127).contains(offset) {
                    bytes.push(0x40 | entity_reg.low3());
                    if entity_reg.low3() == 4 {
                        bytes.push(0x24);
                    }
                    bytes.push(*offset as i8 as u8);
                } else {
                    bytes.push(0x80 | entity_reg.low3());
                    if entity_reg.low3() == 4 {
                        bytes.push(0x24);
                    }
                    bytes.extend_from_slice(&offset.to_le_bytes());
                }
                bytes.extend_from_slice(&value.to_le_bytes());
                bytes
            }
            Self::Custom(b) => b.clone(),
        }
    }
}

/// 上下文保护跳板生成器 (Context Guard Builder)
pub struct ContextGuardBuilder {
    pub entity_reg: X64Register,
    pub player_address: Address,
    pub action: ProtectionAction,
}

impl ContextGuardBuilder {
    pub fn new(entity_reg: X64Register, player_address: Address, action: ProtectionAction) -> Self {
        Self {
            entity_reg,
            player_address,
            action,
        }
    }

    /// 组装完整的保护 Payload 机器码（保留 RFLAGS，避免 RAX 别名冲突，支持 >127 字节动作）
    pub fn build_payload(&self) -> Vec<u8> {
        assert_ne!(
            self.entity_reg,
            X64Register::Rsp,
            "entity_reg cannot be RSP"
        );
        let scratch = if self.entity_reg == X64Register::Rax {
            X64Register::Rcx
        } else {
            X64Register::Rax
        };

        let mut payload = Vec::new();
        // 1. 保存调用方 RFLAGS (pushfq)
        payload.push(0x9C);
        // 2. 保存临时寄存器
        payload.extend_from_slice(&scratch.encode_push());
        // 3. mov scratch, player_address
        payload.extend_from_slice(&scratch.encode_mov_imm64(self.player_address));
        // 4. cmp entity_reg, scratch
        payload.extend_from_slice(&self.entity_reg.encode_cmp_with_reg(scratch));
        // 5. 恢复临时寄存器 (pop 不影响 RFLAGS)
        payload.extend_from_slice(&scratch.encode_pop());

        // 6. 生成保护动作字节
        let action_bytes = self.action.emit_bytes(self.entity_reg);
        let skip_disp =
            i32::try_from(action_bytes.len()).expect("保护动作机器码长度超出 rel32 表示范围");

        // 7. jne skip_action (命中非玩家实体时跳过保护动作，直达 popfq)
        if let Ok(short_disp) = i8::try_from(skip_disp) {
            payload.push(0x75);
            payload.push(short_disp as u8);
        } else {
            payload.extend_from_slice(&[0x0F, 0x85]);
            payload.extend_from_slice(&skip_disp.to_le_bytes());
        }

        // 8. 插入保护动作
        payload.extend_from_slice(&action_bytes);

        // 9. 恢复调用方 RFLAGS (popfq)
        payload.push(0x9D);

        payload
    }

    /// 构建可直接应用的 CodeCaveHook 实体
    pub fn build_hook(
        &self,
        target_hook_address: Address,
        stolen_bytes: Vec<u8>,
    ) -> Result<CodeCaveHook, HookError> {
        if self.entity_reg == X64Register::Rsp {
            return Err(HookError::InvalidConfiguration(
                "entity_reg 不能使用堆栈指针 RSP".into(),
            ));
        }
        if let ProtectionAction::ZeroDamage(dmg_reg) = self.action {
            if dmg_reg == X64Register::Rsp {
                return Err(HookError::InvalidConfiguration(
                    "ZeroDamage 寄存器不能为 RSP".into(),
                ));
            }
            if dmg_reg == self.entity_reg {
                return Err(HookError::InvalidConfiguration(
                    "ZeroDamage 寄存器不能与 entity_reg 相同".into(),
                ));
            }
        }
        let payload = self.build_payload();
        CodeCaveHook::new(target_hook_address, stolen_bytes, payload)
    }
}

/// 高级锁血错误类型
#[derive(Debug, Error, PartialEq)]
pub enum GuardianError {
    #[error("生命值地址解析失败: {0}")]
    HealthAddressError(String),
    #[error("内存读写失败: {0}")]
    MemoryIoError(String),
    #[error("生命值数据解析异常: {0}")]
    InvalidData(String),
}

/// 高级无限生命配置
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct GuardianConfig {
    /// 描述名称 (如 "主角生命值保护")
    pub name: String,
    /// 当前生命值寻址目标 (静态绝对地址或动态多级指针链)
    pub current_health_target: AddressTarget,
    /// 最大生命值寻址目标 (可选；若配置则自动动态追踪上限)
    pub max_health_target: Option<AddressTarget>,
    /// 固定补充基准值 (若未配置最大生命值时使用，如 "100" 或 "999999")
    pub fallback_health_value: String,
    /// 生命值数值类型 (Float32, Int32, Float64, Int64)
    pub health_type: ValueType,
    /// 受击保底触发阈值百分比 (0.0 ~ 1.0，如 0.9 代表一旦低于 90% 立即写回目标值)
    pub trigger_threshold_percent: f32,
    /// 可选的无敌帧计时器/受击状态位目标 (如锁定 1.0 秒翻滚无敌帧或 is_invulnerable = 1)
    pub invulnerability_target: Option<AddressTarget>,
    /// 无敌状态写入值 (如 "1" 或 "1.0")
    pub invulnerability_value: String,
    pub invulnerability_type: ValueType,
}

impl Default for GuardianConfig {
    fn default() -> Self {
        Self {
            name: String::from("主角生命值保持"),
            current_health_target: AddressTarget::Absolute(0x140010000),
            max_health_target: None,
            fallback_health_value: String::from("999999"),
            health_type: ValueType::Float32,
            trigger_threshold_percent: 0.95,
            invulnerability_target: None,
            invulnerability_value: String::from("1.0"),
            invulnerability_type: ValueType::Float32,
        }
    }
}

/// 单周期运行报告
#[derive(Clone, Debug, PartialEq)]
pub struct GuardianCycleReport {
    /// 当前生命值
    pub current_hp: f64,
    /// 目标基准/最大生命值
    pub target_hp: f64,
    /// 本周期是否触发了数值回填
    pub emergency_restored: bool,
    /// 本周期是否刷新了无敌帧计时器
    pub invulnerability_maintained: bool,
}

/// 生命值保持控制器
pub struct GodModeGuardian {
    pub config: GuardianConfig,
}

impl GodModeGuardian {
    pub fn new(config: GuardianConfig) -> Self {
        Self { config }
    }

    /// 辅助方法：解析目标地址
    fn resolve_target_addr<R>(
        target: &AddressTarget,
        modules: &[ModuleInfo],
        pointer_width: TargetPointerWidth,
        read_mem: &mut R,
    ) -> Result<Address, CoreError>
    where
        R: FnMut(Address, usize) -> Result<Vec<u8>, String>,
    {
        let mut read_ptr = |addr: Address, pw: TargetPointerWidth| -> Result<Address, CoreError> {
            let size = pw.byte_width();
            let bytes = read_mem(addr, size).map_err(|_| CoreError::InvalidAddress(addr))?;
            if bytes.len() < size {
                return Err(CoreError::InvalidAddress(addr));
            }
            let raw_val = match pw {
                TargetPointerWidth::Bits32 => {
                    u32::from_le_bytes(bytes[..4].try_into().unwrap()) as u64
                }
                TargetPointerWidth::Bits64 => u64::from_le_bytes(bytes[..8].try_into().unwrap()),
            };
            if raw_val == 0 {
                return Err(CoreError::NullPointer);
            }
            Ok(raw_val)
        };

        target.resolve(modules, pointer_width, &mut read_ptr)
    }

    /// 执行单次高级守护周期检查与必要写入
    pub fn check_and_protect<R, W>(
        &self,
        modules: &[ModuleInfo],
        pointer_width: TargetPointerWidth,
        mut read_mem: R,
        mut write_mem: W,
    ) -> Result<GuardianCycleReport, GuardianError>
    where
        R: FnMut(Address, usize) -> Result<Vec<u8>, String>,
        W: FnMut(Address, &[u8]) -> Result<(), String>,
    {
        if !self.config.trigger_threshold_percent.is_finite()
            || self.config.trigger_threshold_percent < 0.0
        {
            return Err(GuardianError::InvalidData(
                "trigger_threshold_percent 必须为非负有限数值".into(),
            ));
        }

        // 1. 解析当前生命值物理绝对地址
        let cur_hp_addr = Self::resolve_target_addr(
            &self.config.current_health_target,
            modules,
            pointer_width,
            &mut read_mem,
        )
        .map_err(|e| GuardianError::HealthAddressError(format!("{e}")))?;

        // 2. 读取当前生命值并解析为有限数值
        let cur_hp = Self::read_numeric_val(cur_hp_addr, self.config.health_type, &mut read_mem)?;

        // 3. 计算理想最大值与待回填的精确字节（保留 Int64 精度）
        let (target_max_hp, restore_bytes) = if let Some(max_target) =
            &self.config.max_health_target
        {
            if let Ok(max_addr) =
                Self::resolve_target_addr(max_target, modules, pointer_width, &mut read_mem)
                && let Ok((val, raw_bytes)) =
                    Self::read_numeric_with_bytes(max_addr, self.config.health_type, &mut read_mem)
            {
                (val, raw_bytes)
            } else {
                Self::parse_numeric_config(
                    &self.config.fallback_health_value,
                    self.config.health_type,
                )?
            }
        } else {
            Self::parse_numeric_config(&self.config.fallback_health_value, self.config.health_type)?
        };

        // 4. 判断是否低于安全阈值 (例如当前血量小于目标峰值的 95% 或小于设定值)
        let threshold_hp = target_max_hp * (self.config.trigger_threshold_percent as f64);
        let mut emergency_restored = false;

        if cur_hp < threshold_hp || cur_hp <= 0.0 {
            // 写回设定数值
            write_mem(cur_hp_addr, &restore_bytes).map_err(GuardianError::MemoryIoError)?;
            emergency_restored = true;
        }

        // 5. 若配置了受击状态目标，解析设定值并写入
        let mut invulnerability_maintained = false;
        if let Some(inv_target) = &self.config.invulnerability_target {
            let (_, inv_bytes) = Self::parse_numeric_config(
                &self.config.invulnerability_value,
                self.config.invulnerability_type,
            )?;
            if let Ok(inv_addr) =
                Self::resolve_target_addr(inv_target, modules, pointer_width, &mut read_mem)
                && write_mem(inv_addr, &inv_bytes).is_ok()
            {
                invulnerability_maintained = true;
            }
        }

        Ok(GuardianCycleReport {
            current_hp: cur_hp,
            target_hp: target_max_hp,
            emergency_restored,
            invulnerability_maintained,
        })
    }

    /// 基于真实 Windows 句柄执行高级守护检查与保护
    #[cfg(windows)]
    pub fn check_and_protect_live(
        &self,
        handle: &OwnedHandle,
        modules: &[ModuleInfo],
        pointer_width: TargetPointerWidth,
    ) -> Result<GuardianCycleReport, GuardianError> {
        let read_fn =
            |addr: Address, size: usize| handle.read_memory(addr, size).map_err(|e| format!("{e}"));
        let write_fn = |addr: Address, data: &[u8]| {
            handle.write_memory(addr, data).map_err(|e| format!("{e}"))
        };
        self.check_and_protect(modules, pointer_width, read_fn, write_fn)
    }

    fn read_numeric_val<R>(addr: Address, vt: ValueType, read_mem: R) -> Result<f64, GuardianError>
    where
        R: FnMut(Address, usize) -> Result<Vec<u8>, String>,
    {
        Self::read_numeric_with_bytes(addr, vt, read_mem).map(|(v, _)| v)
    }

    fn read_numeric_with_bytes<R>(
        addr: Address,
        vt: ValueType,
        mut read_mem: R,
    ) -> Result<(f64, Vec<u8>), GuardianError>
    where
        R: FnMut(Address, usize) -> Result<Vec<u8>, String>,
    {
        match vt {
            ValueType::Int8 => {
                let b = read_mem(addr, 1).map_err(GuardianError::MemoryIoError)?;
                if b.is_empty() {
                    return Err(GuardianError::InvalidData("Int8 长度不足 1".into()));
                }
                Ok(((b[0] as i8) as f64, vec![b[0]]))
            }
            ValueType::UInt8 => {
                let b = read_mem(addr, 1).map_err(GuardianError::MemoryIoError)?;
                if b.is_empty() {
                    return Err(GuardianError::InvalidData("UInt8 长度不足 1".into()));
                }
                Ok((b[0] as f64, vec![b[0]]))
            }
            ValueType::Int16 => {
                let b = read_mem(addr, 2).map_err(GuardianError::MemoryIoError)?;
                if b.len() < 2 {
                    return Err(GuardianError::InvalidData("Int16 长度不足 2".into()));
                }
                let raw = b[..2].to_vec();
                let v = i16::from_le_bytes(raw.as_slice().try_into().unwrap());
                Ok((v as f64, raw))
            }
            ValueType::UInt16 => {
                let b = read_mem(addr, 2).map_err(GuardianError::MemoryIoError)?;
                if b.len() < 2 {
                    return Err(GuardianError::InvalidData("UInt16 长度不足 2".into()));
                }
                let raw = b[..2].to_vec();
                let v = u16::from_le_bytes(raw.as_slice().try_into().unwrap());
                Ok((v as f64, raw))
            }
            ValueType::Float32 => {
                let b = read_mem(addr, 4).map_err(GuardianError::MemoryIoError)?;
                if b.len() < 4 {
                    return Err(GuardianError::InvalidData("Float32 长度不足 4".into()));
                }
                let raw = b[..4].to_vec();
                let v = f32::from_le_bytes(raw.as_slice().try_into().unwrap());
                if !v.is_finite() {
                    return Err(GuardianError::InvalidData(
                        "Float32 数值非有限数 (NaN/Inf)".into(),
                    ));
                }
                Ok((v as f64, raw))
            }
            ValueType::Int32 => {
                let b = read_mem(addr, 4).map_err(GuardianError::MemoryIoError)?;
                if b.len() < 4 {
                    return Err(GuardianError::InvalidData("Int32 长度不足 4".into()));
                }
                let raw = b[..4].to_vec();
                let v = i32::from_le_bytes(raw.as_slice().try_into().unwrap());
                Ok((v as f64, raw))
            }
            ValueType::Float64 => {
                let b = read_mem(addr, 8).map_err(GuardianError::MemoryIoError)?;
                if b.len() < 8 {
                    return Err(GuardianError::InvalidData("Float64 长度不足 8".into()));
                }
                let raw = b[..8].to_vec();
                let v = f64::from_le_bytes(raw.as_slice().try_into().unwrap());
                if !v.is_finite() {
                    return Err(GuardianError::InvalidData(
                        "Float64 数值非有限数 (NaN/Inf)".into(),
                    ));
                }
                Ok((v, raw))
            }
            ValueType::Int64 => {
                let b = read_mem(addr, 8).map_err(GuardianError::MemoryIoError)?;
                if b.len() < 8 {
                    return Err(GuardianError::InvalidData("Int64 长度不足 8".into()));
                }
                let raw = b[..8].to_vec();
                let v = i64::from_le_bytes(raw.as_slice().try_into().unwrap());
                Ok((v as f64, raw))
            }
        }
    }

    fn parse_numeric_config(raw: &str, vt: ValueType) -> Result<(f64, Vec<u8>), GuardianError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(GuardianError::InvalidData("数值配置不能为空".into()));
        }
        match vt {
            ValueType::Int8 => {
                let v: i8 = trimmed.parse().map_err(|_| {
                    GuardianError::InvalidData(format!("无效的 Int8 配置: {trimmed}"))
                })?;
                Ok((v as f64, vec![v as u8]))
            }
            ValueType::UInt8 => {
                let v: u8 = trimmed.parse().map_err(|_| {
                    GuardianError::InvalidData(format!("无效的 UInt8 配置: {trimmed}"))
                })?;
                Ok((v as f64, vec![v]))
            }
            ValueType::Int16 => {
                let v: i16 = trimmed.parse().map_err(|_| {
                    GuardianError::InvalidData(format!("无效的 Int16 配置: {trimmed}"))
                })?;
                Ok((v as f64, v.to_le_bytes().to_vec()))
            }
            ValueType::UInt16 => {
                let v: u16 = trimmed.parse().map_err(|_| {
                    GuardianError::InvalidData(format!("无效的 UInt16 配置: {trimmed}"))
                })?;
                Ok((v as f64, v.to_le_bytes().to_vec()))
            }
            ValueType::Float32 => {
                let v: f32 = trimmed.parse().map_err(|_| {
                    GuardianError::InvalidData(format!("无效的 Float32 配置: {trimmed}"))
                })?;
                if !v.is_finite() {
                    return Err(GuardianError::InvalidData(
                        "Float32 配置不能为 NaN/Inf".into(),
                    ));
                }
                Ok((v as f64, v.to_le_bytes().to_vec()))
            }
            ValueType::Float64 => {
                let v: f64 = trimmed.parse().map_err(|_| {
                    GuardianError::InvalidData(format!("无效的 Float64 配置: {trimmed}"))
                })?;
                if !v.is_finite() {
                    return Err(GuardianError::InvalidData(
                        "Float64 配置不能为 NaN/Inf".into(),
                    ));
                }
                Ok((v, v.to_le_bytes().to_vec()))
            }
            ValueType::Int32 => {
                let v: i32 = trimmed.parse().map_err(|_| {
                    GuardianError::InvalidData(format!("无效的 Int32 配置: {trimmed}"))
                })?;
                Ok((v as f64, v.to_le_bytes().to_vec()))
            }
            ValueType::Int64 => {
                let v: i64 = trimmed.parse().map_err(|_| {
                    GuardianError::InvalidData(format!("无效的 Int64 配置: {trimmed}"))
                })?;
                Ok((v as f64, v.to_le_bytes().to_vec()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn god_mode_guardian_emergency_restore_when_damaged() {
        let mut mem: HashMap<Address, Vec<u8>> = HashMap::new();
        // 玩家当前血量被打到 40.0f
        mem.insert(0x140001000, 40.0_f32.to_le_bytes().to_vec());
        // 玩家最大血量为 100.0f
        mem.insert(0x140001004, 100.0_f32.to_le_bytes().to_vec());
        // 翻滚无敌帧计时器当前为 0.0f
        mem.insert(0x140002000, 0.0_f32.to_le_bytes().to_vec());

        let modules = vec![ModuleInfo {
            name: "Game.exe".into(),
            base_address: 0x140000000,
            size: 0x500000,
        }];

        let config = GuardianConfig {
            name: "生命值保底".into(),
            current_health_target: AddressTarget::Absolute(0x140001000),
            max_health_target: Some(AddressTarget::Absolute(0x140001004)),
            fallback_health_value: "100.0".into(),
            health_type: ValueType::Float32,
            trigger_threshold_percent: 0.95, // 低于 95% 即刻触发拉满
            invulnerability_target: Some(AddressTarget::Absolute(0x140002000)),
            invulnerability_value: "1.0".into(),
            invulnerability_type: ValueType::Float32,
        };

        let guardian = GodModeGuardian::new(config);

        let mut writes: HashMap<Address, Vec<u8>> = HashMap::new();

        let report = guardian
            .check_and_protect(
                &modules,
                TargetPointerWidth::Bits64,
                |addr, size| {
                    mem.get(&addr)
                        .map(|v| v[..size].to_vec())
                        .ok_or("not found".into())
                },
                |addr, bytes| {
                    writes.insert(addr, bytes.to_vec());
                    Ok(())
                },
            )
            .expect("should protect");

        // 验证：触发了紧急回血，且刷新了无敌帧
        assert!(report.emergency_restored);
        assert!(report.invulnerability_maintained);
        assert_eq!(report.current_hp, 40.0);
        assert_eq!(report.target_hp, 100.0);

        // 检查写回内容：血量写回了 100.0，无敌帧写回了 1.0
        assert_eq!(
            writes.get(&0x140001000).cloned(),
            Some(100.0_f32.to_le_bytes().to_vec())
        );
        assert_eq!(
            writes.get(&0x140002000).cloned(),
            Some(1.0_f32.to_le_bytes().to_vec())
        );
    }

    #[test]
    fn god_mode_no_restore_when_full_health() {
        let mut mem: HashMap<Address, Vec<u8>> = HashMap::new();
        // 满血 100.0f
        mem.insert(0x140001000, 100.0_f32.to_le_bytes().to_vec());

        let modules = vec![];
        let config = GuardianConfig {
            name: "满血状态".into(),
            current_health_target: AddressTarget::Absolute(0x140001000),
            max_health_target: None,
            fallback_health_value: "100.0".into(),
            health_type: ValueType::Float32,
            trigger_threshold_percent: 0.90,
            invulnerability_target: None,
            invulnerability_value: "0".into(),
            invulnerability_type: ValueType::Int32,
        };

        let guardian = GodModeGuardian::new(config);
        let mut written = false;

        let report = guardian
            .check_and_protect(
                &modules,
                TargetPointerWidth::Bits64,
                |addr, size| {
                    mem.get(&addr)
                        .map(|v| v[..size].to_vec())
                        .ok_or("not found".into())
                },
                |_addr, _bytes| {
                    written = true;
                    Ok(())
                },
            )
            .expect("should protect");

        // 满血不触发写回，节省系统 I/O
        assert!(!report.emergency_restored);
        assert!(!written);
    }

    #[test]
    fn test_context_guard_hook_differentiates_player_and_enemy() {
        use windows::Win32::System::Memory::{
            MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAllocEx,
            VirtualFreeEx,
        };

        let current_pid = std::process::id();
        let handle = OwnedHandle::open_memory(current_pid, true).expect("open current process");

        // Mock function deal_damage:
        // Input: RCX = target entity pointer, RDX = damage amount
        // Entity struct layout: [RCX + 0] = id (u64), [RCX + 8] = hp (i32)
        // Machine code:
        // mov eax, edx         ; 89 D0 (2 bytes)
        // sub [rcx + 8], eax   ; 29 41 08 (3 bytes)
        // ret                  ; C3 (1 byte)
        // Total = 6 bytes
        let fn_bytes: [u8; 6] = [0x89, 0xD0, 0x29, 0x41, 0x08, 0xC3];

        let fn_page = unsafe {
            VirtualAllocEx(
                handle.raw(),
                None,
                4096,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        };
        assert!(!fn_page.is_null());
        let fn_addr = fn_page as u64;
        handle.write_memory(fn_addr, &fn_bytes).expect("write fn");

        let deal_damage: extern "C" fn(*mut u8, i32) = unsafe { std::mem::transmute(fn_page) };

        // Allocate Player entity buffer (16 bytes: id = 1, hp = 100)
        let mut player_data: [u8; 16] = [0; 16];
        player_data[0..8].copy_from_slice(&1u64.to_le_bytes());
        player_data[8..12].copy_from_slice(&100i32.to_le_bytes());
        let player_ptr = player_data.as_mut_ptr();
        let player_addr = player_ptr as u64;

        // Allocate Enemy entity buffer (16 bytes: id = 2, hp = 100)
        let mut enemy_data: [u8; 16] = [0; 16];
        enemy_data[0..8].copy_from_slice(&2u64.to_le_bytes());
        enemy_data[8..12].copy_from_slice(&100i32.to_le_bytes());
        let enemy_ptr = enemy_data.as_mut_ptr();

        // 1. Before hook: both take 20 damage
        deal_damage(player_ptr, 20);
        deal_damage(enemy_ptr, 20);
        let player_hp = i32::from_le_bytes(player_data[8..12].try_into().unwrap());
        let enemy_hp = i32::from_le_bytes(enemy_data[8..12].try_into().unwrap());
        assert_eq!(player_hp, 80, "unhooked player should take damage");
        assert_eq!(enemy_hp, 80, "unhooked enemy should take damage");

        // 2. Install ContextGuardHook:
        // Entity register: RCX, Player address: player_addr
        // Action: ZeroDamage(RDX) -> when RCX == player_addr, zero RDX (damage = 0)!
        // Stolen bytes: 89 D0 29 41 08 (5 bytes)
        let stolen = fn_bytes[0..5].to_vec();
        let builder = ContextGuardBuilder::new(
            X64Register::Rcx,
            player_addr,
            ProtectionAction::ZeroDamage(X64Register::Rdx),
        );
        let mut hook = builder.build_hook(fn_addr, stolen).expect("build hook");
        hook.apply(&handle).expect("apply hook");

        // 3. Hooked execution: both take 30 damage
        deal_damage(player_ptr, 30);
        deal_damage(enemy_ptr, 30);
        let player_hp_after = i32::from_le_bytes(player_data[8..12].try_into().unwrap());
        let enemy_hp_after = i32::from_le_bytes(enemy_data[8..12].try_into().unwrap());
        assert_eq!(
            player_hp_after, 80,
            "hooked player must take ZERO damage (protected)!"
        );
        assert_eq!(enemy_hp_after, 50, "hooked enemy must take FULL 30 damage!");

        // 4. Revert hook
        hook.revert(&handle).expect("revert hook");

        // 5. Post-revert execution: player takes 10 damage
        deal_damage(player_ptr, 10);
        let player_hp_final = i32::from_le_bytes(player_data[8..12].try_into().unwrap());
        assert_eq!(player_hp_final, 70, "reverted player takes damage again");

        let _ = unsafe { VirtualFreeEx(handle.raw(), fn_page, 0, MEM_RELEASE) };
    }

    #[test]
    fn test_context_guard_rax_entity_long_action_and_flags_preserved() {
        use iced_x86::{Decoder, DecoderOptions, Mnemonic, Register};

        // 1. 验证 encode_zero_32 覆盖 Rbp / R12 / R15，不再错误清零 edx
        let checks = [
            (X64Register::Rbp, Register::EBP),
            (X64Register::R12, Register::R12D),
            (X64Register::R15, Register::R15D),
        ];
        for (reg, expected_op) in checks {
            let bytes = reg.encode_zero_32();
            let mut decoder = Decoder::with_ip(64, &bytes, 0x140000000, DecoderOptions::NONE);
            let instr = decoder.decode();
            assert_eq!(instr.mnemonic(), Mnemonic::Xor);
            assert_eq!(instr.op0_register(), expected_op);
            assert_eq!(instr.op1_register(), expected_op);
        }

        // 2. 验证 entity_reg = Rax + >127 字节 Custom 动作生成 near jne rel32 与 pushfq/popfq
        let long_nops = vec![0x90; 150];
        let builder = ContextGuardBuilder::new(
            X64Register::Rax,
            0x1122_3344_5566_7788,
            ProtectionAction::Custom(long_nops),
        );
        let payload = builder.build_payload();
        let mut decoder = Decoder::with_ip(64, &payload, 0x140000000, DecoderOptions::NONE);
        let mut mnemonics = Vec::new();
        let mut decoded = Vec::new();
        while decoder.can_decode() {
            let instr = decoder.decode();
            assert!(
                !instr.is_invalid(),
                "payload must not contain invalid instruction"
            );
            mnemonics.push(instr.mnemonic());
            decoded.push(instr);
        }
        assert_eq!(mnemonics.first().copied(), Some(Mnemonic::Pushfq));
        assert_eq!(mnemonics.last().copied(), Some(Mnemonic::Popfq));
        // jne 跳过 150 个 NOP，目标应正好指向最后一条 popfq 指令
        let jne_instr = decoded
            .iter()
            .find(|i| i.mnemonic() == Mnemonic::Jne)
            .expect("must emit jne");
        let popfq_instr = decoded.last().unwrap();
        assert_eq!(
            jne_instr.len(),
            6,
            "long action must emit near jne rel32 (6 bytes)"
        );
        assert_eq!(jne_instr.near_branch_target(), popfq_instr.ip());

        // 3. 验证 entity_reg = Rax 在真实执行下不会自我相等误放行，且 RFLAGS 在未触发保护时保持不变
        let current_pid = std::process::id();
        let handle = OwnedHandle::open_memory(current_pid, true).expect("open self");
        use windows::Win32::System::Memory::{
            MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAllocEx,
            VirtualFreeEx,
        };
        // 函数：输入 RCX=a, RDX=b, R8=entity_ptr ->
        // mov rax, r8      (49 89 C0 -> 3B)
        // xor edx, edx     (31 D2    -> 2B)
        // cmp rcx, [rsp+0] ? 更简单：cmp ecx, 5 (83 F9 05 -> 3B) ; setz dl (0F 94 C2 -> 3B) ; movzx eax, dl (0F B6 C2 -> 3B) ; ret (C3 -> 1B)
        // 但我们需要在 cmp 与 jz 之间 Hook：
        // 0: mov rax, r8   (4C 89 C0 -> 3B)
        // 3: cmp ecx, 5    (83 F9 05 -> 3B)  <-- 设置 ZF
        // 6: nop;nop;nop;nop;nop (5B) <-- hook 点，stolen=5B，若 hook 破坏 RFLAGS 则下一条 jz 出错
        // 11: jz +3        (74 03 -> 2B)
        // 13: mov eax, 2   (B8 02 00 00 00 -> 5B)? 用短返回：xor eax,eax(2); ret(1); mov eax, 1(5); ret(1)
        let page = unsafe {
            VirtualAllocEx(
                handle.raw(),
                None,
                4096,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        };
        assert!(!page.is_null());
        let fn_addr = page as u64;
        let code: [u8; 22] = [
            0x4C, 0x89, 0xC0, // mov rax, r8
            0x83, 0xF9, 0x05, // cmp ecx, 5
            0x90, 0x90, 0x90, 0x90, 0x90, // hook 点 (5 NOPs)
            0x74, 0x03, // jz equal_label
            0x31, 0xC0, // xor eax, eax
            0xC3, // ret
            // equal_label (+3):
            0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
            0xC3, // ret
        ];
        handle.write_memory(fn_addr, &code).expect("write code");
        let probe_fn: extern "C" fn(u32, u32, u64) -> u32 = unsafe { std::mem::transmute(page) };
        assert_eq!(probe_fn(5, 0, 0x2000), 1);
        assert_eq!(probe_fn(4, 0, 0x2000), 0);

        let player_addr = 0x1000_u64;
        let mut hook = ContextGuardBuilder::new(
            X64Register::Rax,
            player_addr,
            ProtectionAction::ZeroDamage(X64Register::Rdx),
        )
        .build_hook(fn_addr + 6, vec![0x90; 5])
        .expect("build rax guard hook");
        hook.apply(&handle).expect("apply hook");

        // 敌方 (0x2000) 与玩家 (0x1000) 经过 cmp ecx, 5 后，RFLAGS(ZF) 必须均被完整保留
        assert_eq!(probe_fn(5, 0, 0x2000), 1, "enemy branch must preserve ZF=1");
        assert_eq!(probe_fn(4, 0, 0x2000), 0, "enemy branch must preserve ZF=0");
        assert_eq!(
            probe_fn(5, 0, player_addr),
            1,
            "player branch must preserve ZF=1"
        );
        assert_eq!(
            probe_fn(4, 0, player_addr),
            0,
            "player branch must preserve ZF=0"
        );

        hook.revert(&handle).expect("revert hook");
        let _ = unsafe { VirtualFreeEx(handle.raw(), page, 0, MEM_RELEASE) };

        // 4. Rsp 必须被拒绝
        let err = ContextGuardBuilder::new(
            X64Register::Rsp,
            player_addr,
            ProtectionAction::ZeroDamage(X64Register::Rdx),
        )
        .build_hook(0x140001000, vec![0x90; 5])
        .unwrap_err();
        assert!(matches!(err, HookError::InvalidConfiguration(_)));
    }

    #[test]
    fn god_mode_invalid_fallback_returns_error() {
        let mut mem: HashMap<Address, Vec<u8>> = HashMap::new();
        mem.insert(0x140001000, 100.0_f32.to_le_bytes().to_vec());
        let config = GuardianConfig {
            current_health_target: AddressTarget::Absolute(0x140001000),
            max_health_target: None,
            fallback_health_value: "not-a-number".into(),
            health_type: ValueType::Float32,
            ..Default::default()
        };
        let guardian = GodModeGuardian::new(config);
        let err = guardian
            .check_and_protect(
                &[],
                TargetPointerWidth::Bits64,
                |addr, size| {
                    mem.get(&addr)
                        .map(|v| v[..size].to_vec())
                        .ok_or_else(|| "missing".into())
                },
                |_, _| Ok(()),
            )
            .unwrap_err();
        assert!(matches!(err, GuardianError::InvalidData(_)));
    }
}

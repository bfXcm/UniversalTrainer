//! Product-level contracts, native Windows memory backend, scanners, and detour engine
//! shared by the desktop UI and the optional Cheat Engine adapter.

pub mod action_scan;
pub mod backend;
pub mod codec;
pub mod companion;
pub mod coordinate;
pub mod detour;
pub mod differential;
pub mod engine;
pub mod freeze;
pub mod guardian;
pub mod hook;
pub mod hotkey;
pub mod native_backend;
pub mod pattern;
pub mod pointer_scan;
pub mod process;
pub mod sentinel;
pub mod smart_scan;
pub mod snapshot;
pub mod table;

pub use action_scan::{
    ActionHistoryStep, ActionScanEngine, ActionScanRecord, BisectionOutcome, BisectionSession,
    CandidateEvidence, WriteBackupRecord, WriteBackupStack,
};
pub use backend::MemoryBackend;
pub use companion::{CompanionCandidate, CompanionStructScanner, InferredSemantic};
pub use coordinate::{
    CoordPrecision, Coordinate3D, CoordinateCandidate, CoordinateRadar, Waypoint, read_coordinate,
    read_coordinate_f64, read_coordinate_typed, teleport_to, teleport_to_typed, write_coordinate,
    write_coordinate_f64, write_coordinate_typed,
};
pub use detour::{
    DecodeError, DecodedInstruction, HookState, InstructionDecoder, InstructionRelocator,
    PatchError, Preamble, RelocatedBlock, RelocationError, RelocationMapping, RelocationReport,
    RelocationType, ScopedThreadSuspender,
};
pub use differential::{DifferentialCandidate, DifferentialRadar, DifferentialTargetType};
pub use native_backend::NativeBackend;
pub use pointer_scan::PointerScanSession;
pub use process::{MemoryRegionSummary, ProcessPauseGuard};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub type ProcessId = u32;
pub type Address = u64;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProcessIdentity {
    pub pid: ProcessId,
    pub creation_time_100ns: u64,
    pub exe_path: String,
    pub architecture: TargetArchitecture,
}

pub type Architecture = TargetArchitecture;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum TargetArchitecture {
    X64,
    X86,
    Arm64,
    Unknown,
}

impl TargetArchitecture {
    pub const fn pointer_width(self) -> TargetPointerWidth {
        match self {
            Self::X64 | Self::Arm64 => TargetPointerWidth::Bits64,
            Self::X86 => TargetPointerWidth::Bits32,
            Self::Unknown => TargetPointerWidth::Bits64,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum TargetPointerWidth {
    Bits32,
    Bits64,
}

impl TargetPointerWidth {
    pub const fn byte_width(self) -> usize {
        match self {
            Self::Bits32 => 4,
            Self::Bits64 => 8,
        }
    }

    pub const fn max_address(self) -> u64 {
        match self {
            Self::Bits32 => 0xFFFF_FFFF,
            Self::Bits64 => 0x7FFF_FFFF_FFFF, // Windows x64 典型用户态虚拟地址空间上限
        }
    }

    pub const fn is_valid_address(self, addr: u64) -> bool {
        addr > 0 && addr <= self.max_address()
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum ValueType {
    Int8,
    UInt8,
    Int16,
    UInt16,
    Int32,
    Int64,
    Float32,
    Float64,
}

impl ValueType {
    pub const ALL: [Self; 8] = [
        Self::Int8,
        Self::UInt8,
        Self::Int16,
        Self::UInt16,
        Self::Int32,
        Self::Int64,
        Self::Float32,
        Self::Float64,
    ];

    pub const fn byte_size(self) -> usize {
        match self {
            Self::Int8 | Self::UInt8 => 1,
            Self::Int16 | Self::UInt16 => 2,
            Self::Int32 | Self::Float32 => 4,
            Self::Int64 | Self::Float64 => 8,
        }
    }

    pub const fn natural_alignment(self) -> u32 {
        self.byte_size() as u32
    }

    pub const fn is_float(self) -> bool {
        matches!(self, Self::Float32 | Self::Float64)
    }

    pub const fn short_name(self) -> &'static str {
        match self {
            Self::Int8 => "I8",
            Self::UInt8 => "U8",
            Self::Int16 => "I16",
            Self::UInt16 => "U16",
            Self::Int32 => "I32",
            Self::Int64 => "I64",
            Self::Float32 => "F32",
            Self::Float64 => "F64",
        }
    }

    pub const fn display_label(self) -> &'static str {
        match self {
            Self::Int8 => "Int8 (1字节)",
            Self::UInt8 => "UInt8 (1字节无符号)",
            Self::Int16 => "Int16 (2字节)",
            Self::UInt16 => "UInt16 (2字节无符号)",
            Self::Int32 => "Int32 (4字节整数)",
            Self::Int64 => "Int64 (8字节整数)",
            Self::Float32 => "Float32 (单精度浮点)",
            Self::Float64 => "Float64 (双精度浮点)",
        }
    }

    pub const fn to_storage_type(self) -> crate::codec::StorageType {
        match self {
            Self::Int8 => crate::codec::StorageType::I8,
            Self::UInt8 => crate::codec::StorageType::U8,
            Self::Int16 => crate::codec::StorageType::I16,
            Self::UInt16 => crate::codec::StorageType::U16,
            Self::Int32 => crate::codec::StorageType::I32,
            Self::Int64 => crate::codec::StorageType::I64,
            Self::Float32 => crate::codec::StorageType::F32,
            Self::Float64 => crate::codec::StorageType::F64,
        }
    }

    pub const fn ce_variable_type(self) -> CeVariableType {
        match self {
            Self::Int8 | Self::UInt8 => CeVariableType::VtByte,
            Self::Int16 | Self::UInt16 => CeVariableType::VtWord,
            Self::Int32 => CeVariableType::VtDword,
            Self::Int64 => CeVariableType::VtQword,
            Self::Float32 => CeVariableType::VtSingle,
            Self::Float64 => CeVariableType::VtDouble,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CeVariableType {
    VtByte,
    VtWord,
    VtDword,
    VtQword,
    VtSingle,
    VtDouble,
}

impl CeVariableType {
    pub const fn lua_constant(self) -> &'static str {
        match self {
            Self::VtByte => "vtByte",
            Self::VtWord => "vtWord",
            Self::VtDword => "vtDword",
            Self::VtQword => "vtQword",
            Self::VtSingle => "vtSingle",
            Self::VtDouble => "vtDouble",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ScanMode {
    Exact,
    UnknownInitial,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum NextScanFilter {
    Exact,
    Changed,
    Unchanged,
    Increased,
    Decreased,
    Between,
    IncreasedBy,
    DecreasedBy,
    UnchangedFromFirst,
    ChangedFromFirst,
}

impl NextScanFilter {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Exact => "精确值",
            Self::Changed => "数值变动",
            Self::Unchanged => "数值未变",
            Self::Increased => "数值增加",
            Self::Decreased => "数值减少",
            Self::Between => "区间范围 (最小..最大)",
            Self::IncreasedBy => "精确增加了 Δ",
            Self::DecreasedBy => "精确减少了 Δ",
            Self::UnchangedFromFirst => "回到初始值 (与首扫相同)",
            Self::ChangedFromFirst => "与首扫不同",
        }
    }

    pub const fn requires_value_input(self) -> bool {
        matches!(
            self,
            Self::Exact | Self::Between | Self::IncreasedBy | Self::DecreasedBy
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ScanRequest {
    pub session_id: String,
    pub identity: ProcessIdentity,
    pub value_type: ValueType,
    pub mode: ScanMode,
    pub value: Option<String>,
    pub value2: Option<String>,
    pub alignment: Option<u32>,
    pub mapped_memory: bool,
}

impl ScanRequest {
    /// 根据可选的编解码规则，将用户输入的展示数值编码为底层扫描引擎实际使用的物理数值字符串。
    pub fn encoded_scan_value(
        &self,
        codec: Option<&crate::codec::ValueCodec>,
    ) -> Result<Option<String>, CoreError> {
        let Some(val_str) = &self.value else {
            return Ok(None);
        };
        let Some(codec) = codec else {
            return Ok(Some(val_str.clone()));
        };

        if codec.rule == crate::codec::CodecRule::Identity {
            return Ok(Some(val_str.clone()));
        }

        let numeric =
            match self.value_type {
                ValueType::Int8 | ValueType::Int16 | ValueType::Int32 | ValueType::Int64 => {
                    let parsed: i64 = val_str.trim().parse().map_err(|e| {
                        CoreError::InvalidScanRequest(format!("整型数值解析失败: {e}"))
                    })?;
                    crate::codec::NumericValue::Integer(parsed)
                }
                ValueType::UInt8 | ValueType::UInt16 => {
                    let parsed: u64 = val_str.trim().parse().map_err(|e| {
                        CoreError::InvalidScanRequest(format!("无符号整型数值解析失败: {e}"))
                    })?;
                    crate::codec::NumericValue::Unsigned(parsed)
                }
                ValueType::Float32 | ValueType::Float64 => {
                    let parsed: f64 = val_str.trim().parse().map_err(|e| {
                        CoreError::InvalidScanRequest(format!("浮点数值解析失败: {e}"))
                    })?;
                    crate::codec::NumericValue::Float(parsed)
                }
            };

        let raw_bytes = codec
            .encode(&numeric)
            .map_err(|e| CoreError::InvalidScanRequest(format!("数值编码失败: {e}")))?;

        let encoded_str = match self.value_type {
            ValueType::Int8 => {
                if raw_bytes.is_empty() {
                    return Err(CoreError::InvalidScanRequest("Int8 编码字节不足 1".into()));
                }
                (raw_bytes[0] as i8).to_string()
            }
            ValueType::UInt8 => {
                if raw_bytes.is_empty() {
                    return Err(CoreError::InvalidScanRequest("UInt8 编码字节不足 1".into()));
                }
                raw_bytes[0].to_string()
            }
            ValueType::Int16 => {
                if raw_bytes.len() < 2 {
                    return Err(CoreError::InvalidScanRequest("Int16 编码字节不足 2".into()));
                }
                i16::from_le_bytes(raw_bytes[..2].try_into().unwrap()).to_string()
            }
            ValueType::UInt16 => {
                if raw_bytes.len() < 2 {
                    return Err(CoreError::InvalidScanRequest(
                        "UInt16 编码字节不足 2".into(),
                    ));
                }
                u16::from_le_bytes(raw_bytes[..2].try_into().unwrap()).to_string()
            }
            ValueType::Int32 => {
                if raw_bytes.len() < 4 {
                    return Err(CoreError::InvalidScanRequest("Int32 编码字节不足 4".into()));
                }
                let v = i32::from_le_bytes(raw_bytes[..4].try_into().unwrap());
                v.to_string()
            }
            ValueType::Int64 => {
                if raw_bytes.len() < 8 {
                    return Err(CoreError::InvalidScanRequest("Int64 编码字节不足 8".into()));
                }
                let v = i64::from_le_bytes(raw_bytes[..8].try_into().unwrap());
                v.to_string()
            }
            ValueType::Float32 => {
                if raw_bytes.len() < 4 {
                    return Err(CoreError::InvalidScanRequest(
                        "Float32 编码字节不足 4".into(),
                    ));
                }
                let v = f32::from_le_bytes(raw_bytes[..4].try_into().unwrap());
                v.to_string()
            }
            ValueType::Float64 => {
                if raw_bytes.len() < 8 {
                    return Err(CoreError::InvalidScanRequest(
                        "Float64 编码字节不足 8".into(),
                    ));
                }
                let v = f64::from_le_bytes(raw_bytes[..8].try_into().unwrap());
                v.to_string()
            }
        };

        Ok(Some(encoded_str))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanProgress {
    pub total_addresses: u64,
    pub scanned_addresses: u64,
    pub results_found: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanResult {
    pub address: Address,
    pub value: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub enum AddressTarget {
    Absolute(Address),
    Dynamic(PointerPath),
}

impl AddressTarget {
    pub fn resolve<F>(
        &self,
        modules: &[ModuleInfo],
        pointer_width: TargetPointerWidth,
        read_pointer: F,
    ) -> Result<Address, CoreError>
    where
        F: FnMut(Address, TargetPointerWidth) -> Result<Address, CoreError>,
    {
        match self {
            Self::Absolute(addr) => {
                if pointer_width.is_valid_address(*addr) {
                    Ok(*addr)
                } else {
                    Err(CoreError::InvalidAddress(*addr))
                }
            }
            Self::Dynamic(path) => path.resolve(modules, pointer_width, read_pointer),
        }
    }
}

pub use guardian::{GodModeGuardian, GuardianConfig, GuardianCycleReport, GuardianError};
pub use hotkey::{
    CaptureAction, CaptureHotkeyPreset, CaptureHotkeyProfile, Hotkey, HotkeyAction, HotkeyBinding,
    HotkeyDispatcher,
};
pub use sentinel::{SentinelError, TargetEntitySnapshot, TargetSentinel, TargetSentinelConfig};

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct WatchEntry {
    pub id: u64,
    pub description: String,
    pub target: AddressTarget,
    pub value_type: ValueType,
    pub codec: Option<crate::codec::ValueCodec>,
    pub current_value: Option<String>,
    pub frozen: bool,
    pub freeze_value: Option<String>,
    #[serde(default)]
    pub hotkey: Option<Hotkey>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ModuleInfo {
    pub name: String,
    pub base_address: Address,
    pub size: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PointerPath {
    pub module_name: String,
    pub base_rva: u64,
    pub offsets: Vec<i64>,
}

impl PointerPath {
    pub fn new(module_name: impl Into<String>, base_rva: u64, offsets: Vec<i64>) -> Self {
        Self {
            module_name: module_name.into(),
            base_rva,
            offsets,
        }
    }

    /// 根据给定的模块列表、目标指针宽度以及内存读取函数，解引用并返回最终字段的绝对物理虚拟地址。
    pub fn resolve<F>(
        &self,
        modules: &[ModuleInfo],
        pointer_width: TargetPointerWidth,
        mut read_pointer: F,
    ) -> Result<Address, CoreError>
    where
        F: FnMut(Address, TargetPointerWidth) -> Result<Address, CoreError>,
    {
        let module = modules
            .iter()
            .find(|m| m.name.eq_ignore_ascii_case(&self.module_name))
            .ok_or_else(|| CoreError::ModuleNotFound(self.module_name.clone()))?;

        let mut current = module
            .base_address
            .checked_add(self.base_rva)
            .ok_or(CoreError::AddressOverflow)?;

        if !pointer_width.is_valid_address(current) {
            return Err(CoreError::InvalidAddress(current));
        }

        for &offset in &self.offsets {
            let ptr = read_pointer(current, pointer_width)?;
            let ptr = match pointer_width {
                TargetPointerWidth::Bits32 => ptr & 0xFFFF_FFFF,
                TargetPointerWidth::Bits64 => ptr,
            };

            if ptr == 0 {
                return Err(CoreError::NullPointer);
            }
            if !pointer_width.is_valid_address(ptr) {
                return Err(CoreError::InvalidAddress(ptr));
            }

            let next = (ptr as i128 + offset as i128) as u64;
            if !pointer_width.is_valid_address(next) {
                return Err(CoreError::InvalidAddress(next));
            }
            current = next;
        }

        Ok(current)
    }
}

impl std::fmt::Display for PointerPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "\"{}\"+0x{:X}", self.module_name, self.base_rva)?;
        for offset in &self.offsets {
            if *offset >= 0 {
                write!(f, " -> +0x{:X}", offset)?;
            } else {
                write!(f, " -> -0x{:X}", -offset)?;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ModuleOffset {
    pub module_name: String,
    pub offset: i64,
}

impl ModuleOffset {
    pub fn new(module_name: impl Into<String>, offset: i64) -> Self {
        Self {
            module_name: module_name.into(),
            offset,
        }
    }

    pub fn resolve(&self, modules: &[ModuleInfo]) -> Result<Address, CoreError> {
        let module = modules
            .iter()
            .find(|m| m.name.eq_ignore_ascii_case(&self.module_name))
            .ok_or_else(|| CoreError::ModuleNotFound(self.module_name.clone()))?;

        let raw = i128::from(module.base_address) + i128::from(self.offset);
        if raw <= 0 || raw > i128::from(TargetPointerWidth::Bits64.max_address()) {
            return Err(CoreError::AddressOverflow);
        }
        Ok(raw as u64)
    }

    pub fn try_to_pointer_path(&self) -> Result<PointerPath, CoreError> {
        if self.offset < 0 {
            return Err(CoreError::AddressOverflow);
        }
        Ok(PointerPath::new(
            self.module_name.clone(),
            self.offset as u64,
            Vec::new(),
        ))
    }

    pub fn to_pointer_path(&self) -> PointerPath {
        PointerPath::new(
            self.module_name.clone(),
            self.offset.max(0) as u64,
            Vec::new(),
        )
    }
}

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid scan request: {0}")]
    InvalidScanRequest(String),
    #[error("process identity mismatch")]
    ProcessIdentityMismatch,
    #[error("unsupported architecture: {0:?}")]
    UnsupportedArchitecture(Architecture),
    #[error("backend error: {0}")]
    Backend(String),
    #[error("module not found: {0}")]
    ModuleNotFound(String),
    #[error("null pointer encountered during dereference")]
    NullPointer,
    #[error("invalid or unmapped pointer address: 0x{0:016X}")]
    InvalidAddress(Address),
    #[error("address arithmetic overflow")]
    AddressOverflow,
    #[error("pointer resolution failed: {0}")]
    PointerResolutionFailed(String),
    #[error("process attachment failed: {0}")]
    ProcessAttachmentFailed(String),
    #[error("memory read failed: {0}")]
    MemoryReadFailed(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v01_types_map_to_ce_types() {
        assert_eq!(
            ValueType::Int32.ce_variable_type().lua_constant(),
            "vtDword"
        );
        assert_eq!(
            ValueType::Int64.ce_variable_type().lua_constant(),
            "vtQword"
        );
        assert_eq!(
            ValueType::Float32.ce_variable_type().lua_constant(),
            "vtSingle"
        );
        assert_eq!(
            ValueType::Float64.ce_variable_type().lua_constant(),
            "vtDouble"
        );
    }

    #[test]
    fn identity_includes_pid_reuse_guards() {
        let identity = ProcessIdentity {
            pid: 42,
            creation_time_100ns: 123,
            exe_path: String::from("C:\\Games\\helper-target.exe"),
            architecture: Architecture::X64,
        };
        assert_eq!(identity.pid, 42);
        assert_ne!(identity.creation_time_100ns, 0);
        assert_eq!(identity.architecture, Architecture::X64);
    }

    #[test]
    fn module_offset_and_pointer_chain_resolve() {
        let modules = vec![
            ModuleInfo {
                name: "GameAssembly.dll".to_string(),
                base_address: 0x180000000,
                size: 0x500000,
            },
            ModuleInfo {
                name: "mono-2.0-bdwgc.dll".to_string(),
                base_address: 0x10000000,
                size: 0x200000,
            },
        ];

        // 测试基址解析 (不带偏移和带偏移)
        let base_offset = ModuleOffset::new("GameAssembly.dll", 0x1234);
        assert_eq!(base_offset.resolve(&modules).unwrap(), 0x180001234);

        // 负偏移支持
        let neg_offset = ModuleOffset::new("GameAssembly.dll", -0x100);
        assert_eq!(neg_offset.resolve(&modules).unwrap(), 0x17FFFFF00);

        // 未知模块
        let invalid_module = ModuleOffset::new("NonExistent.dll", 0x10);
        assert!(matches!(
            invalid_module.resolve(&modules),
            Err(CoreError::ModuleNotFound(_))
        ));

        // 测试 64 位指针链解引用: base + 0x100 -> deref (+0x20) -> deref (+0x8)
        let path = PointerPath::new("GameAssembly.dll", 0x100, vec![0x20, 0x8]);

        // 模拟内存读取映射:
        // 0x180000100 -> 0x200000000
        // 0x200000020 -> 0x300000000
        // 最终目标应为 0x300000008
        let mock_read = |addr: Address, _width: TargetPointerWidth| -> Result<Address, CoreError> {
            match addr {
                0x180000100 => Ok(0x200000000),
                0x200000020 => Ok(0x300000000),
                _ => Err(CoreError::PointerResolutionFailed(format!(
                    "mock read unmapped addr 0x{addr:X}"
                ))),
            }
        };

        let resolved_64 = path
            .resolve(&modules, TargetPointerWidth::Bits64, mock_read)
            .unwrap();
        assert_eq!(resolved_64, 0x300000008);

        // 测试 32 位截断指针与越界保护:
        // 在 32 位模式下，若读取到的指针高位有脏数据，必须截断到 32 位
        let path_32 = PointerPath::new("mono-2.0-bdwgc.dll", 0x50, vec![0x14]);
        let mock_read_32 =
            |addr: Address, _width: TargetPointerWidth| -> Result<Address, CoreError> {
                match addr {
                    0x10000050 => Ok(0xFFFF_FFFF_2000_1000), // 模拟读出带有污染高位的 32 位指针
                    _ => Err(CoreError::PointerResolutionFailed("unmapped".into())),
                }
            };
        let resolved_32 = path_32
            .resolve(&modules, TargetPointerWidth::Bits32, mock_read_32)
            .unwrap();
        assert_eq!(resolved_32, 0x2000_1014); // 高位应截断后加 0x14

        // 空指针检测
        let null_path = PointerPath::new("GameAssembly.dll", 0x100, vec![0x10]);
        let mock_null_read =
            |_addr: Address, _width: TargetPointerWidth| -> Result<Address, CoreError> {
                Ok(0) // 返回空指针
            };
        assert!(matches!(
            null_path.resolve(&modules, TargetPointerWidth::Bits64, mock_null_read),
            Err(CoreError::NullPointer)
        ));
    }

    #[test]
    fn scan_request_encoded_value_with_xor_codec() {
        let request = ScanRequest {
            session_id: "test".into(),
            identity: ProcessIdentity {
                pid: 1,
                creation_time_100ns: 1,
                exe_path: "test.exe".into(),
                architecture: TargetArchitecture::X64,
            },
            value_type: ValueType::Int32,
            mode: ScanMode::Exact,
            value: Some("123456".into()),
            value2: None,
            alignment: Some(4),
            mapped_memory: false,
        };

        // 默认无编解码规则返回原值
        assert_eq!(
            request.encoded_scan_value(None).unwrap(),
            Some("123456".into())
        );

        // 应用 XOR 32 掩码
        let codec = crate::codec::ValueCodec::new(
            crate::codec::StorageType::I32,
            crate::codec::CodecRule::Xor32 { mask: 0x1234_5678 },
        );
        let encoded_val = request.encoded_scan_value(Some(&codec)).unwrap().unwrap();
        let expected = (123456_i32 as u32 ^ 0x1234_5678) as i32;
        assert_eq!(encoded_val, expected.to_string());
    }

    #[test]
    fn address_target_resolution_absolute_and_dynamic() {
        let modules = vec![ModuleInfo {
            name: "Game.exe".into(),
            base_address: 0x140000000,
            size: 0x10000,
        }];

        // Absolute target
        let abs_target = AddressTarget::Absolute(0x140001000);
        let resolved_abs = abs_target
            .resolve(&modules, TargetPointerWidth::Bits64, |_, _| unreachable!())
            .unwrap();
        assert_eq!(resolved_abs, 0x140001000);

        // Dynamic PointerPath target
        let dyn_target = AddressTarget::Dynamic(PointerPath::new("Game.exe", 0x100, vec![0x20]));
        let mock_read = |addr: Address, _width: TargetPointerWidth| -> Result<Address, CoreError> {
            if addr == 0x140000100 {
                Ok(0x20000000)
            } else {
                Err(CoreError::NullPointer)
            }
        };
        let resolved_dyn = dyn_target
            .resolve(&modules, TargetPointerWidth::Bits64, mock_read)
            .unwrap();
        assert_eq!(resolved_dyn, 0x20000020);
    }
}

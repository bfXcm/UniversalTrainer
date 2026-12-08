//! Trainer table (Cheat Table / Profile) persistence and project management.
//!
//! Enables persisting reverse-engineered memory addresses, pointer paths,
//! codecs, and freeze states into reusable project files (.utt / .json),
//! matching Cheat Engine's .CT table workflow.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::codec::ValueCodec;
use crate::engine::EngineType;
use crate::hook::{CodeCaveHook, StolenBytesPlacement};
use crate::pattern::{Pattern, scan_module};
use crate::process::OwnedHandle;
use crate::smart_scan::AttributePreset;
use crate::{
    Address, AddressTarget, Architecture, CoreError, ModuleInfo, TargetPointerWidth, ValueType,
    WatchEntry,
};

/// Errors encountered during trainer table import/export or resolution.
#[derive(Debug, Error)]
pub enum TableError {
    #[error("文件 I/O 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON 序列化或反序列化失败: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("不支持的工程表格式版本 (当前: {0}, 支持: 1)")]
    UnsupportedVersion(u32),
    #[error("工程表内容无效: {0}")]
    InvalidContent(String),
}

fn default_min_app_version() -> String {
    "0.1.0".to_string()
}

/// 修改器工程表 (相当于 Cheat Engine 的 .CT 修改表)
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TrainerTable {
    /// 配置文件格式版本 (当前固定为 1)
    pub schema_version: u32,
    /// 适用的最低 UniversalTrainer 软件版本
    #[serde(default = "default_min_app_version")]
    pub min_app_version: String,
    /// 工程标题 (如 "单机游戏辅助工程表")
    pub title: String,
    /// 适用的目标进程主可执行文件名 (如 "eldenring.exe")
    pub target_process_name: String,
    /// 目标可执行文件的 SHA-256 特征哈希 (可选安全校验)
    #[serde(default)]
    pub target_executable_hash: Option<String>,
    /// 目标进程架构限制 (如 X64 或 X86)
    pub target_architecture: Option<Architecture>,
    /// 目标游戏引擎特征 (如 UnityIl2Cpp, UnityMono, UnrealEngine)
    pub target_engine: Option<EngineType>,
    /// 备注与使用说明
    pub notes: String,
    /// 固化的修改条目列表
    pub entries: Vec<TableEntry>,
}

/// 工程表中的具体修改条目
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TableEntry {
    /// 条目编号
    pub id: u64,
    /// 条目描述/名称 (如 "无限生命值" / "3倍跑速")
    pub description: String,
    /// 寻址方式：静态物理地址或结构化多级指针链
    pub target: AddressTarget,
    /// 数值类型 (Int32, Int64, Float32, Float64)
    pub value_type: ValueType,
    /// 自定义编解码规则 (如 XOR 掩码或线性变换)
    pub codec: Option<ValueCodec>,
    /// 推荐或锁定的数值字符串 (如 "999999" 或 "15.0")
    pub freeze_value: Option<String>,
    /// 激活时是否自动锁定该项
    pub auto_freeze: bool,
    /// 语义预设标签 (如 HealthOrMana)
    pub preset_tag: Option<AttributePreset>,
    /// 绑定的快捷热键 (如 NumPad 1)
    #[serde(default)]
    pub hotkey: Option<crate::Hotkey>,
    /// 代码洞与指令挂钩规则 (若为 Some 则该条目为 AOB Code Cave Hook，否则为数值修改)
    #[serde(default)]
    pub hook_config: Option<HookEntryConfig>,
}

fn default_hook_placement() -> StolenBytesPlacement {
    StolenBytesPlacement::AfterPayload
}

/// AOB 代码洞指令挂钩规则配置
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct HookEntryConfig {
    /// 目标模块名称 (如 "GameAssembly.dll" 或空表示主模块)
    pub module_name: String,
    /// AOB 特征码模式串 (带 ?? 通配符，如 "48 89 5C 24 ?? 57")
    pub aob_pattern: String,
    /// 被替换的原指令字节数 (至少 5 字节，如 5, 7)
    pub stolen_bytes_len: usize,
    /// 注入执行的 Payload 机器码十六进制串 (如 "B8 39 05 00 00")
    pub payload_hex: String,
    /// 原指令在 Code Cave 中的执行编排顺序
    #[serde(default = "default_hook_placement")]
    pub placement: StolenBytesPlacement,
}

impl HookEntryConfig {
    /// 解析十六进制 Payload 字符串为二进制字节序列
    pub fn parse_payload(&self) -> Result<Vec<u8>, String> {
        let tokens = self.payload_hex.split_whitespace();
        let mut bytes = Vec::new();
        for token in tokens {
            let t = token.trim();
            if t.is_empty() {
                continue;
            }
            let b = u8::from_str_radix(t, 16)
                .map_err(|e| format!("无效的 Payload 字节 '{}': {}", t, e))?;
            bytes.push(b);
        }
        if bytes.is_empty() {
            return Err("Payload 机器码不能为空".to_string());
        }
        Ok(bytes)
    }
}

impl TableEntry {
    /// 判断该条目是否为指令挂钩项
    pub fn is_code_hook(&self) -> bool {
        self.hook_config.is_some()
    }

    /// 在目标进程中扫描特征码并构建 CodeCaveHook 实体
    pub fn resolve_hook(
        &self,
        handle: &OwnedHandle,
        modules: &[ModuleInfo],
    ) -> Result<CodeCaveHook, String> {
        let config = self
            .hook_config
            .as_ref()
            .ok_or_else(|| "条目未配置 hook_config".to_string())?;

        if config.stolen_bytes_len < 5 {
            return Err(format!(
                "stolen_bytes_len ({}) 小于 x64 jmp rel32 所需的最小 5 字节",
                config.stolen_bytes_len
            ));
        }

        let pattern = Pattern::parse(&config.aob_pattern)
            .map_err(|e| format!("解析 AOB 特征码失败: {}", e))?;

        let module = if config.module_name.trim().is_empty() {
            modules
                .first()
                .ok_or_else(|| "目标进程没有任何可用模块".to_string())?
        } else {
            let target_name = config.module_name.to_lowercase();
            modules
                .iter()
                .find(|m| m.name.to_lowercase() == target_name)
                .ok_or_else(|| format!("未找到模块 '{}'", config.module_name))?
        };

        let matches = scan_module(handle, module, &pattern)
            .map_err(|e| format!("扫描模块 '{}' 内存失败: {}", module.name, e))?;

        if matches.is_empty() {
            return Err(format!("在模块 '{}' 中未找到特征码匹配点", module.name));
        }
        if matches.len() > 1 {
            return Err(format!(
                "AOB 特征码在模块 '{}' 中匹配到 {} 处（必须唯一定位 1 处）",
                module.name,
                matches.len()
            ));
        }

        let hook_address = matches[0];
        let stolen_bytes = handle
            .read_memory(hook_address, config.stolen_bytes_len)
            .map_err(|e| format!("读取原指令字节失败: {}", e))?;

        // 严格验证被覆盖字节序列恰好构成完整指令边界（防止截断指令引发崩溃）
        crate::detour::InstructionDecoder::decode_exact_block(&stolen_bytes, hook_address, 5)
            .map_err(|e| format!("原指令边界校验失败: {e}"))?;

        let payload = config.parse_payload()?;

        let hook = CodeCaveHook::new(hook_address, stolen_bytes, payload)
            .map_err(|e| format!("构建 CodeCaveHook 失败: {}", e))?
            .with_placement(config.placement);

        Ok(hook)
    }
}

/// 重新解析后的工程表条目
#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedTableEntry {
    pub entry: TableEntry,
    /// 动态解引用或静态校验后得到的物理内存绝对地址，若失败则包含错误原因
    pub resolved_address: Result<Address, String>,
}

impl TrainerTable {
    pub const CURRENT_SCHEMA_VERSION: u32 = 1;

    /// 创建一个全新的工程表
    pub fn new(title: impl Into<String>, target_process_name: impl Into<String>) -> Self {
        Self {
            schema_version: Self::CURRENT_SCHEMA_VERSION,
            min_app_version: default_min_app_version(),
            title: title.into(),
            target_process_name: target_process_name.into(),
            target_executable_hash: None,
            target_architecture: None,
            target_engine: None,
            notes: String::new(),
            entries: Vec::new(),
        }
    }

    /// 向工程表添加一个条目
    pub fn add_entry(&mut self, entry: TableEntry) {
        self.entries.push(entry);
    }

    /// 从当前修改器的活动监视列表直接生成工程表 (一键保存当前游戏的全部逆向成果)
    pub fn from_watch_entries(
        title: impl Into<String>,
        target_process_name: impl Into<String>,
        target_architecture: Option<Architecture>,
        target_engine: Option<EngineType>,
        notes: impl Into<String>,
        watch_entries: &[WatchEntry],
    ) -> Self {
        let entries = watch_entries
            .iter()
            .map(|w| TableEntry {
                id: w.id,
                description: w.description.clone(),
                target: w.target.clone(),
                value_type: w.value_type,
                codec: w.codec.clone(),
                freeze_value: w.freeze_value.clone(),
                auto_freeze: w.frozen,
                preset_tag: None,
                hotkey: w.hotkey,
                hook_config: None,
            })
            .collect();

        Self {
            schema_version: Self::CURRENT_SCHEMA_VERSION,
            min_app_version: default_min_app_version(),
            title: title.into(),
            target_process_name: target_process_name.into(),
            target_executable_hash: None,
            target_architecture,
            target_engine,
            notes: notes.into(),
            entries,
        }
    }

    /// 将工程表转换为活动修改器的监视与锁定列表 (可直接注入 trainer-app)
    pub fn to_watch_entries(&self) -> Vec<WatchEntry> {
        self.entries
            .iter()
            .map(|e| WatchEntry {
                id: e.id,
                description: e.description.clone(),
                target: e.target.clone(),
                value_type: e.value_type,
                codec: e.codec.clone(),
                current_value: None,
                frozen: e.auto_freeze,
                freeze_value: e.freeze_value.clone(),
                hotkey: e.hotkey,
            })
            .collect()
    }

    /// 导出为人类可读的格式化 JSON 字符串
    pub fn export_json(&self) -> Result<String, TableError> {
        let json_str = serde_json::to_string_pretty(self)?;
        Ok(json_str)
    }

    /// 从 JSON 字符串解析导入工程表，严格校验版本
    pub fn import_json(json_str: &str) -> Result<Self, TableError> {
        let table: Self = serde_json::from_str(json_str)?;
        if table.schema_version != Self::CURRENT_SCHEMA_VERSION {
            return Err(TableError::UnsupportedVersion(table.schema_version));
        }
        Ok(table)
    }

    /// 将工程表持久化写入指定文件 (.utt 或 .json)
    pub fn save_to_file(&self, path: impl AsRef<Path>) -> Result<(), TableError> {
        let path_ref = path.as_ref();
        if let Some(parent) = path_ref.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let json_str = self.export_json()?;
        fs::write(path_ref, json_str)?;
        Ok(())
    }

    /// 从本地文件加载并反序列化工程表
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, TableError> {
        let content = fs::read_to_string(path)?;
        Self::import_json(&content)
    }

    /// 根据目标进程当前加载的模块列表与指针宽度，重新解引用并计算工程表中所有条目的动态真实物理内存地址
    pub fn resolve_all<F>(
        &self,
        modules: &[ModuleInfo],
        pointer_width: TargetPointerWidth,
        mut read_pointer: F,
    ) -> Vec<ResolvedTableEntry>
    where
        F: FnMut(Address, TargetPointerWidth) -> Result<Address, CoreError>,
    {
        self.entries
            .iter()
            .map(|entry| {
                let res = entry
                    .target
                    .resolve(modules, pointer_width, &mut read_pointer)
                    .map_err(|e| format!("{e}"));
                ResolvedTableEntry {
                    entry: entry.clone(),
                    resolved_address: res,
                }
            })
            .collect()
    }

    /// 校验工程表是否匹配当前附加的目标进程（进程文件名、架构、最低软件版本）
    pub fn validate_for_target(
        &self,
        process_exe_or_name: &str,
        arch: Architecture,
        app_version: &str,
    ) -> Result<(), TableError> {
        let expected_name = self.target_process_name.trim();
        if !expected_name.is_empty() {
            let expected_file = Path::new(expected_name)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(expected_name);
            let actual_file = Path::new(process_exe_or_name.trim())
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(process_exe_or_name.trim());
            if !expected_file.eq_ignore_ascii_case(actual_file) {
                return Err(TableError::InvalidContent(format!(
                    "目标进程不匹配: 工程表针对 '{}', 当前附加 '{}'",
                    expected_file, actual_file
                )));
            }
        }

        if let Some(req_arch) = self.target_architecture
            && req_arch != arch
        {
            return Err(TableError::InvalidContent(format!(
                "目标架构不匹配: 工程表要求 {:?}, 当前为 {:?}",
                req_arch, arch
            )));
        }

        if !self.min_app_version.trim().is_empty()
            && parse_semver(&self.min_app_version) > parse_semver(app_version)
        {
            return Err(TableError::InvalidContent(format!(
                "软件版本过低: 工程表要求 >= {}, 当前 {}",
                self.min_app_version, app_version
            )));
        }

        Ok(())
    }
}

fn parse_semver(v: &str) -> (u32, u32, u32) {
    let mut parts = v.trim().trim_start_matches('v').split('.');
    let major = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let patch = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    (major, minor, patch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PointerPath;
    use crate::codec::CodecRule;

    #[test]
    fn table_export_and_import_round_trip() {
        let mut table = TrainerTable::new("测试游戏工程表", "game.exe");
        table.target_architecture = Some(Architecture::X64);
        table.target_engine = Some(EngineType::UnityIl2Cpp);
        table.notes = "包含无限生命与多级指针移速测试".into();

        // 条目 1: 静态绝对地址
        table.add_entry(TableEntry {
            id: 1,
            description: "静态金币地址".into(),
            target: AddressTarget::Absolute(0x140105000),
            value_type: ValueType::Int32,
            codec: Some(ValueCodec::new(
                crate::codec::StorageType::I32,
                CodecRule::Xor32 { mask: 0x5A5A5A5A },
            )),
            freeze_value: Some("999999".into()),
            auto_freeze: true,
            preset_tag: Some(AttributePreset::CurrencyOrAmmo),
            hotkey: Some(crate::Hotkey::numpad(1).unwrap()),
            hook_config: None,
        });

        // 条目 2: 动态多级指针链
        let path = PointerPath::new("GameAssembly.dll", 0x12000, vec![0xB8, 0x10, 0x28]);
        table.add_entry(TableEntry {
            id: 2,
            description: "动态角色移速".into(),
            target: AddressTarget::Dynamic(path),
            value_type: ValueType::Float32,
            codec: None,
            freeze_value: Some("15.0".into()),
            auto_freeze: false,
            preset_tag: Some(AttributePreset::MovementSpeed),
            hotkey: None,
            hook_config: None,
        });

        // 条目 3: AOB 指令挂钩 (Code Cave Hook)
        table.add_entry(TableEntry {
            id: 3,
            description: "无限耐久度 (AOB Hook)".into(),
            target: AddressTarget::Absolute(0),
            value_type: ValueType::Int32,
            codec: None,
            freeze_value: None,
            auto_freeze: false,
            preset_tag: None,
            hotkey: Some(crate::Hotkey::numpad(2).unwrap()),
            hook_config: Some(HookEntryConfig {
                module_name: "GameAssembly.dll".into(),
                aob_pattern: "48 89 5C 24 ?? 57 48 83 EC".into(),
                stolen_bytes_len: 6,
                payload_hex: "B8 39 05 00 00".into(),
                placement: StolenBytesPlacement::Omit,
            }),
        });

        // 导出为 JSON
        let json_str = table.export_json().expect("导出 JSON 应该成功");
        assert!(json_str.contains("GameAssembly.dll"));
        assert!(json_str.contains("测试游戏工程表"));

        // 从 JSON 重新导入
        let loaded = TrainerTable::import_json(&json_str).expect("导入 JSON 应该成功");
        assert_eq!(table, loaded);
        assert_eq!(loaded.entries.len(), 3);
        assert_eq!(loaded.entries[0].freeze_value.as_deref(), Some("999999"));
        assert!(loaded.entries[0].auto_freeze);
        assert!(loaded.entries[2].is_code_hook());
        let hook_cfg = loaded.entries[2].hook_config.as_ref().unwrap();
        assert_eq!(hook_cfg.stolen_bytes_len, 6);
        assert_eq!(
            hook_cfg.parse_payload().unwrap(),
            vec![0xB8, 0x39, 0x05, 0x00, 0x00]
        );
    }

    #[test]
    fn table_watch_entries_conversion() {
        let watch_entries = vec![WatchEntry {
            id: 10,
            description: "血量".into(),
            target: AddressTarget::Absolute(0x140001000),
            value_type: ValueType::Float32,
            codec: None,
            current_value: Some("100.0".into()),
            frozen: true,
            freeze_value: Some("999999".into()),
            hotkey: Some(crate::Hotkey::numpad(1).unwrap()),
        }];

        let table = TrainerTable::from_watch_entries(
            "自动保存工程",
            "test_target.exe",
            Some(Architecture::X64),
            Some(EngineType::NativeWin32),
            "快速保存",
            &watch_entries,
        );

        assert_eq!(table.entries.len(), 1);
        assert_eq!(table.entries[0].description, "血量");
        assert!(table.entries[0].auto_freeze);

        let converted_back = table.to_watch_entries();
        assert_eq!(converted_back.len(), 1);
        assert_eq!(converted_back[0].id, 10);
        assert!(converted_back[0].frozen);
        assert_eq!(converted_back[0].freeze_value.as_deref(), Some("999999"));
    }

    #[test]
    fn table_dynamic_pointer_path_resolve() {
        let mut table = TrainerTable::new("指针解析工程", "Game.exe");
        let path = PointerPath::new("UnityPlayer.dll", 0x1000, vec![0x20, 0x4]);
        table.add_entry(TableEntry {
            id: 1,
            description: "动态玩家攻击力".into(),
            target: AddressTarget::Dynamic(path),
            value_type: ValueType::Int32,
            codec: None,
            freeze_value: Some("8888".into()),
            auto_freeze: true,
            preset_tag: None,
            hotkey: None,
            hook_config: None,
        });

        let modules = vec![ModuleInfo {
            name: "UnityPlayer.dll".into(),
            base_address: 0x180000000,
            size: 0x50000,
        }];

        // 模拟进程内存读取：
        // 初始地址 0x180000000 + 0x1000 = 0x180001000
        // [0x180001000] -> 0x200000000
        // 加上偏移 0x20 -> 0x200000020
        // [0x200000020] -> 0x300000000
        // 加上偏移 0x4 -> 0x300000004
        let read_mock = |addr: Address, _pw: TargetPointerWidth| -> Result<Address, CoreError> {
            match addr {
                0x180001000 => Ok(0x200000000),
                0x200000020 => Ok(0x300000000),
                _ => Err(CoreError::InvalidAddress(addr)),
            }
        };

        let resolved = table.resolve_all(&modules, TargetPointerWidth::Bits64, read_mock);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].resolved_address, Ok(0x300000004));
    }

    #[test]
    fn table_file_io_round_trip() {
        let temp_dir = std::env::temp_dir().join("universal_trainer_test");
        let file_path = temp_dir.join("my_table.utt");

        let mut table = TrainerTable::new("本地保存测试", "app.exe");
        table.add_entry(TableEntry {
            id: 1,
            description: "测试项".into(),
            target: AddressTarget::Absolute(0x1000),
            value_type: ValueType::Int32,
            codec: None,
            freeze_value: Some("123".into()),
            auto_freeze: false,
            preset_tag: None,
            hotkey: None,
            hook_config: None,
        });

        table.save_to_file(&file_path).expect("保存工程文件应成功");
        let loaded = TrainerTable::load_from_file(&file_path).expect("加载工程文件应成功");
        assert_eq!(table, loaded);

        // 清理临时文件
        let _ = fs::remove_file(&file_path);
        let _ = fs::remove_dir(&temp_dir);
    }

    #[test]
    fn table_resolve_hook_and_apply_revert_cycle() {
        use windows::Win32::System::Memory::{
            MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAllocEx,
            VirtualFreeEx,
        };

        let current_pid = std::process::id();
        let handle = OwnedHandle::open_memory(current_pid, true).expect("open current process");

        // Mock module code: 48 89 5C 24 08 (5 bytes) + 90 90 (2 bytes) + C3 (1 byte)
        let mock_code: [u8; 8] = [0x48, 0x89, 0x5C, 0x24, 0x08, 0x90, 0x90, 0xC3];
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
        let page_addr = page as u64;
        handle
            .write_memory(page_addr, &mock_code)
            .expect("write mock code");

        let module = ModuleInfo {
            name: "TestGame.exe".into(),
            base_address: page_addr,
            size: 4096,
        };

        let entry = TableEntry {
            id: 100,
            description: "测试 AOB 挂钩".into(),
            target: AddressTarget::Absolute(0),
            value_type: ValueType::Int32,
            codec: None,
            freeze_value: None,
            auto_freeze: false,
            preset_tag: None,
            hotkey: None,
            hook_config: Some(HookEntryConfig {
                module_name: "TestGame.exe".into(),
                aob_pattern: "48 89 5C 24 ?? 90".into(),
                stolen_bytes_len: 5,
                payload_hex: "B8 01 00 00 00".into(),
                placement: StolenBytesPlacement::Omit,
            }),
        };

        assert!(entry.is_code_hook());
        let mut hook = entry
            .resolve_hook(&handle, &[module])
            .expect("resolve hook should succeed");
        assert_eq!(hook.target_address, page_addr);

        hook.apply(&handle).expect("apply hook should succeed");
        assert!(hook.is_applied);

        hook.revert(&handle).expect("revert hook should succeed");
        assert!(!hook.is_applied);

        // Verify original code restored
        let restored = handle.read_memory(page_addr, 8).expect("read restored");
        assert_eq!(restored, mock_code);

        let _ = unsafe { VirtualFreeEx(handle.raw(), page, 0, MEM_RELEASE) };
    }
}

//! Engine detection and runtime structure mapping contracts.
//!
//! Provides automatic game engine identification (Unity Mono, Unity IL2CPP,
//! Unreal Engine 4/5, Godot, GameMaker, RPG Maker / NW.js, Source, Native)
//! along with engine-aware default scan value types, coordinate precision/axis hints,
//! and structured locator bridges for IL2CPP pointer chains.

use serde::{Deserialize, Serialize};

use crate::{ModuleInfo, PointerPath, ValueType};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum EngineType {
    /// Traditional Unity engine using Mono JIT runtime.
    UnityMono,
    /// Modern Unity engine compiled natively via IL2CPP.
    UnityIl2Cpp,
    /// Epic Games Unreal Engine (UE4 / UE5).
    UnrealEngine,
    /// Godot Engine (GDScript / C# / Native).
    Godot,
    /// YoYo Games GameMaker (VM / YYC, heavily uses Float64 Double).
    GameMaker,
    /// RPG Maker MV/MZ or Chromium/NW.js/Electron JS-heap based games.
    RpgMakerNwjs,
    /// Valve Source / Source 2 Engine.
    SourceEngine,
    /// Standard native C/C++ or unknown executable.
    NativeWin32,
}

impl EngineType {
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::UnityMono => "Unity (Mono)",
            Self::UnityIl2Cpp => "Unity (IL2CPP)",
            Self::UnrealEngine => "Unreal Engine",
            Self::Godot => "Godot Engine",
            Self::GameMaker => "GameMaker",
            Self::RpgMakerNwjs => "RPG Maker / NW.js",
            Self::SourceEngine => "Source Engine",
            Self::NativeWin32 => "Native / C++",
        }
    }

    /// 该引擎下最常见的核心数值存储类型优先级（用于“按引擎智能选型”联合扫描）。
    pub const fn recommended_scan_types(self) -> &'static [ValueType] {
        match self {
            Self::UnityMono | Self::UnityIl2Cpp => &[
                ValueType::Float32,
                ValueType::Int32,
                ValueType::Float64,
                ValueType::Int64,
            ],
            Self::UnrealEngine => &[
                ValueType::Float32,
                ValueType::Float64,
                ValueType::Int32,
                ValueType::Int64,
            ],
            Self::GameMaker => &[ValueType::Float64, ValueType::Int32, ValueType::Int64],
            Self::RpgMakerNwjs => &[ValueType::Float64, ValueType::Int32],
            Self::Godot => &[
                ValueType::Float64,
                ValueType::Float32,
                ValueType::Int64,
                ValueType::Int32,
            ],
            Self::SourceEngine | Self::NativeWin32 => &[
                ValueType::Int32,
                ValueType::Float32,
                ValueType::Float64,
                ValueType::Int64,
                ValueType::Int16,
            ],
        }
    }

    /// 该引擎默认竖直高度轴是否为 Y 轴（Unity/Godot/Source2 部分场景为 Y-up，Unreal/传统 C++ 多为 Z-up）。
    pub const fn default_up_is_y(self) -> bool {
        matches!(self, Self::UnityMono | Self::UnityIl2Cpp | Self::Godot)
    }

    /// 该引擎坐标扫描是否需要优先覆盖 `3×f64`（如 UE5 Large World Coordinates 或 Godot 64-bit double 构建）。
    pub const fn prefers_double_coordinates(self) -> bool {
        matches!(self, Self::UnrealEngine)
    }

    /// 面向玩家的简明引擎内存提示（不含虚构结论）。
    pub const fn memory_hint(self) -> &'static str {
        match self {
            Self::UnityMono | Self::UnityIl2Cpp => {
                "Unity 提示：血量/体力/移速/冷却多为 Float32，金币/弹药多为 Int32；若精确值搜不到，可尝试未知初值快捷键采集或检查 XOR 混淆"
            }
            Self::UnrealEngine => {
                "Unreal 提示：大量整数外观属性底层实为 Float32；UE5 世界坐标 (FVector) 默认为 3×Float64 (24字节)"
            }
            Self::GameMaker => {
                "GameMaker 提示：大多数数值（含血量、金币、坐标）默认以 Float64 (Double) 存储"
            }
            Self::RpgMakerNwjs => {
                "RPG Maker / NW.js 提示：JS 堆较大，数值常为 Float64、Int32 或 2倍整数 (SMI 左移1位，可在编解码选 2x)"
            }
            Self::Godot => {
                "Godot 提示：GDScript 浮点与整数在运行时多按 64 位 (Float64 / Int64) 或 Float32 存储"
            }
            Self::SourceEngine => {
                "Source 提示：生命/弹药多为 Int32 或 Float32，世界坐标通常为 3×Float32 (Z轴朝上)"
            }
            Self::NativeWin32 => {
                "原生进程提示：已默认同时覆盖 Int32 / Float32 / Float64 / Int64，老游戏可勾选 Int16 / UInt8"
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EngineFieldInfo {
    pub name: String,
    pub field_type: String,
    pub offset: u32,
    pub is_static: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EngineClassInfo {
    pub namespace: String,
    pub name: String,
    pub class_rva: Option<u64>,
    pub fields: Vec<EngineFieldInfo>,
}

pub struct EngineDetector;

impl EngineDetector {
    /// 基于已加载模块集合（兼顾主模块可执行文件名特征）识别目标游戏引擎。
    pub fn detect(modules: &[ModuleInfo]) -> EngineType {
        Self::detect_with_exe_path(modules, None)
    }

    /// 结合主程序完整路径与加载模块指纹识别引擎（解决 Monolithic UE4/UE5 `*-Shipping.exe` 无独立 Unreal DLL 的漏判问题）。
    pub fn detect_with_exe_path(modules: &[ModuleInfo], exe_path: Option<&str>) -> EngineType {
        let has_mod = |pred: &dyn Fn(&str) -> bool| -> bool {
            modules.iter().any(|m| pred(&m.name.to_ascii_lowercase()))
        };

        // 1. Unity IL2CPP & Mono
        if has_mod(&|n| n == "gameassembly.dll") {
            return EngineType::UnityIl2Cpp;
        }
        if has_mod(&|n| {
            n.contains("mono-2.0-bdwgc.dll")
                || n == "mono.dll"
                || (n == "unityplayer.dll" && !modules.is_empty())
        }) {
            return EngineType::UnityMono;
        }

        // 2. Valve Source / Source 2 (必须在泛化 engine.dll 判断之前：Source 同时拥有 tier0.dll + vstdlib.dll + engine.dll/client.dll)
        let has_tier0 = has_mod(&|n| n == "tier0.dll" || n == "tier0_s64.dll");
        let has_vstdlib = has_mod(&|n| n == "vstdlib.dll" || n == "vstdlib_s64.dll");
        if has_tier0 && (has_vstdlib || has_mod(&|n| n == "engine.dll" || n == "engine2.dll")) {
            return EngineType::SourceEngine;
        }

        // 3. Unreal Engine 4 / 5（模块化构建或单文件 *-Win64-Shipping.exe / *-WinGDK-Shipping.exe）
        let exe_lower = exe_path
            .map(str::to_ascii_lowercase)
            .or_else(|| modules.first().map(|m| m.name.to_ascii_lowercase()))
            .unwrap_or_default();
        let is_ue_shipping_name = exe_lower.contains("-win64-shipping")
            || exe_lower.contains("-wingdk-shipping")
            || exe_lower.contains("-win32-shipping")
            || exe_lower.contains("unrealeditor")
            || exe_lower.contains("ue4game")
            || exe_lower.contains("ue5game");
        let has_ue_module = has_mod(&|n| {
            n.starts_with("unrealeditor-")
                || n.starts_with("ue4editor-")
                || n.contains("physx3")
                || n.contains("apexframework")
                || n == "oo2core_9_win64.dll"
                || n == "oo2core_8_win64.dll"
                || n == "d3d12core.dll" && exe_lower.contains("shipping")
        });
        if is_ue_shipping_name || has_ue_module {
            return EngineType::UnrealEngine;
        }

        // 4. RPG Maker MV/MZ / NW.js / Electron
        if has_mod(&|n| {
            n == "nw.dll" || n == "nw_elf.dll" || n == "rgss301.dll" || n == "rgss202e.dll"
        }) || exe_lower.ends_with("nw.exe")
        {
            return EngineType::RpgMakerNwjs;
        }

        // 5. Godot Engine
        if exe_lower.contains("godot")
            || has_mod(&|n| n.contains("godot") || n.starts_with("libgodot"))
        {
            return EngineType::Godot;
        }

        // 6. GameMaker
        if exe_lower.contains("gamemaker")
            || has_mod(&|n| n == "gmresource.dll" || n.contains("yoyo"))
        {
            return EngineType::GameMaker;
        }

        EngineType::NativeWin32
    }
}

/// IL2CPP 布局来源
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum LayoutSource {
    VerifiedRuntimeSource,
    VerifiedGameProfile,
    UserConfigured,
    Unverified,
}

/// IL2CPP 运行时版本化结构布局配置
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Il2CppLayoutProfile {
    pub unity_version: Option<String>,
    pub metadata_version: Option<u32>,
    pub is_64bit: bool,
    pub class_static_fields_offset: i64,
    pub source: LayoutSource,
}

impl Il2CppLayoutProfile {
    pub fn default_x64() -> Self {
        Self {
            unity_version: None,
            metadata_version: None,
            is_64bit: true,
            class_static_fields_offset: 0xB8,
            source: LayoutSource::Unverified,
        }
    }

    pub fn default_x86() -> Self {
        Self {
            unity_version: None,
            metadata_version: None,
            is_64bit: false,
            class_static_fields_offset: 0x5C,
            source: LayoutSource::Unverified,
        }
    }

    pub fn for_architecture(is_64bit: bool) -> Self {
        if is_64bit {
            Self::default_x64()
        } else {
            Self::default_x86()
        }
    }
}

/// Helper for constructing IL2CPP pointer paths from metadata offsets.
pub struct Il2CppClassLocator;

impl Il2CppClassLocator {
    /// x64 default offset of static_fields pointer inside `Il2CppClass` structure.
    pub const STATIC_FIELDS_OFFSET_X64: i64 = 0xB8;
    /// x86/WOW64 default offset of static_fields pointer inside `Il2CppClass` structure.
    pub const STATIC_FIELDS_OFFSET_X86: i64 = 0x5C;

    /// Builds a `PointerPath` for a static singleton instance field in an IL2CPP game using a versioned profile.
    pub fn build_singleton_field_path_with_profile(
        module_name: impl Into<String>,
        class_rva: u64,
        profile: &Il2CppLayoutProfile,
        singleton_static_offset: i64,
        instance_field_offset: i64,
    ) -> PointerPath {
        PointerPath::new(
            module_name,
            class_rva,
            vec![
                profile.class_static_fields_offset,
                singleton_static_offset,
                instance_field_offset,
            ],
        )
    }

    /// Builds a `PointerPath` for a static singleton instance field in an IL2CPP game.
    pub fn build_singleton_field_path(
        module_name: impl Into<String>,
        class_rva: u64,
        is_64bit: bool,
        singleton_static_offset: i64,
        instance_field_offset: i64,
    ) -> PointerPath {
        let profile = Il2CppLayoutProfile::for_architecture(is_64bit);
        Self::build_singleton_field_path_with_profile(
            module_name,
            class_rva,
            &profile,
            singleton_static_offset,
            instance_field_offset,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_detection_mono_il2cpp_unreal_source_and_nwjs() {
        let mono_mods = vec![
            ModuleInfo {
                name: "Game.exe".into(),
                base_address: 0x140000000,
                size: 0x1000,
            },
            ModuleInfo {
                name: "mono-2.0-bdwgc.dll".into(),
                base_address: 0x180000000,
                size: 0x200000,
            },
        ];
        assert_eq!(EngineDetector::detect(&mono_mods), EngineType::UnityMono);

        let il2cpp_mods = vec![
            ModuleInfo {
                name: "Game.exe".into(),
                base_address: 0x140000000,
                size: 0x1000,
            },
            ModuleInfo {
                name: "GameAssembly.dll".into(),
                base_address: 0x180000000,
                size: 0x1000000,
            },
        ];
        assert_eq!(
            EngineDetector::detect(&il2cpp_mods),
            EngineType::UnityIl2Cpp
        );

        // 单文件 Monolithic UE5 Shipping 可执行文件必须识别为 UnrealEngine
        let ue5_shipping = vec![ModuleInfo {
            name: "BlackMyth-Win64-Shipping.exe".into(),
            base_address: 0x140000000,
            size: 0x8000000,
        }];
        assert_eq!(
            EngineDetector::detect(&ue5_shipping),
            EngineType::UnrealEngine
        );

        // Source 引擎（带 tier0.dll + engine.dll）不得被误判为 UnrealEngine
        let source_mods = vec![
            ModuleInfo {
                name: "hl2.exe".into(),
                base_address: 0x400000,
                size: 0x20000,
            },
            ModuleInfo {
                name: "tier0.dll".into(),
                base_address: 0x10000000,
                size: 0x50000,
            },
            ModuleInfo {
                name: "engine.dll".into(),
                base_address: 0x20000000,
                size: 0x400000,
            },
        ];
        assert_eq!(
            EngineDetector::detect(&source_mods),
            EngineType::SourceEngine
        );

        // RPG Maker MV/MZ (nw.dll)
        let nw_mods = vec![
            ModuleInfo {
                name: "Game.exe".into(),
                base_address: 0x140000000,
                size: 0x10000,
            },
            ModuleInfo {
                name: "nw.dll".into(),
                base_address: 0x180000000,
                size: 0x4000000,
            },
        ];
        assert_eq!(EngineDetector::detect(&nw_mods), EngineType::RpgMakerNwjs);
    }

    #[test]
    fn il2cpp_singleton_path_builder() {
        let path_64 = Il2CppClassLocator::build_singleton_field_path(
            "GameAssembly.dll",
            0x1A2B00,
            true,
            0x10,
            0x24,
        );
        assert_eq!(path_64.module_name, "GameAssembly.dll");
        assert_eq!(path_64.base_rva, 0x1A2B00);
        assert_eq!(path_64.offsets, vec![0xB8, 0x10, 0x24]);

        let path_32 = Il2CppClassLocator::build_singleton_field_path(
            "GameAssembly.dll",
            0x1A2B00,
            false,
            0x08,
            0x14,
        );
        assert_eq!(path_32.offsets, vec![0x5C, 0x08, 0x14]);
    }
}

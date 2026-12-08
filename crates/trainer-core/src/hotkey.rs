//! 全局热键调度与边沿检测系统 (Global Hotkey Dispatcher & Edge-Trigger Engine).
//!
//! 支持游戏内免切屏快捷键操作（包含数值锁定切换、代码补丁、变速以及游戏数据多轮扫描采集）。
//! 提供按键状态追踪机（支持无 OS 依赖的单测、冲刺/下蹲修饰键宽容判定与组合键优先级消歧）
//! 以及基于 Windows `GetAsyncKeyState` 的后台轮询线程。

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::{Deserialize, Serialize};

#[cfg(windows)]
use windows::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;

/// 虚拟键码常量定义 (覆盖全尺寸键盘与无小键盘紧凑布局常用键位)
pub mod vkeys {
    pub const VK_BACK: u16 = 0x08;
    pub const VK_ESCAPE: u16 = 0x1B;

    pub const VK_SHIFT: u16 = 0x10;
    pub const VK_CONTROL: u16 = 0x11;
    pub const VK_MENU: u16 = 0x12; // Alt 键

    pub const VK_PRIOR: u16 = 0x21; // Page Up
    pub const VK_NEXT: u16 = 0x22; // Page Down
    pub const VK_END: u16 = 0x23;
    pub const VK_HOME: u16 = 0x24;
    pub const VK_INSERT: u16 = 0x2D;
    pub const VK_DELETE: u16 = 0x2E;

    pub const VK_0: u16 = 0x30;
    pub const VK_1: u16 = 0x31;
    pub const VK_2: u16 = 0x32;
    pub const VK_3: u16 = 0x33;
    pub const VK_4: u16 = 0x34;
    pub const VK_5: u16 = 0x35;
    pub const VK_6: u16 = 0x36;
    pub const VK_7: u16 = 0x37;
    pub const VK_8: u16 = 0x38;
    pub const VK_9: u16 = 0x39;

    pub const VK_A: u16 = 0x41;
    pub const VK_P: u16 = 0x50;
    pub const VK_Z: u16 = 0x5A;

    pub const VK_NUMPAD0: u16 = 0x60;
    pub const VK_NUMPAD1: u16 = 0x61;
    pub const VK_NUMPAD2: u16 = 0x62;
    pub const VK_NUMPAD3: u16 = 0x63;
    pub const VK_NUMPAD4: u16 = 0x64;
    pub const VK_NUMPAD5: u16 = 0x65;
    pub const VK_NUMPAD6: u16 = 0x66;
    pub const VK_NUMPAD7: u16 = 0x67;
    pub const VK_NUMPAD8: u16 = 0x68;
    pub const VK_NUMPAD9: u16 = 0x69;
    pub const VK_MULTIPLY: u16 = 0x6A;
    pub const VK_ADD: u16 = 0x6B;
    pub const VK_SUBTRACT: u16 = 0x6D;
    pub const VK_DECIMAL: u16 = 0x6E;
    pub const VK_DIVIDE: u16 = 0x6F;

    pub const VK_F1: u16 = 0x70;
    pub const VK_F2: u16 = 0x71;
    pub const VK_F3: u16 = 0x72;
    pub const VK_F4: u16 = 0x73;
    pub const VK_F5: u16 = 0x74;
    pub const VK_F6: u16 = 0x75;
    pub const VK_F7: u16 = 0x76;
    pub const VK_F8: u16 = 0x77;
    pub const VK_F9: u16 = 0x78;
    pub const VK_F10: u16 = 0x79;
    pub const VK_F11: u16 = 0x7A;
    pub const VK_F12: u16 = 0x7B;

    pub const VK_OEM_PLUS: u16 = 0xBB;
    pub const VK_OEM_COMMA: u16 = 0xBC;
    pub const VK_OEM_MINUS: u16 = 0xBD;
    pub const VK_OEM_PERIOD: u16 = 0xBE;
    pub const VK_OEM_4: u16 = 0xDB; // [
    pub const VK_OEM_6: u16 = 0xDD; // ]
}

/// 热键定义 (支持修饰键 Ctrl / Alt / Shift 组合，保持 `.utt` JSON 完全兼容)
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct Hotkey {
    pub vkey: u16,
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
}

impl Hotkey {
    pub const fn new(vkey: u16) -> Self {
        Self {
            vkey,
            ctrl: false,
            alt: false,
            shift: false,
        }
    }

    pub const fn with_ctrl(mut self) -> Self {
        self.ctrl = true;
        self
    }

    pub const fn with_alt(mut self) -> Self {
        self.alt = true;
        self
    }

    pub const fn with_shift(mut self) -> Self {
        self.shift = true;
        self
    }

    pub const fn modifier_mask(self) -> u8 {
        (if self.ctrl { 1 } else { 0 })
            | (if self.alt { 2 } else { 0 })
            | (if self.shift { 4 } else { 0 })
    }

    /// 便捷构造：小键盘数字键 0~9
    pub fn numpad(digit: u8) -> Option<Self> {
        if digit <= 9 {
            Some(Self::new(vkeys::VK_NUMPAD0 + digit as u16))
        } else {
            None
        }
    }

    /// 便捷构造：顶排数字键 0~9
    pub fn top_digit(digit: u8) -> Option<Self> {
        if digit <= 9 {
            Some(Self::new(vkeys::VK_0 + digit as u16))
        } else {
            None
        }
    }

    /// 便捷构造：字母键 A~Z
    pub fn letter(ch: char) -> Option<Self> {
        let up = ch.to_ascii_uppercase();
        if up.is_ascii_uppercase() {
            Some(Self::new(up as u16))
        } else {
            None
        }
    }

    /// 便捷构造：F 功能键 F1~F12
    pub fn f_key(num: u8) -> Option<Self> {
        if (1..=12).contains(&num) {
            Some(Self::new(vkeys::VK_F1 + (num - 1) as u16))
        } else {
            None
        }
    }

    /// 获取主键的可读名称
    pub fn key_name(&self) -> String {
        match self.vkey {
            vkeys::VK_NUMPAD0..=vkeys::VK_NUMPAD9 => {
                format!("NumPad {}", self.vkey - vkeys::VK_NUMPAD0)
            }
            vkeys::VK_MULTIPLY => "NumPad *".to_string(),
            vkeys::VK_ADD => "NumPad +".to_string(),
            vkeys::VK_SUBTRACT => "NumPad -".to_string(),
            vkeys::VK_DECIMAL => "NumPad .".to_string(),
            vkeys::VK_DIVIDE => "NumPad /".to_string(),
            vkeys::VK_F1..=vkeys::VK_F12 => {
                format!("F{}", self.vkey - vkeys::VK_F1 + 1)
            }
            vkeys::VK_INSERT => "Insert".to_string(),
            vkeys::VK_DELETE => "Delete".to_string(),
            vkeys::VK_HOME => "Home".to_string(),
            vkeys::VK_END => "End".to_string(),
            vkeys::VK_PRIOR => "PageUp".to_string(),
            vkeys::VK_NEXT => "PageDown".to_string(),
            vkeys::VK_OEM_MINUS => "-".to_string(),
            vkeys::VK_OEM_PLUS => "=".to_string(),
            vkeys::VK_OEM_COMMA => ",".to_string(),
            vkeys::VK_OEM_PERIOD => ".".to_string(),
            vkeys::VK_OEM_4 => "[".to_string(),
            vkeys::VK_OEM_6 => "]".to_string(),
            0x30..=0x39 => format!("{}", (self.vkey as u8) as char),
            0x41..=0x5A => format!("{}", (self.vkey as u8) as char),
            other => format!("VK_0x{other:02X}"),
        }
    }

    /// 可供按键录制器轮询的候选虚拟键集合
    pub const RECORDABLE_VKEYS: &'static [u16] = &[
        vkeys::VK_F1,
        vkeys::VK_F2,
        vkeys::VK_F3,
        vkeys::VK_F4,
        vkeys::VK_F5,
        vkeys::VK_F6,
        vkeys::VK_F7,
        vkeys::VK_F8,
        vkeys::VK_F9,
        vkeys::VK_F10,
        vkeys::VK_F11,
        vkeys::VK_F12,
        vkeys::VK_NUMPAD0,
        vkeys::VK_NUMPAD1,
        vkeys::VK_NUMPAD2,
        vkeys::VK_NUMPAD3,
        vkeys::VK_NUMPAD4,
        vkeys::VK_NUMPAD5,
        vkeys::VK_NUMPAD6,
        vkeys::VK_NUMPAD7,
        vkeys::VK_NUMPAD8,
        vkeys::VK_NUMPAD9,
        vkeys::VK_MULTIPLY,
        vkeys::VK_ADD,
        vkeys::VK_SUBTRACT,
        vkeys::VK_DECIMAL,
        vkeys::VK_DIVIDE,
        vkeys::VK_INSERT,
        vkeys::VK_DELETE,
        vkeys::VK_HOME,
        vkeys::VK_END,
        vkeys::VK_PRIOR,
        vkeys::VK_NEXT,
        vkeys::VK_0,
        vkeys::VK_1,
        vkeys::VK_2,
        vkeys::VK_3,
        vkeys::VK_4,
        vkeys::VK_5,
        vkeys::VK_6,
        vkeys::VK_7,
        vkeys::VK_8,
        vkeys::VK_9,
        0x41,
        0x42,
        0x43,
        0x44,
        0x45,
        0x46,
        0x47,
        0x48,
        0x49,
        0x4A,
        0x4B,
        0x4C,
        0x4D,
        0x4E,
        0x4F,
        0x50,
        0x51,
        0x52,
        0x53,
        0x54,
        0x55,
        0x56,
        0x57,
        0x58,
        0x59,
        0x5A,
        vkeys::VK_OEM_MINUS,
        vkeys::VK_OEM_PLUS,
        vkeys::VK_OEM_COMMA,
        vkeys::VK_OEM_PERIOD,
        vkeys::VK_OEM_4,
        vkeys::VK_OEM_6,
    ];

    /// 从任意按键状态查询闭包中录制用户按下的热键：
    /// - `Ok(Some(hotkey))`：捕获到主键 + 当前按住的修饰键；
    /// - `Ok(None)`：尚未按下主键（或仅按住 Ctrl/Alt/Shift）；
    /// - `Err(true)`：按下 Esc 取消录制；
    /// - `Err(false)`：按下 Backspace 清空该绑定。
    pub fn record_from_state<F>(mut is_down: F) -> Result<Option<Self>, bool>
    where
        F: FnMut(u16) -> bool,
    {
        if is_down(vkeys::VK_ESCAPE) {
            return Err(true);
        }
        if is_down(vkeys::VK_BACK) {
            return Err(false);
        }
        let ctrl = is_down(vkeys::VK_CONTROL);
        let alt = is_down(vkeys::VK_MENU);
        let shift = is_down(vkeys::VK_SHIFT);
        for &vk in Self::RECORDABLE_VKEYS {
            if is_down(vk) {
                return Ok(Some(Self {
                    vkey: vk,
                    ctrl,
                    alt,
                    shift,
                }));
            }
        }
        Ok(None)
    }

    /// 实时查询 Windows 键盘状态用于界面一键录制热键。
    #[cfg(windows)]
    pub fn poll_record_live() -> Result<Option<Self>, bool> {
        Self::record_from_state(|vk| unsafe { (GetAsyncKeyState(vk as i32) as u16 & 0x8000) != 0 })
    }
}

impl fmt::Display for Hotkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = Vec::new();
        if self.ctrl {
            parts.push("Ctrl");
        }
        if self.alt {
            parts.push("Alt");
        }
        if self.shift {
            parts.push("Shift");
        }
        let k = self.key_name();
        parts.push(&k);
        write!(f, "{}", parts.join("+"))
    }
}

/// 游戏内免切屏数据采集动作（直接由后台扫描守护线程即时执行，不依赖 GUI 帧刷新）
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum CaptureAction {
    /// 采集初始快照（已知精确值初扫 / 未知初值全量快照 / 坐标静止基准）
    SnapshotInitial,
    /// 筛选：数值减少 (Decreased)
    FilterDecreased,
    /// 筛选：数值增加 (Increased)
    FilterIncreased,
    /// 筛选：数值未变 (Unchanged) / 坐标原地静止排噪
    FilterUnchanged,
    /// 筛选：数值变动 (Changed) / 坐标移动位移采样
    FilterChanged,
    /// 筛选：回到初始值 (与首次采样值一致，极适合满血/冷却结束/停止冲刺回落确证)
    FilterReturnedToInitial,
    /// 撤销上一轮筛选 (Undo)
    UndoLastScan,
    /// 临时暂停/恢复目标游戏进程（便于定格抓拍跳动计时器或屏幕瞬时数字）
    ToggleCapturePause,
}

impl CaptureAction {
    pub const ALL: [Self; 8] = [
        Self::SnapshotInitial,
        Self::FilterDecreased,
        Self::FilterIncreased,
        Self::FilterUnchanged,
        Self::FilterChanged,
        Self::FilterReturnedToInitial,
        Self::UndoLastScan,
        Self::ToggleCapturePause,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::SnapshotInitial => "采集初始快照",
            Self::FilterDecreased => "数值减少",
            Self::FilterIncreased => "数值增加",
            Self::FilterUnchanged => "数值未变 (排噪)",
            Self::FilterChanged => "数值变动 / 移动",
            Self::FilterReturnedToInitial => "回到初始值",
            Self::UndoLastScan => "撤销上一轮",
            Self::ToggleCapturePause => "暂停/恢复游戏",
        }
    }

    pub const fn short_hint(self) -> &'static str {
        match self {
            Self::SnapshotInitial => "初采",
            Self::FilterDecreased => "减少",
            Self::FilterIncreased => "增加",
            Self::FilterUnchanged => "未变",
            Self::FilterChanged => "变动",
            Self::FilterReturnedToInitial => "回初值",
            Self::UndoLastScan => "撤销",
            Self::ToggleCapturePause => "暂停",
        }
    }
}

/// 预置的采集快捷键布局方案
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum CaptureHotkeyPreset {
    /// 笔记本 / 无小键盘通用方案（Alt+1..6 / Alt+Z / Alt+P，避开游戏内 Ctrl 下蹲与单按 F 键冲突）
    CompactAlt,
    /// 全尺寸键盘右侧小键盘盲操方案（NumPad 7/8/9/4/5/6/0/-）
    Numpad,
}

impl CaptureHotkeyPreset {
    pub const fn label(self) -> &'static str {
        match self {
            Self::CompactAlt => "通用/无小键盘方案 (Alt+1~6)",
            Self::Numpad => "小键盘盲操方案 (NumPad 7~0)",
        }
    }
}

/// 可自定义并持久化的采集快捷键与反馈配置
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CaptureHotkeyProfile {
    pub snapshot_initial: Option<Hotkey>,
    pub filter_decreased: Option<Hotkey>,
    pub filter_increased: Option<Hotkey>,
    pub filter_unchanged: Option<Hotkey>,
    pub filter_changed: Option<Hotkey>,
    pub filter_returned_initial: Option<Hotkey>,
    pub undo_last_scan: Option<Hotkey>,
    pub toggle_capture_pause: Option<Hotkey>,
    pub audio_feedback: bool,
    pub topmost_overlay: bool,
}

impl Default for CaptureHotkeyProfile {
    fn default() -> Self {
        Self::from_preset(CaptureHotkeyPreset::CompactAlt)
    }
}

impl CaptureHotkeyProfile {
    pub fn from_preset(preset: CaptureHotkeyPreset) -> Self {
        match preset {
            CaptureHotkeyPreset::CompactAlt => Self {
                snapshot_initial: Hotkey::top_digit(1).map(Hotkey::with_alt),
                filter_decreased: Hotkey::top_digit(2).map(Hotkey::with_alt),
                filter_increased: Hotkey::top_digit(3).map(Hotkey::with_alt),
                filter_unchanged: Hotkey::top_digit(4).map(Hotkey::with_alt),
                filter_changed: Hotkey::top_digit(5).map(Hotkey::with_alt),
                filter_returned_initial: Hotkey::top_digit(6).map(Hotkey::with_alt),
                undo_last_scan: Hotkey::letter('Z').map(Hotkey::with_alt),
                toggle_capture_pause: Hotkey::letter('P').map(Hotkey::with_alt),
                audio_feedback: true,
                topmost_overlay: false,
            },
            CaptureHotkeyPreset::Numpad => Self {
                snapshot_initial: Hotkey::numpad(7),
                filter_decreased: Hotkey::numpad(8),
                filter_increased: Hotkey::numpad(9),
                filter_unchanged: Hotkey::numpad(4),
                filter_changed: Hotkey::numpad(5),
                filter_returned_initial: Hotkey::numpad(6),
                undo_last_scan: Hotkey::numpad(0),
                toggle_capture_pause: Some(Hotkey::new(vkeys::VK_SUBTRACT)),
                audio_feedback: true,
                topmost_overlay: false,
            },
        }
    }

    pub fn apply_preset_keys(&mut self, preset: CaptureHotkeyPreset) {
        let next = Self::from_preset(preset);
        self.snapshot_initial = next.snapshot_initial;
        self.filter_decreased = next.filter_decreased;
        self.filter_increased = next.filter_increased;
        self.filter_unchanged = next.filter_unchanged;
        self.filter_changed = next.filter_changed;
        self.filter_returned_initial = next.filter_returned_initial;
        self.undo_last_scan = next.undo_last_scan;
        self.toggle_capture_pause = next.toggle_capture_pause;
    }

    pub fn hotkey_for(&self, action: CaptureAction) -> Option<Hotkey> {
        match action {
            CaptureAction::SnapshotInitial => self.snapshot_initial,
            CaptureAction::FilterDecreased => self.filter_decreased,
            CaptureAction::FilterIncreased => self.filter_increased,
            CaptureAction::FilterUnchanged => self.filter_unchanged,
            CaptureAction::FilterChanged => self.filter_changed,
            CaptureAction::FilterReturnedToInitial => self.filter_returned_initial,
            CaptureAction::UndoLastScan => self.undo_last_scan,
            CaptureAction::ToggleCapturePause => self.toggle_capture_pause,
        }
    }

    pub fn set_hotkey_for(&mut self, action: CaptureAction, hotkey: Option<Hotkey>) {
        // 若同一采集团队内已有相同热键，自动清空旧槽位防止内部自冲突
        if let Some(hk) = hotkey {
            for other in CaptureAction::ALL {
                if other != action && self.hotkey_for(other) == Some(hk) {
                    self.set_slot_raw(other, None);
                }
            }
        }
        self.set_slot_raw(action, hotkey);
    }

    fn set_slot_raw(&mut self, action: CaptureAction, hotkey: Option<Hotkey>) {
        match action {
            CaptureAction::SnapshotInitial => self.snapshot_initial = hotkey,
            CaptureAction::FilterDecreased => self.filter_decreased = hotkey,
            CaptureAction::FilterIncreased => self.filter_increased = hotkey,
            CaptureAction::FilterUnchanged => self.filter_unchanged = hotkey,
            CaptureAction::FilterChanged => self.filter_changed = hotkey,
            CaptureAction::FilterReturnedToInitial => self.filter_returned_initial = hotkey,
            CaptureAction::UndoLastScan => self.undo_last_scan = hotkey,
            CaptureAction::ToggleCapturePause => self.toggle_capture_pause = hotkey,
        }
    }

    pub fn uses_hotkey(&self, candidate: Hotkey) -> bool {
        CaptureAction::ALL
            .into_iter()
            .any(|act| self.hotkey_for(act) == Some(candidate))
    }

    pub fn to_bindings(&self) -> Vec<HotkeyBinding> {
        let mut out = Vec::new();
        for act in CaptureAction::ALL {
            if let Some(hk) = self.hotkey_for(act) {
                out.push(HotkeyBinding {
                    hotkey: hk,
                    action: HotkeyAction::Capture(act),
                    description: format!("数据采集: {}", act.label()),
                    enabled: true,
                });
            }
        }
        out
    }

    pub fn save_to_file(&self, path: impl AsRef<Path>) -> Result<(), String> {
        let p = path.as_ref();
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败: {e}"))?;
        }
        let json =
            serde_json::to_string_pretty(self).map_err(|e| format!("序列化热键配置失败: {e}"))?;
        std::fs::write(p, json).map_err(|e| format!("写入热键配置失败: {e}"))
    }

    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, String> {
        let raw =
            std::fs::read_to_string(path).map_err(|e| format!("读取热键配置文件失败: {e}"))?;
        serde_json::from_str(&raw).map_err(|e| format!("解析热键配置文件失败: {e}"))
    }
}

/// 热键触发的动作目标
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum HotkeyAction {
    /// 反转指定修改项 (WatchEntry ID) 的锁定状态
    ToggleFreeze { entry_id: u64 },
    /// 反转指定代码补丁索引的启用/还原状态
    TogglePatch { patch_index: usize },
    /// 将当前锁定目标生命值置零
    ExecuteTargetKill,
    /// 切换高级无限生命守护开关
    ToggleGodMode,
    /// 游戏内免切屏数据采集与筛选动作
    Capture(CaptureAction),
    /// 自定义事件标识
    Custom(String),
}

/// 注册的热键绑定项
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HotkeyBinding {
    pub hotkey: Hotkey,
    pub action: HotkeyAction,
    pub description: String,
    pub enabled: bool,
}

/// 纯逻辑热键边沿检测器 (解耦 Windows API，支持游戏冲刺/下蹲额外修饰键宽容与组合键优先级消歧)
#[derive(Default)]
pub struct HotkeyTracker {
    /// 记录上一帧每个热键的激活状态 (用于上升沿判定)
    previous_states: HashMap<Hotkey, bool>,
    /// 记录上一帧每个主键物理按下状态 (防止松开修饰键时误触发同主键裸绑定)
    previous_vkey_down: HashMap<u16, bool>,
}

impl HotkeyTracker {
    pub fn new() -> Self {
        Self {
            previous_states: HashMap::new(),
            previous_vkey_down: HashMap::new(),
        }
    }

    /// 评估一组绑定项并返回当前帧发生“上升沿触发 (刚按下)”的动作列表。
    ///
    /// 判定规则：
    /// 1. 绑定声明的所有必需修饰键必须处于按下状态；
    /// 2. 允许游戏内额外按住无关修饰键（例如按住 `Shift` 冲刺时按 `F9`、`NumPad 8` 或 `Alt+2` 仍正常生效）；
    /// 3. 若存在同一 `vkey` 且修饰键集合更具体的启用绑定同时满足条件（例如同时绑定了 `F1` 与 `Ctrl+F1` 且当前按下了 `Ctrl+F1`），
    ///    则更具体的组合键优先，裸键自动让位不误触发；
    /// 4. 裸键（无修饰键）仅在主键本身发生物理上升沿时触发，杜绝松开组合键修饰符时二次误触发。
    pub fn poll_triggers<F>(
        &mut self,
        bindings: &[HotkeyBinding],
        mut is_key_physically_down: F,
    ) -> Vec<HotkeyAction>
    where
        F: FnMut(u16) -> bool,
    {
        let ctrl_down = is_key_physically_down(vkeys::VK_CONTROL);
        let alt_down = is_key_physically_down(vkeys::VK_MENU);
        let shift_down = is_key_physically_down(vkeys::VK_SHIFT);
        let held_mask = (if ctrl_down { 1u8 } else { 0 })
            | (if alt_down { 2u8 } else { 0 })
            | (if shift_down { 4u8 } else { 0 });

        let mut vkey_cache: HashMap<u16, bool> = HashMap::new();
        for binding in bindings {
            if binding.enabled {
                vkey_cache
                    .entry(binding.hotkey.vkey)
                    .or_insert_with(|| is_key_physically_down(binding.hotkey.vkey));
            }
        }

        let mut triggered = Vec::new();

        for binding in bindings {
            let hk = binding.hotkey;
            if !binding.enabled {
                self.previous_states.insert(hk, false);
                continue;
            }

            let main_key_down = vkey_cache.get(&hk.vkey).copied().unwrap_or(false);
            let req_mask = hk.modifier_mask();
            let required_satisfied = (held_mask & req_mask) == req_mask;

            // 检查是否有同一主键、且修饰键是当前绑定严格超集的其他绑定在当前帧满足条件
            let shadowed_by_more_specific = main_key_down
                && required_satisfied
                && bindings.iter().any(|other| {
                    if !other.enabled || other.hotkey.vkey != hk.vkey {
                        return false;
                    }
                    let other_mask = other.hotkey.modifier_mask();
                    other_mask != req_mask
                        && (other_mask & req_mask) == req_mask
                        && (held_mask & other_mask) == other_mask
                });

            let is_currently_active =
                main_key_down && required_satisfied && !shadowed_by_more_specific;
            let was_previously_active = self.previous_states.get(&hk).copied().unwrap_or(false);
            let was_vkey_down = self
                .previous_vkey_down
                .get(&hk.vkey)
                .copied()
                .unwrap_or(false);

            let rising_edge = if req_mask == 0 {
                is_currently_active && !was_previously_active && !was_vkey_down
            } else {
                is_currently_active && !was_previously_active
            };

            if rising_edge {
                triggered.push(binding.action.clone());
            }

            self.previous_states.insert(hk, is_currently_active);
        }

        for (vk, down) in vkey_cache {
            self.previous_vkey_down.insert(vk, down);
        }

        triggered
    }

    /// 清空所有状态
    pub fn reset(&mut self) {
        self.previous_states.clear();
        self.previous_vkey_down.clear();
    }
}

/// 全局热键后台监听与分发控制器
pub struct HotkeyDispatcher {
    running: Arc<AtomicBool>,
    thread_handle: Option<JoinHandle<()>>,
    bindings: Arc<Mutex<Vec<HotkeyBinding>>>,
    events_queue: Arc<Mutex<Vec<HotkeyAction>>>,
    suspended: Arc<AtomicBool>,
}

impl HotkeyDispatcher {
    /// 启动全局热键后台轮询线程 (默认 25~30ms 轮询周期，事件入队供外部拉取)
    pub fn new(poll_interval: Duration) -> Self {
        Self::spawn_internal(poll_interval, None)
    }

    /// 启动全局热键后台轮询线程，并在触发上升沿时直接于后台线程调用 `on_events`。
    /// 即使桌面 GUI 窗口处于最小化状态、渲染帧停止刷新，热键动作仍可即时执行。
    pub fn with_callback<F>(poll_interval: Duration, on_events: F) -> Self
    where
        F: FnMut(Vec<HotkeyAction>) + Send + 'static,
    {
        Self::spawn_internal(poll_interval, Some(Box::new(on_events)))
    }

    fn spawn_internal(
        poll_interval: Duration,
        mut on_events: Option<Box<dyn FnMut(Vec<HotkeyAction>) + Send>>,
    ) -> Self {
        let running = Arc::new(AtomicBool::new(true));
        let bindings = Arc::new(Mutex::new(Vec::new()));
        let events_queue = Arc::new(Mutex::new(Vec::new()));
        let suspended = Arc::new(AtomicBool::new(false));

        let r_flag = Arc::clone(&running);
        let b_ref = Arc::clone(&bindings);
        let q_ref = Arc::clone(&events_queue);
        let s_flag = Arc::clone(&suspended);

        let thread_handle = thread::Builder::new()
            .name("hotkey-dispatcher".into())
            .spawn(move || {
                let mut tracker = HotkeyTracker::new();

                while r_flag.load(Ordering::Relaxed) {
                    #[cfg(windows)]
                    {
                        if s_flag.load(Ordering::Acquire) {
                            tracker.reset();
                        } else {
                            let snapshot = {
                                let guard = b_ref.lock().unwrap_or_else(|e| e.into_inner());
                                guard.clone()
                            };

                            if !snapshot.is_empty() {
                                let fired = tracker.poll_triggers(&snapshot, |vk| unsafe {
                                    (GetAsyncKeyState(vk as i32) as u16 & 0x8000) != 0
                                });

                                if !fired.is_empty() {
                                    if let Some(cb) = on_events.as_mut() {
                                        cb(fired);
                                    } else {
                                        let mut q = q_ref.lock().unwrap_or_else(|e| e.into_inner());
                                        q.extend(fired);
                                    }
                                }
                            }
                        }
                    }

                    thread::sleep(poll_interval);
                }
            })
            .ok();

        Self {
            running,
            thread_handle,
            bindings,
            events_queue,
            suspended,
        }
    }

    /// 在界面录制自定义热键期间临时挂起全局热键触发，防止录制按键时误触发扫描或修改动作。
    pub fn set_suspended(&self, pause: bool) {
        self.suspended.store(pause, Ordering::Release);
    }

    /// 更新当前生效的热键绑定列表
    pub fn set_bindings(&self, new_bindings: Vec<HotkeyBinding>) {
        if let Ok(mut guard) = self.bindings.lock() {
            *guard = new_bindings;
        }
    }

    /// 主循环或 UI 帧拉取所有被触发的热键事件
    pub fn drain_events(&self) -> Vec<HotkeyAction> {
        if let Ok(mut guard) = self.events_queue.lock() {
            guard.drain(..).collect()
        } else {
            Vec::new()
        }
    }
}

impl Drop for HotkeyDispatcher {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(handle) = self.thread_handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hotkey_formatting_and_helpers() {
        let hk1 = Hotkey::numpad(1).unwrap();
        assert_eq!(hk1.to_string(), "NumPad 1");

        let hk2 = Hotkey::f_key(5).unwrap().with_ctrl();
        assert_eq!(hk2.to_string(), "Ctrl+F5");

        let hk3 = Hotkey::numpad(0).unwrap().with_alt().with_shift();
        assert_eq!(hk3.to_string(), "Alt+Shift+NumPad 0");

        let hk4 = Hotkey::top_digit(2).unwrap().with_alt();
        assert_eq!(hk4.to_string(), "Alt+2");
    }

    #[test]
    fn edge_triggered_single_firing_on_hold() {
        let mut tracker = HotkeyTracker::new();
        let hk = Hotkey::numpad(1).unwrap();
        let bindings = vec![HotkeyBinding {
            hotkey: hk,
            action: HotkeyAction::ToggleFreeze { entry_id: 101 },
            description: "无限生命".into(),
            enabled: true,
        }];

        let mut key_states: HashMap<u16, bool> = HashMap::new();

        let fired = tracker.poll_triggers(&bindings, |vk| {
            key_states.get(&vk).copied().unwrap_or(false)
        });
        assert!(fired.is_empty());

        key_states.insert(hk.vkey, true);
        let fired = tracker.poll_triggers(&bindings, |vk| {
            key_states.get(&vk).copied().unwrap_or(false)
        });
        assert_eq!(fired, vec![HotkeyAction::ToggleFreeze { entry_id: 101 }]);

        let fired = tracker.poll_triggers(&bindings, |vk| {
            key_states.get(&vk).copied().unwrap_or(false)
        });
        assert!(fired.is_empty());

        key_states.insert(hk.vkey, false);
        assert!(
            tracker
                .poll_triggers(&bindings, |vk| key_states
                    .get(&vk)
                    .copied()
                    .unwrap_or(false))
                .is_empty()
        );

        key_states.insert(hk.vkey, true);
        let fired = tracker.poll_triggers(&bindings, |vk| {
            key_states.get(&vk).copied().unwrap_or(false)
        });
        assert_eq!(fired.len(), 1);
    }

    #[test]
    fn modifier_key_strict_matching() {
        let mut tracker = HotkeyTracker::new();
        let hk_with_ctrl = Hotkey::f_key(1).unwrap().with_ctrl();
        let bindings = vec![HotkeyBinding {
            hotkey: hk_with_ctrl,
            action: HotkeyAction::TogglePatch { patch_index: 0 },
            description: "无限弹药补丁".into(),
            enabled: true,
        }];

        let mut key_states: HashMap<u16, bool> = HashMap::new();

        // 仅按下 F1，未按必需的 Ctrl -> 不触发
        key_states.insert(vkeys::VK_F1, true);
        let fired = tracker.poll_triggers(&bindings, |vk| {
            key_states.get(&vk).copied().unwrap_or(false)
        });
        assert!(fired.is_empty());

        // 补充按下 Ctrl -> 满足必需修饰键，上升沿触发
        key_states.insert(vkeys::VK_CONTROL, true);
        let fired = tracker.poll_triggers(&bindings, |vk| {
            key_states.get(&vk).copied().unwrap_or(false)
        });
        assert_eq!(fired, vec![HotkeyAction::TogglePatch { patch_index: 0 }]);
    }

    #[test]
    fn in_game_sprint_modifier_tolerance_and_combo_precedence() {
        let mut tracker = HotkeyTracker::new();
        let bindings = vec![
            HotkeyBinding {
                hotkey: Hotkey::f_key(2).unwrap(),
                action: HotkeyAction::ToggleGodMode,
                description: "生命守护 F2".into(),
                enabled: true,
            },
            HotkeyBinding {
                hotkey: Hotkey::top_digit(2).unwrap().with_alt(),
                action: HotkeyAction::Capture(CaptureAction::FilterDecreased),
                description: "采集减少 Alt+2".into(),
                enabled: true,
            },
            HotkeyBinding {
                hotkey: Hotkey::f_key(1).unwrap(),
                action: HotkeyAction::ToggleFreeze { entry_id: 1 },
                description: "裸 F1".into(),
                enabled: true,
            },
            HotkeyBinding {
                hotkey: Hotkey::f_key(1).unwrap().with_ctrl(),
                action: HotkeyAction::Capture(CaptureAction::SnapshotInitial),
                description: "组合 Ctrl+F1".into(),
                enabled: true,
            },
        ];

        let mut keys: HashMap<u16, bool> = HashMap::new();
        // 1. 玩家在游戏内一直按住 Shift 冲刺
        keys.insert(vkeys::VK_SHIFT, true);

        // 按下裸 F2 与 Alt+2 都必须在按住 Shift 冲刺时正常触发！
        keys.insert(vkeys::VK_F2, true);
        let fired = tracker.poll_triggers(&bindings, |vk| keys.get(&vk).copied().unwrap_or(false));
        assert_eq!(fired, vec![HotkeyAction::ToggleGodMode]);
        keys.insert(vkeys::VK_F2, false);
        let _ = tracker.poll_triggers(&bindings, |vk| keys.get(&vk).copied().unwrap_or(false));

        keys.insert(vkeys::VK_MENU, true);
        keys.insert(vkeys::VK_2, true);
        let fired = tracker.poll_triggers(&bindings, |vk| keys.get(&vk).copied().unwrap_or(false));
        assert_eq!(
            fired,
            vec![HotkeyAction::Capture(CaptureAction::FilterDecreased)]
        );
        keys.insert(vkeys::VK_2, false);
        keys.insert(vkeys::VK_MENU, false);
        let _ = tracker.poll_triggers(&bindings, |vk| keys.get(&vk).copied().unwrap_or(false));

        // 2. 同时存在 F1 与 Ctrl+F1 时，按下 Ctrl+F1 只应触发 Ctrl+F1，且先松开 Ctrl 不得误触发裸 F1
        keys.insert(vkeys::VK_CONTROL, true);
        keys.insert(vkeys::VK_F1, true);
        let fired = tracker.poll_triggers(&bindings, |vk| keys.get(&vk).copied().unwrap_or(false));
        assert_eq!(
            fired,
            vec![HotkeyAction::Capture(CaptureAction::SnapshotInitial)]
        );

        // 先松开 Ctrl，F1 仍未松开 -> 裸 F1 绝不能误触发
        keys.insert(vkeys::VK_CONTROL, false);
        let fired = tracker.poll_triggers(&bindings, |vk| keys.get(&vk).copied().unwrap_or(false));
        assert!(
            fired.is_empty(),
            "releasing Ctrl while F1 is still held must not misfire bare F1"
        );
    }

    #[test]
    fn capture_profile_presets_and_file_roundtrip() {
        let mut profile = CaptureHotkeyProfile::default();
        assert_eq!(
            profile.hotkey_for(CaptureAction::SnapshotInitial),
            Hotkey::top_digit(1).map(Hotkey::with_alt)
        );
        // 切换小键盘预设
        profile.apply_preset_keys(CaptureHotkeyPreset::Numpad);
        assert_eq!(
            profile.hotkey_for(CaptureAction::FilterDecreased),
            Hotkey::numpad(8)
        );

        // 自定义改绑同键位自动去重旧槽
        profile.set_hotkey_for(CaptureAction::UndoLastScan, Hotkey::numpad(8));
        assert_eq!(profile.hotkey_for(CaptureAction::FilterDecreased), None);
        assert_eq!(
            profile.hotkey_for(CaptureAction::UndoLastScan),
            Hotkey::numpad(8)
        );

        let temp = std::env::temp_dir().join(format!("ut_hk_prof_{}.json", std::process::id()));
        profile.save_to_file(&temp).expect("save hotkey profile");
        let loaded = CaptureHotkeyProfile::load_from_file(&temp).expect("load hotkey profile");
        assert_eq!(loaded, profile);
        let _ = std::fs::remove_file(&temp);
    }
}

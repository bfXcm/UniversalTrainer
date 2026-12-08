mod feedback;
mod file_dialog;
mod runtime_daemon;
mod theme;
mod ui_actions;
mod ui_dock;
mod ui_expert;
mod ui_shell;
mod ui_wizard;

use crate::runtime_daemon::{
    ActionScanUiSnapshot, ActiveCaptureRoute, AttachedTarget, BackgroundRuntime, CaptureJob,
    CaptureRoutingConfig, CoordRadarUiSnapshot, DaemonUiSync, DiffRadarUiSnapshot,
};
use crate::theme::{setup_custom_fonts, setup_theme};
use eframe::egui;
use speedhack_agent::{IpcClient, ThrottledSpeedController};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};
use trainer_core::codec::{CodecRule, NumericValue, StorageType, ValueCodec};
use trainer_core::detour::InstructionDecoder;
use trainer_core::engine::{EngineDetector, EngineType};
use trainer_core::hook::CodeCaveHook;
use trainer_core::pattern::{CodePatch, Pattern, scan_module};
use trainer_core::pointer_scan::{PointerScanConfig, PointerScanSession, PointerScanner};
use trainer_core::process::{OwnedHandle, ProcessDetails, ProcessManager, ProcessSummary};
use trainer_core::smart_scan::{AttributePreset, PlayerAction};
use trainer_core::table::TrainerTable;
use trainer_core::{
    AddressTarget, Architecture, BisectionOutcome, BisectionSession, CaptureAction,
    CaptureHotkeyPreset, CaptureHotkeyProfile, CompanionCandidate, CompanionStructScanner,
    CoordPrecision, Coordinate3D, CoordinateCandidate, CoreError, DifferentialCandidate,
    DifferentialTargetType, GuardianConfig, Hotkey, HotkeyAction, HotkeyBinding, MemoryBackend,
    ModuleOffset, NativeBackend, NextScanFilter, PointerPath, ScanMode, ScanRequest, ScanResult,
    SentinelError, TargetEntitySnapshot, TargetPointerWidth, TargetSentinel, TargetSentinelConfig,
    ValueType, WatchEntry, Waypoint, WriteBackupRecord, WriteBackupStack, read_coordinate_f64,
    write_coordinate_f64,
};

pub(crate) const EXPERT_PAGE_SIZE: usize = 100;

type FreezeSig = (u32, Vec<(u64, bool, Option<String>, String)>);
type HotkeySig = Vec<(u16, bool, bool, bool, String)>;
type GuardianSyncSig = (bool, bool, String, String, u32, ValueType, String);
type SentinelSyncSig = (bool, bool, String, i64, Option<i64>, String, String);

enum BgTaskResult {
    AnchorEntry {
        entry_id: u64,
        target_address: u64,
        process_name: String,
        pointer_width: TargetPointerWidth,
        paths: Result<Vec<PointerPath>, String>,
    },
    PtrSessionScan {
        session: Result<PointerScanSession, String>,
    },
    PtrSessionRescan {
        target_address: u64,
        paths: Result<Vec<PointerPath>, String>,
    },
    AobScan {
        module_name: String,
        matches: Result<Vec<u64>, String>,
    },
}

enum SpeedhackWorkerMsg {
    Connect {
        pid: u32,
        dll_path: PathBuf,
        session_id: u64,
        initial_speed: f64,
    },
    SetSpeed,
    Disconnect,
}

#[derive(Clone, Debug)]
struct SpeedhackUiSnapshot {
    injected_pid: Option<u32>,
    connected: bool,
    active_speed: f64,
    status: String,
    global_status: Option<String>,
}

struct SpeedhackWorker {
    tx: mpsc::Sender<SpeedhackWorkerMsg>,
    desired_speed: Arc<Mutex<Option<f64>>>,
    snapshot: Arc<Mutex<SpeedhackUiSnapshot>>,
}

impl SpeedhackWorker {
    fn spawn() -> Self {
        let (tx, rx) = mpsc::channel::<SpeedhackWorkerMsg>();
        let desired_speed = Arc::new(Mutex::new(None));
        let snapshot = Arc::new(Mutex::new(SpeedhackUiSnapshot {
            injected_pid: None,
            connected: false,
            active_speed: 1.0,
            status: String::from("未连接目标进程"),
            global_status: None,
        }));

        let desired_clone = Arc::clone(&desired_speed);
        let snap_clone = Arc::clone(&snapshot);

        std::thread::Builder::new()
            .name("UniversalTrainer-SpeedhackIpc".into())
            .spawn(move || {
                let mut controller: Option<ThrottledSpeedController> = None;
                let mut active_pid: Option<u32> = None;

                while let Ok(msg) = rx.recv() {
                    // 排空队列仅保留最新的非阻塞命令语义
                    let latest_msg = rx.try_iter().fold(msg, |_, next| next);
                    match latest_msg {
                        SpeedhackWorkerMsg::Connect {
                            pid,
                            dll_path,
                            session_id,
                            initial_speed,
                        } => {
                            let set_snap =
                                |connected: bool,
                                 inj_pid: Option<u32>,
                                 sp: f64,
                                 st: String,
                                 gl: Option<String>| {
                                    let mut g =
                                        snap_clone.lock().unwrap_or_else(|e| e.into_inner());
                                    g.connected = connected;
                                    g.injected_pid = inj_pid;
                                    g.active_speed = sp;
                                    g.status = st;
                                    g.global_status = gl;
                                };

                            if !dll_path.exists() {
                                set_snap(
                                    false,
                                    None,
                                    initial_speed,
                                    format!("未找到 speedhack_agent.dll (路径: {:?})", dll_path),
                                    Some(String::from("未找到 SpeedHack Agent DLL")),
                                );
                                continue;
                            }

                            let is_loaded = ProcessManager::enumerate_modules(pid)
                                .map(|mods| {
                                    mods.iter()
                                        .any(|m| m.name.eq_ignore_ascii_case("speedhack_agent.dll"))
                                })
                                .unwrap_or(false);

                            if !is_loaded {
                                let Ok(handle) = OwnedHandle::open_for_injection(pid) else {
                                    set_snap(
                                        false,
                                        None,
                                        initial_speed,
                                        String::from("无法以注入权限打开目标进程句柄 (需 CREATE_THREAD + VM 权限)"),
                                        Some(String::from("打开目标进程注入权限不足")),
                                    );
                                    continue;
                                };
                                if let Err(e) = handle
                                    .inject_and_start_speedhack_with_session(&dll_path, session_id)
                                {
                                    set_snap(
                                        false,
                                        None,
                                        initial_speed,
                                        format!("注入或启动失败: {e}"),
                                        Some(format!("SpeedHack 注入或启动失败: {e}")),
                                    );
                                    continue;
                                }
                            }

                            let client = IpcClient::new(pid, session_id);
                            match client.hello() {
                                Ok(_) => {
                                    let _ = client.start();
                                    let mut ctrl =
                                        ThrottledSpeedController::new(client, initial_speed);
                                    let _ = ctrl.update_target_speed(initial_speed);
                                    let final_sp = ctrl.current_speed();
                                    controller = Some(ctrl);
                                    active_pid = Some(pid);
                                    set_snap(
                                        true,
                                        Some(pid),
                                        final_sp,
                                        format!("已连接 PID {pid}，当前倍率: {final_sp:.2}x"),
                                        Some(format!(
                                            "SpeedHack 拦截就绪 (PID: {pid}, {final_sp:.2}x)"
                                        )),
                                    );
                                }
                                Err(e) => {
                                    controller = None;
                                    active_pid = None;
                                    set_snap(
                                        false,
                                        None,
                                        initial_speed,
                                        format!("IPC 握手失败: {e}"),
                                        Some(format!("SpeedHack IPC 握手失败: {e}")),
                                    );
                                }
                            }
                        }
                        SpeedhackWorkerMsg::Disconnect => {
                            if let Some(ctrl) = controller.as_ref() {
                                let _ = ctrl.client().stop();
                            }
                            controller = None;
                            active_pid = None;
                            let mut g = snap_clone.lock().unwrap_or_else(|e| e.into_inner());
                            g.connected = false;
                            g.injected_pid = None;
                            g.status = String::from("已停止时间倍率拦截并断开连接");
                            g.global_status = Some(String::from("SpeedHack 已断开"));
                        }
                        SpeedhackWorkerMsg::SetSpeed => {
                            // 将多次高频滑块拖动合并为最终目标倍率
                            while let Some(target_sp) = desired_clone
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .take()
                            {
                                if let Some(ctrl) = controller.as_mut() {
                                    match ctrl.update_target_speed(target_sp) {
                                        Ok(()) => {
                                            let applied = ctrl.current_speed();
                                            let mut g = snap_clone
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner());
                                            g.active_speed = applied;
                                            g.injected_pid = active_pid;
                                            g.status = format!("已更新目标倍率: {applied:.2}x");
                                            g.global_status =
                                                Some(format!("进程时钟倍率已调整为 {applied:.2}x"));
                                        }
                                        Err(e) => {
                                            let mut g = snap_clone
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner());
                                            g.status = format!("倍率下发失败: {e}");
                                            g.global_status =
                                                Some(format!("SpeedHack 倍率更新失败: {e}"));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            })
            .expect("spawn Speedhack IPC worker");

        Self {
            tx,
            desired_speed,
            snapshot,
        }
    }

    fn connect(&self, pid: u32, dll_path: PathBuf, session_id: u64, initial_speed: f64) {
        let _ = self.tx.send(SpeedhackWorkerMsg::Connect {
            pid,
            dll_path,
            session_id,
            initial_speed,
        });
    }

    fn request_speed(&self, speed: f64) {
        {
            let mut g = self.desired_speed.lock().unwrap_or_else(|e| e.into_inner());
            *g = Some(speed);
        }
        let _ = self.tx.send(SpeedhackWorkerMsg::SetSpeed);
    }

    fn speed_requester(&self) -> Arc<dyn Fn(f64) + Send + Sync> {
        let tx = self.tx.clone();
        let desired = Arc::clone(&self.desired_speed);
        Arc::new(move |speed: f64| {
            {
                let mut g = desired.lock().unwrap_or_else(|e| e.into_inner());
                *g = Some(speed);
            }
            let _ = tx.send(SpeedhackWorkerMsg::SetSpeed);
        })
    }

    fn disconnect(&self) {
        let _ = self.tx.send(SpeedhackWorkerMsg::Disconnect);
    }

    fn take_snapshot_update(&self) -> SpeedhackUiSnapshot {
        let mut g = self.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        let cloned = g.clone();
        g.global_status = None;
        cloned
    }
}

fn generate_speedhack_session_id(pid: u32) -> u64 {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    let mut x = nanos ^ ((u64::from(pid)) << 32) ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    if x == 0 { 1 } else { x }
}

fn parse_hex_or_dec_u64(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| format!("无效十六进制无符号数: {t}"))
    } else {
        t.parse::<u64>().map_err(|_| format!("无效无符号整数: {t}"))
    }
}

fn parse_hex_or_dec_i64(s: &str) -> Result<i64, String> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("-0x").or_else(|| t.strip_prefix("-0X")) {
        let mag = i64::from_str_radix(hex, 16).map_err(|_| format!("无效十六进制整数: {t}"))?;
        Ok(-mag)
    } else if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).map_err(|_| format!("无效十六进制整数: {t}"))
    } else {
        t.parse::<i64>().map_err(|_| format!("无效整数: {t}"))
    }
}

fn format_address_target(target: &AddressTarget) -> String {
    match target {
        AddressTarget::Absolute(addr) => format!("0x{addr:X}"),
        AddressTarget::Dynamic(path) => {
            let mut s = format!("{}+0x{:X}", path.module_name, path.base_rva);
            for off in &path.offsets {
                if *off >= 0 {
                    s.push_str(&format!(" -> +0x{off:X}"));
                } else {
                    s.push_str(&format!(" -> -0x{:X}", -*off));
                }
            }
            s
        }
    }
}

fn parse_address_target(input: &str) -> Result<AddressTarget, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("地址配置不能为空".into());
    }
    if let Some((head, tail)) = trimmed.split_once('+') {
        let mut parts = tail.split("->").map(|p| p.trim());
        let rva_str = parts.next().ok_or_else(|| "缺少模块 RVA".to_string())?;
        let base_rva = parse_hex_or_dec_u64(rva_str)?;
        let mut offsets = Vec::new();
        for p in parts {
            if !p.is_empty() {
                offsets.push(parse_hex_or_dec_i64(p.trim_start_matches('+'))?);
            }
        }
        return Ok(AddressTarget::Dynamic(PointerPath::new(
            head.trim().trim_matches('"'),
            base_rva,
            offsets,
        )));
    }
    Ok(AddressTarget::Absolute(parse_hex_or_dec_u64(trimmed)?))
}

fn read_formatted_value(
    handle: &OwnedHandle,
    addr: u64,
    vt: ValueType,
    codec: Option<&ValueCodec>,
) -> Option<String> {
    let bytes = handle.read_memory(addr, vt.byte_size()).ok()?;
    if let Some(c) = codec
        && c.rule != CodecRule::Identity
        && let Ok(decoded) = c.decode(&bytes)
    {
        return Some(match decoded {
            NumericValue::Integer(i) => i.to_string(),
            NumericValue::Unsigned(u) => u.to_string(),
            NumericValue::Float(f) => format!("{f:.4}"),
        });
    }
    match vt {
        ValueType::Int8 => Some((bytes[0] as i8).to_string()),
        ValueType::UInt8 => Some(bytes[0].to_string()),
        ValueType::Int16 => Some(i16::from_le_bytes(bytes[..2].try_into().ok()?).to_string()),
        ValueType::UInt16 => Some(u16::from_le_bytes(bytes[..2].try_into().ok()?).to_string()),
        ValueType::Int32 => Some(i32::from_le_bytes(bytes[..4].try_into().ok()?).to_string()),
        ValueType::Int64 => Some(i64::from_le_bytes(bytes[..8].try_into().ok()?).to_string()),
        ValueType::Float32 => Some(format!(
            "{:.3}",
            f32::from_le_bytes(bytes[..4].try_into().ok()?)
        )),
        ValueType::Float64 => Some(format!(
            "{:.4}",
            f64::from_le_bytes(bytes[..8].try_into().ok()?)
        )),
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ActiveHookItem {
    pub(crate) id: u64,
    pub(crate) description: String,
    pub(crate) hook: CodeCaveHook,
    pub(crate) hotkey: Option<Hotkey>,
}

pub(crate) const HOTKEY_PROFILE_PATH: &str = "./tables/hotkeys.json";

pub(crate) struct TrainerApp {
    pub(crate) processes: Vec<ProcessSummary>,
    pub(crate) visible_windows: HashMap<u32, String>,
    pub(crate) only_windowed_processes: bool,
    pub(crate) process_filter: String,
    pub(crate) selected_pid: Option<u32>,
    pub(crate) details: Option<ProcessDetails>,
    pub(crate) status: String,
    // 界面布局与模式状态
    pub(crate) sidebar_open: bool,
    pub(crate) bottom_dock_open: bool,
    pub(crate) bottom_dock_tab: usize,
    pub(crate) module_filter: String,
    pub(crate) show_manual_add_bar: bool,
    pub(crate) manual_watch_addr: String,
    pub(crate) manual_watch_desc: String,
    pub(crate) manual_watch_type: ValueType,
    // 界面模式：0: 快捷键采集向导, 1: 专家逆向模式
    pub(crate) ui_mode: usize,
    // 专家模式子标签页：0: 战力辅助, 1: 内存扫描, 2: 特征码补丁, 3: 指针与模块, 4: 方案工程表
    pub(crate) expert_tab: usize,
    // 快捷键采集方案与录制器状态
    pub(crate) capture_profile: CaptureHotkeyProfile,
    pub(crate) show_hotkey_customizer: bool,
    pub(crate) recording_capture_hotkey: Option<CaptureAction>,
    // 向导采集状态（单数据源位于后台 CaptureWorker，此处持有实时 UI 视图快照）
    pub(crate) wizard_preset: AttributePreset,
    pub(crate) wizard_type_group: usize,
    pub(crate) wizard_manual_types: Vec<ValueType>,
    pub(crate) wizard_encoding_kind: usize,
    pub(crate) wizard_unknown_scene: usize,
    pub(crate) show_advanced_step_filters: bool,
    pub(crate) wizard_range_min_input: String,
    pub(crate) wizard_range_max_input: String,
    pub(crate) wizard_delta_input: String,
    pub(crate) action_exact_input: String,
    pub(crate) action_view: ActionScanUiSnapshot,
    pub(crate) bisection_session: Option<BisectionSession>,
    // 基址解析状态
    pub(crate) selected_module_name: String,
    pub(crate) offset_input: String,
    pub(crate) resolved_address_text: String,
    // 多级指针链（PointerPath）状态
    pub(crate) pointer_rva_input: String,
    pub(crate) pointer_offsets_input: String,
    pub(crate) pointer_path_preview: String,
    // 自定义数值编解码测试状态
    pub(crate) codec_storage: StorageType,
    pub(crate) codec_rule_type: usize, // 0: Identity, 1: Xor32, 2: Linear, 3: Xor64
    pub(crate) codec_xor_mask_text: String,
    pub(crate) codec_linear_scale_text: String,
    pub(crate) codec_linear_offset_text: String,
    pub(crate) codec_display_input: String,
    pub(crate) codec_encoded_result_text: String,
    // 专家扫描控制状态（接入 NativeBackend 真扫描 + 分页浏览）
    pub(crate) expert_backend: Arc<NativeBackend>,
    pub(crate) expert_scan_mode: ScanMode,
    pub(crate) expert_apply_codec: bool,
    pub(crate) expert_mapped_memory: bool,
    pub(crate) expert_scan_busy: Arc<AtomicBool>,
    pub(crate) expert_scan_rx: Option<mpsc::Receiver<Result<String, String>>>,
    pub(crate) expert_scan_page: usize,
    pub(crate) expert_total_results: usize,
    pub(crate) scan_value_input: String,
    pub(crate) scan_value2_input: String,
    pub(crate) scan_value_type: ValueType,
    pub(crate) scan_filter: NextScanFilter,
    pub(crate) scan_results: Vec<ScanResult>,
    pub(crate) scan_summary_text: String,
    // 监视与锁定列表
    pub(crate) watch_entries: Vec<WatchEntry>,
    pub(crate) next_watch_id: u64,
    // 后台常驻守护与热键执行引擎（与 GUI 渲染解耦，窗口最小化仍继续运行）
    pub(crate) runtime_daemon: BackgroundRuntime,
    pub(crate) freeze_daemon_status: String,
    pub(crate) last_freeze_sig: Option<FreezeSig>,
    pub(crate) hotkey_status: String,
    pub(crate) last_hotkey_sig: Option<HotkeySig>,
    pub(crate) last_daemon_target_pid: Option<u32>,
    pub(crate) last_daemon_guardian_sig: Option<GuardianSyncSig>,
    pub(crate) last_daemon_sentinel_sig: Option<SentinelSyncSig>,
    pub(crate) last_daemon_patches_sig: Option<Vec<(u64, bool)>>,
    pub(crate) last_daemon_speed_active: Option<bool>,
    // 双会话多级指针扫描（.utp 会话持久化与重启后交叉过滤）
    pub(crate) expert_ptr_subtab: usize,
    pub(crate) ptr_scan_target_input: String,
    pub(crate) ptr_scan_max_depth: usize,
    pub(crate) ptr_scan_max_offset: u32,
    pub(crate) ptr_scan_max_results: usize,
    pub(crate) ptr_scan_file_input: String,
    pub(crate) ptr_scan_session: Option<PointerScanSession>,
    pub(crate) ptr_scan_status: String,
    // 特征码 (AOB) 扫描与代码补丁
    pub(crate) aob_pattern_input: String,
    pub(crate) aob_matches: Vec<u64>,
    pub(crate) aob_status: String,
    pub(crate) aob_patches: Vec<CodePatch>,
    // 工程表管理与持久化 (Cheat Table / Profile)
    pub(crate) table_project_name: String,
    pub(crate) table_file_path_input: String,
    pub(crate) saved_tables: Vec<TrainerTable>,
    pub(crate) selected_table_idx: Option<usize>,
    pub(crate) table_status_message: String,
    // 战斗辅助：高级无限生命 (God Mode Guardian)
    pub(crate) guardian_enabled: bool,
    pub(crate) guardian_config: GuardianConfig,
    pub(crate) guardian_cur_target_text: String,
    pub(crate) guardian_max_target_text: String,
    pub(crate) guardian_status: String,
    // 战斗辅助：单体目标生命值归零 (Target Sentinel)
    pub(crate) sentinel_polling_enabled: bool,
    pub(crate) sentinel_config: TargetSentinelConfig,
    pub(crate) sentinel_ptr_text: String,
    pub(crate) sentinel_health_off_text: String,
    pub(crate) sentinel_max_health_off_text: String,
    pub(crate) sentinel_player_ptr_text: String,
    pub(crate) target_snapshot: Option<TargetEntitySnapshot>,
    pub(crate) sentinel_status: String,
    pub(crate) auto_kill_target: bool,
    // 进程时间倍率控制 (SpeedHack)
    pub(crate) speedhack_speed: f64,
    pub(crate) speedhack_status: String,
    pub(crate) speedhack_active: bool,
    pub(crate) speedhack_worker: SpeedhackWorker,
    pub(crate) speedhack_sessions: HashMap<u32, u64>,
    pub(crate) speedhack_injected_pid: Option<u32>,
    // 缓存进程读写句柄与轮询节流计时器
    pub(crate) cached_read_handle: Option<(u32, OwnedHandle)>,
    pub(crate) cached_write_handle: Option<(u32, OwnedHandle)>,
    pub(crate) last_coord_poll: Instant,
    pub(crate) last_watch_poll: Instant,
    pub(crate) last_live_candidate_poll: Instant,
    // 指令挂钩管理 (AOB Code Cave Hooks)
    pub(crate) cave_hooks: Vec<ActiveHookItem>,
    pub(crate) next_hook_id: u64,
    // 邻域结构观察器
    pub(crate) companion_results: Vec<CompanionCandidate>,
    pub(crate) companion_anchor_desc: String,
    pub(crate) companion_status: String,
    // 向导子页与三步差分视图状态：0=已知数值采集, 1=未知数值快捷键采集, 2=角色坐标与瞬移
    pub(crate) wizard_submode: usize,
    pub(crate) diff_target_type: DifferentialTargetType,
    pub(crate) diff_view: DiffRadarUiSnapshot,
    // 空间坐标采集（支持 3×f32 / UE5 3×f64 / 2×f32）
    pub(crate) coord_precision: CoordPrecision,
    pub(crate) coord_active_precision: CoordPrecision,
    pub(crate) coord_candidates: Vec<CoordinateCandidate>,
    pub(crate) coord_active_address: Option<u64>,
    pub(crate) coord_current_val: Option<Coordinate3D>,
    pub(crate) coord_current_raw_f64: Option<[f64; 3]>,
    pub(crate) coord_status: String,
    pub(crate) coord_step: usize,
    pub(crate) coord_can_undo: bool,
    pub(crate) coord_up_is_y: bool,
    pub(crate) saved_waypoints: Vec<Waypoint>,
    pub(crate) waypoint_name_input: String,
    pub(crate) rebind_status: String,
    // 独立于采集线程的后台指针/AOB任务状态
    pub(crate) bg_task_busy: Arc<AtomicBool>,
    pub(crate) bg_task_cancel: Arc<AtomicBool>,
    pub(crate) bg_task_label: String,
    pub(crate) bg_task_rx: Option<mpsc::Receiver<BgTaskResult>>,
    pub(crate) pending_anchor_ids: VecDeque<u64>,
    pub(crate) write_backups: WriteBackupStack,
    pub(crate) guardian_configured: bool,
    pub(crate) last_expert_live_poll: Instant,
    #[cfg(test)]
    pub(crate) last_expert_scroll_metrics: Option<(egui::Vec2, egui::Vec2, egui::Rect)>,
}

impl TrainerApp {
    fn new() -> Self {
        let capture_profile = if cfg!(test) {
            CaptureHotkeyProfile::default()
        } else {
            CaptureHotkeyProfile::load_from_file(HOTKEY_PROFILE_PATH).unwrap_or_default()
        };
        let expert_backend = Arc::new(NativeBackend::new());
        let expert_scan_busy = Arc::new(AtomicBool::new(false));
        let speedhack_worker = SpeedhackWorker::spawn();
        let runtime_daemon = BackgroundRuntime::spawn(
            speedhack_worker.speed_requester(),
            Arc::clone(&expert_backend),
            Arc::clone(&expert_scan_busy),
            capture_profile.audio_feedback,
            capture_profile.topmost_overlay,
        );
        let mut app = Self {
            processes: Vec::new(),
            visible_windows: HashMap::new(),
            only_windowed_processes: true,
            process_filter: String::new(),
            selected_pid: None,
            details: None,
            status: String::from("未刷新进程列表"),
            sidebar_open: true,
            bottom_dock_open: true,
            bottom_dock_tab: 0,
            module_filter: String::new(),
            show_manual_add_bar: false,
            manual_watch_addr: String::new(),
            manual_watch_desc: String::new(),
            manual_watch_type: ValueType::Int32,
            ui_mode: 0,
            expert_tab: 0,
            capture_profile,
            show_hotkey_customizer: false,
            recording_capture_hotkey: None,
            wizard_preset: AttributePreset::HealthOrMana,
            wizard_type_group: 0,
            wizard_manual_types: vec![ValueType::Int32, ValueType::Float32, ValueType::Float64],
            wizard_encoding_kind: 0,
            wizard_unknown_scene: 0,
            show_advanced_step_filters: false,
            wizard_range_min_input: String::from("50"),
            wizard_range_max_input: String::from("150"),
            wizard_delta_input: String::from("1"),
            action_exact_input: String::from("100"),
            action_view: ActionScanUiSnapshot {
                status: String::from(
                    "就绪：输入当前界面数字并点击“1. 首次扫描”（或在游戏内按首采快捷键），随后改变数值继续收敛",
                ),
                ..Default::default()
            },
            bisection_session: None,
            selected_module_name: String::new(),
            offset_input: String::from("0x0"),
            resolved_address_text: String::new(),
            pointer_rva_input: String::from("0x1000"),
            pointer_offsets_input: String::from("0xB8, 0x10, 0x18"),
            pointer_path_preview: String::new(),
            codec_storage: StorageType::I32,
            codec_rule_type: 1,
            codec_xor_mask_text: String::from("0x5A5AA5A5"),
            codec_linear_scale_text: String::from("100.0"),
            codec_linear_offset_text: String::from("0.0"),
            codec_display_input: String::from("123456"),
            codec_encoded_result_text: String::new(),
            expert_backend,
            expert_scan_mode: ScanMode::Exact,
            expert_apply_codec: false,
            expert_mapped_memory: false,
            expert_scan_busy,
            expert_scan_rx: None,
            expert_scan_page: 0,
            expert_total_results: 0,
            scan_value_input: String::from("100"),
            scan_value2_input: String::from("200"),
            scan_value_type: ValueType::Int32,
            scan_filter: NextScanFilter::Exact,
            scan_results: Vec::new(),
            scan_summary_text: String::from("就绪：等待发起首次扫描"),
            watch_entries: Vec::new(),
            next_watch_id: 1,
            runtime_daemon,
            freeze_daemon_status: String::from("待命中：无活跃锁定项"),
            last_freeze_sig: None,
            hotkey_status: String::from("[后台热键守护运行中] 监听全局快捷键 (窗口最小化亦生效)"),
            last_hotkey_sig: None,
            last_daemon_target_pid: None,
            last_daemon_guardian_sig: None,
            last_daemon_sentinel_sig: None,
            last_daemon_patches_sig: None,
            last_daemon_speed_active: None,
            expert_ptr_subtab: 0,
            ptr_scan_target_input: String::new(),
            ptr_scan_max_depth: 3,
            ptr_scan_max_offset: 0x1000,
            ptr_scan_max_results: 5000,
            ptr_scan_file_input: String::from("./tables/pointer_session.utp"),
            ptr_scan_session: None,
            ptr_scan_status: String::from(
                "就绪：填入搜到的动态地址执行“1. 首次指针扫描”，保存 .utp 后重启游戏定位新地址再“2. 重启后交叉过滤”",
            ),
            aob_pattern_input: String::from("48 89 5C 24 ?? 57 48 83 EC"),
            aob_matches: Vec::new(),
            aob_status: String::from("就绪：输入带 ?? 通配符的十六进制特征码进行扫描"),
            aob_patches: Vec::new(),
            table_project_name: String::from("我的游戏修改工程"),
            table_file_path_input: String::from("./tables/my_trainer.utt"),
            saved_tables: Vec::new(),
            selected_table_idx: None,
            table_status_message: String::from(
                "就绪：可从下方将当前修改项固化进工程，或导入已有工程",
            ),
            guardian_enabled: false,
            guardian_cur_target_text: format_address_target(
                &GuardianConfig::default().current_health_target,
            ),
            guardian_max_target_text: String::new(),
            guardian_config: GuardianConfig::default(),
            guardian_status: String::from("待命中：未开启血量自动回填守护"),
            sentinel_polling_enabled: false,
            sentinel_ptr_text: format_address_target(&AddressTarget::Dynamic(
                TargetSentinelConfig::default().target_pointer_path,
            )),
            sentinel_health_off_text: format!(
                "0x{:X}",
                TargetSentinelConfig::default().health_offset
            ),
            sentinel_max_health_off_text: String::from("0x1C"),
            sentinel_player_ptr_text: String::new(),
            sentinel_config: TargetSentinelConfig::default(),
            target_snapshot: None,
            sentinel_status: String::from("待命中：启用追踪或点击“手动探测目标”"),
            auto_kill_target: false,
            speedhack_speed: 1.0,
            speedhack_status: String::from("未连接目标进程"),
            speedhack_active: false,
            speedhack_worker,
            speedhack_sessions: HashMap::new(),
            speedhack_injected_pid: None,
            cached_read_handle: None,
            cached_write_handle: None,
            last_coord_poll: Instant::now(),
            last_watch_poll: Instant::now() - Duration::from_secs(1),
            last_live_candidate_poll: Instant::now(),
            cave_hooks: Vec::new(),
            next_hook_id: 1,
            companion_results: Vec::new(),
            companion_anchor_desc: String::new(),
            companion_status: String::from("就绪：点击任意候选或监视项的“邻域”观察周边结构体字段"),
            wizard_submode: 0, // 默认首屏进入“1. 已知数值采集”
            diff_target_type: DifferentialTargetType::CooldownTimer,
            diff_view: DiffRadarUiSnapshot {
                status: String::from(
                    "就绪：保持常态按首采键拍下基准，触发变化后采第 2 步，恢复常态后采第 3 步",
                ),
                ..Default::default()
            },
            coord_precision: CoordPrecision::Auto3D,
            coord_active_precision: CoordPrecision::Float32x3,
            coord_candidates: Vec::new(),
            coord_active_address: None,
            coord_current_val: None,
            coord_current_raw_f64: None,
            coord_status: String::from(
                "就绪：让角色原地站立不动，点击“1. 采样静止基准”（或按首采快捷键）开始采集空间坐标",
            ),
            coord_step: 0,
            coord_can_undo: false,
            coord_up_is_y: false,
            saved_waypoints: Vec::new(),
            waypoint_name_input: String::from("自定义传送点1"),
            rebind_status: String::new(),
            bg_task_busy: Arc::new(AtomicBool::new(false)),
            bg_task_cancel: Arc::new(AtomicBool::new(false)),
            bg_task_label: String::new(),
            bg_task_rx: None,
            pending_anchor_ids: VecDeque::new(),
            write_backups: WriteBackupStack::default(),
            guardian_configured: false,
            last_expert_live_poll: Instant::now(),
            #[cfg(test)]
            last_expert_scroll_metrics: None,
        };
        app.refresh_processes();
        app.update_codec_preview();
        app.update_pointer_path_preview();
        app.sync_hotkey_bindings();
        app.sync_runtime_daemon();
        app
    }

    #[inline]
    pub(crate) fn attached_pid(&self) -> Option<u32> {
        self.details.as_ref().map(|d| d.identity.pid)
    }

    fn refresh_processes(&mut self) {
        self.visible_windows = ProcessManager::enumerate_visible_windows();
        match ProcessManager::enumerate() {
            Ok(processes) => {
                self.processes = processes;
                self.status = format!(
                    "已枚举 {} 个进程（其中 {} 个带可见窗口）",
                    self.processes.len(),
                    self.visible_windows.len()
                );
                if self
                    .selected_pid
                    .is_some_and(|pid| !self.processes.iter().any(|p| p.pid == pid))
                {
                    self.selected_pid = None;
                }
                if self
                    .attached_pid()
                    .is_some_and(|pid| !self.processes.iter().any(|p| p.pid == pid))
                {
                    self.runtime_daemon.resume_target_if_paused();
                    self.details = None;
                }
            }
            Err(error) => self.status = format!("枚举失败：{error}"),
        }
    }

    #[cfg(test)]
    fn filter_processes(processes: &[ProcessSummary], filter: &str) -> Vec<(u32, String)> {
        let trimmed = filter.trim().to_lowercase();
        if trimmed.is_empty() {
            processes.iter().map(|p| (p.pid, p.name.clone())).collect()
        } else {
            processes
                .iter()
                .filter(|p| {
                    p.name.to_lowercase().contains(&trimmed) || p.pid.to_string().contains(&trimmed)
                })
                .map(|p| (p.pid, p.name.clone()))
                .collect()
        }
    }

    pub(crate) fn filtered_sidebar_processes(&self) -> Vec<(u32, String)> {
        let trimmed = self.process_filter.trim().to_lowercase();
        let attached = self.attached_pid();
        let mut out = Vec::new();
        for p in &self.processes {
            let win_title = self.visible_windows.get(&p.pid);
            let is_helper = p.name.to_ascii_lowercase().contains("helper-target");
            let is_attached = attached == Some(p.pid);

            if self.only_windowed_processes
                && !self.visible_windows.is_empty()
                && win_title.is_none()
                && !is_helper
                && !is_attached
            {
                continue;
            }

            let display = if let Some(title) = win_title {
                let short_title: String = title.chars().take(28).collect();
                format!("{} - {}", p.name, short_title)
            } else {
                p.name.clone()
            };

            if !trimmed.is_empty() {
                let matched = p.name.to_lowercase().contains(&trimmed)
                    || p.pid.to_string().contains(&trimmed)
                    || win_title.is_some_and(|t| t.to_lowercase().contains(&trimmed));
                if !matched {
                    continue;
                }
            }

            out.push((p.pid, display));
        }
        out
    }

    fn connect_selected(&mut self) {
        let Some(pid) = self.selected_pid else {
            self.status = String::from("请先选择目标进程");
            return;
        };
        match ProcessManager::inspect(pid) {
            Ok(details) => {
                self.abort_bisection_trial();
                self.runtime_daemon.cancel_capture();
                self.bg_task_cancel.store(true, Ordering::Release);
                self.pending_anchor_ids.clear();
                self.write_backups.clear();
                self.cached_read_handle = None;
                self.cached_write_handle = None;
                self.last_freeze_sig = None;
                self.last_hotkey_sig = None;
                self.last_daemon_target_pid = None;
                self.scan_results.clear();
                self.expert_total_results = 0;
                self.expert_scan_page = 0;
                self.action_view = ActionScanUiSnapshot {
                    status: String::from(
                        "已连接新进程：输入当前数字或切入游戏按首采快捷键开始采集",
                    ),
                    ..Default::default()
                };
                self.coord_candidates.clear();
                self.coord_active_address = None;
                self.coord_current_val = None;
                self.coord_current_raw_f64 = None;
                self.coord_step = 0;
                let _ = self.expert_backend.attach(details.identity.clone());
                if self.speedhack_injected_pid != Some(details.identity.pid) {
                    self.speedhack_active = false;
                    self.speedhack_injected_pid = None;
                    self.speedhack_status = String::from("未启动时间倍率拦截");
                }
                let detected_engine = EngineDetector::detect_with_exe_path(
                    &details.modules,
                    Some(&details.identity.exe_path),
                );
                self.coord_up_is_y = detected_engine.default_up_is_y();
                self.coord_precision = CoordPrecision::Auto3D;
                if self.wizard_type_group == 0 {
                    self.wizard_manual_types = detected_engine.recommended_scan_types().to_vec();
                }
                let arch_str = match details.identity.architecture {
                    Architecture::X64 => "x64",
                    Architecture::X86 => "x86 (WOW64)",
                    Architecture::Arm64 => "ARM64",
                    Architecture::Unknown => "未知",
                };
                self.status = format!(
                    "已连接 PID {} [{}] | 引擎: {}",
                    details.identity.pid,
                    arch_str,
                    detected_engine.display_name()
                );
                if let Some(first_mod) = details.modules.first() {
                    self.selected_module_name = first_mod.name.clone();
                }
                self.details = Some(details);
                self.resolve_current_offset();
                self.update_pointer_path_preview();

                let rebound = self.rebind_dynamic_watches();
                if rebound > 0 {
                    self.rebind_status =
                        format!("[已自动恢复] 重新锚定 {} 个动态基址指针项", rebound);
                } else {
                    self.rebind_status.clear();
                }
                self.sync_runtime_daemon();
            }
            Err(error) => {
                self.status = format!("连接失败：{error}");
            }
        }
    }

    fn begin_bg_task(
        &mut self,
        label: impl Into<String>,
    ) -> Option<(mpsc::Sender<BgTaskResult>, Arc<AtomicBool>, Arc<AtomicBool>)> {
        if self.bg_task_busy.load(Ordering::Acquire) {
            return None;
        }
        self.bg_task_cancel.store(false, Ordering::Release);
        self.bg_task_busy.store(true, Ordering::Release);
        self.bg_task_label = label.into();
        let (tx, rx) = mpsc::channel();
        self.bg_task_rx = Some(rx);
        Some((
            tx,
            Arc::clone(&self.bg_task_busy),
            Arc::clone(&self.bg_task_cancel),
        ))
    }

    pub(crate) fn cancel_bg_task(&mut self) {
        self.bg_task_cancel.store(true, Ordering::Release);
        self.pending_anchor_ids.clear();
        self.status = String::from("正在中止当前后台扫描任务...");
    }

    /// 遍历所有动态长效基址项，在新进程空间中重新解引用并回读真实内存值。
    fn rebind_dynamic_watches(&mut self) -> usize {
        let Some(details) = &self.details else {
            return 0;
        };
        let Ok(handle) = OwnedHandle::open_memory(details.identity.pid, false) else {
            return 0;
        };

        let mut count = 0;
        for entry in &mut self.watch_entries {
            if let AddressTarget::Dynamic(path) = &entry.target {
                let mut read_fn = |addr: u64, width: TargetPointerWidth| {
                    handle
                        .read_pointer(addr, width)
                        .map_err(|e| CoreError::PointerResolutionFailed(e.to_string()))
                };

                if let Ok(resolved) =
                    path.resolve(&details.modules, details.pointer_width, &mut read_fn)
                {
                    entry.current_value = read_formatted_value(
                        &handle,
                        resolved,
                        entry.value_type,
                        entry.codec.as_ref(),
                    )
                    .or_else(|| Some(String::from("<不可读>")));
                    count += 1;
                }
            }
        }

        if count > 0 {
            self.sync_freeze_daemon();
        }

        count
    }

    fn pump_anchor_queue(&mut self) {
        while let Some(entry_id) = self.pending_anchor_ids.pop_front() {
            if self
                .watch_entries
                .iter()
                .any(|w| w.id == entry_id && matches!(w.target, AddressTarget::Absolute(_)))
            {
                self.anchor_entry_to_pointer_path(entry_id);
                break;
            }
        }
    }

    /// 对指定锁定项在后台线程执行指针链逆向扫描，将其由临时绝对地址转换为模块基址指针链。
    fn anchor_entry_to_pointer_path(&mut self, entry_id: u64) {
        let Some(details) = self.details.clone() else {
            self.status = String::from("错误：未连接目标游戏进程");
            return;
        };

        let target_address = {
            let Some(entry) = self.watch_entries.iter().find(|w| w.id == entry_id) else {
                return;
            };
            match &entry.target {
                AddressTarget::Absolute(addr) => *addr,
                AddressTarget::Dynamic(path) => {
                    self.status = format!("该项已经是动态指针链（{}），支持动态重解析", path);
                    return;
                }
            }
        };

        let Some((tx, busy, cancel)) = self.begin_bg_task(format!("指针扫描 #{entry_id}..."))
        else {
            if !self.pending_anchor_ids.contains(&entry_id) {
                self.pending_anchor_ids.push_back(entry_id);
            }
            self.status = format!("已有后台任务运行中，条目 #{entry_id} 已加入指针扫描队列");
            return;
        };

        let config = PointerScanConfig {
            max_depth: 3,
            max_offset: 0x1000,
            max_results: 2000,
            allowed_modules: None,
            pointer_alignment: details.pointer_width.byte_width(),
            budget: Default::default(),
        };
        let pid = details.identity.pid;
        let process_name = std::path::Path::new(&details.identity.exe_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("game.exe")
            .to_string();
        let modules = details.modules;
        let pw = details.pointer_width;
        self.ptr_scan_target_input = format!("0x{target_address:X}");
        self.status =
            format!("正在后台为条目 #{entry_id} (0x{target_address:X}) 解析模块基址指针链...");

        std::thread::Builder::new()
            .name("UniversalTrainer-PointerScan".into())
            .spawn(move || {
                let paths = PointerScanner::scan_live(
                    pid,
                    target_address,
                    &modules,
                    pw,
                    &config,
                    Some(&cancel),
                    |_| {},
                )
                .map_err(|e| e.to_string());
                busy.store(false, Ordering::Release);
                let _ = tx.send(BgTaskResult::AnchorEntry {
                    entry_id,
                    target_address,
                    process_name,
                    pointer_width: pw,
                    paths,
                });
            })
            .ok();
    }

    // ==========================================
    // 双会话多级指针扫描（.utp 落盘与跨重启过滤）
    // ==========================================
    fn start_pointer_session_scan(&mut self) {
        let Some(details) = self.details.clone() else {
            self.ptr_scan_status = String::from("错误：请先连接目标进程");
            return;
        };
        let target_address = match parse_hex_or_dec_u64(&self.ptr_scan_target_input) {
            Ok(addr) if addr != 0 => addr,
            Ok(_) => {
                self.ptr_scan_status = String::from("目标地址不能为 0");
                return;
            }
            Err(e) => {
                self.ptr_scan_status = format!("目标地址格式无效: {e}");
                return;
            }
        };
        let Some((tx, busy, cancel)) = self.begin_bg_task("双会话首次指针扫描...") else {
            self.ptr_scan_status = String::from("已有后台扫描任务正在执行，请等待或点击取消");
            return;
        };

        let max_depth = self.ptr_scan_max_depth.clamp(1, 5);
        let max_offset = self.ptr_scan_max_offset.max(0x100);
        let max_results = self.ptr_scan_max_results.clamp(100, 50_000);
        let config = PointerScanConfig {
            max_depth,
            max_offset,
            max_results,
            allowed_modules: None,
            pointer_alignment: details.pointer_width.byte_width(),
            budget: Default::default(),
        };
        let pid = details.identity.pid;
        let process_name = std::path::Path::new(&details.identity.exe_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("game.exe")
            .to_string();
        let modules = details.modules;
        let pw = details.pointer_width;
        self.ptr_scan_status = format!(
            "正在后台扫描指向 0x{target_address:X} 的模块根指针链（深度 <= {max_depth}，偏移 <= 0x{max_offset:X}）..."
        );

        std::thread::Builder::new()
            .name("UniversalTrainer-PtrSessionScan".into())
            .spawn(move || {
                let session = PointerScanner::scan_live(
                    pid,
                    target_address,
                    &modules,
                    pw,
                    &config,
                    Some(&cancel),
                    |_| {},
                )
                .map(|paths| {
                    PointerScanSession::new(
                        process_name,
                        pw,
                        target_address,
                        max_depth,
                        max_offset,
                        paths,
                    )
                })
                .map_err(|e| e.to_string());
                busy.store(false, Ordering::Release);
                let _ = tx.send(BgTaskResult::PtrSessionScan { session });
            })
            .ok();
    }

    fn rescan_pointer_session(&mut self) {
        let Some(details) = self.details.clone() else {
            self.ptr_scan_status = String::from("错误：请先连接重启后的目标进程");
            return;
        };
        let Some(session) = self.ptr_scan_session.clone() else {
            self.ptr_scan_status = String::from("当前无指针扫描会话，请先执行首次扫描或载入 .utp");
            return;
        };
        if session.paths.is_empty() {
            self.ptr_scan_status = String::from("当前会话候选列表为空，无法继续交叉过滤");
            return;
        }
        let target_address = match parse_hex_or_dec_u64(&self.ptr_scan_target_input) {
            Ok(addr) if addr != 0 => addr,
            Ok(_) => {
                self.ptr_scan_status = String::from("新目标地址不能为 0");
                return;
            }
            Err(e) => {
                self.ptr_scan_status = format!("新目标地址格式无效: {e}");
                return;
            }
        };
        let Some((tx, busy, cancel)) = self.begin_bg_task("指针重启后交叉过滤...") else {
            self.ptr_scan_status = String::from("已有后台扫描任务正在执行，请等待或点击取消");
            return;
        };

        let pid = details.identity.pid;
        let modules = details.modules;
        let pw = details.pointer_width;
        let paths = session.paths;
        self.ptr_scan_status = format!(
            "正在新进程 PID {pid} 中对 {} 条候选路径交叉验证目标 0x{target_address:X}...",
            paths.len()
        );

        std::thread::Builder::new()
            .name("UniversalTrainer-PtrSessionRescan".into())
            .spawn(move || {
                let survived = PointerScanner::rescan_live(
                    pid,
                    target_address,
                    &modules,
                    pw,
                    &paths,
                    Some(&cancel),
                )
                .map_err(|e| e.to_string());
                busy.store(false, Ordering::Release);
                let _ = tx.send(BgTaskResult::PtrSessionRescan {
                    target_address,
                    paths: survived,
                });
            })
            .ok();
    }

    fn save_pointer_session(&mut self) {
        let Some(session) = &self.ptr_scan_session else {
            self.ptr_scan_status = String::from("当前没有可保存的指针扫描会话");
            return;
        };
        let path = self.ptr_scan_file_input.trim();
        if path.is_empty() {
            self.ptr_scan_status = String::from("保存路径不能为空");
            return;
        }
        match session.save_to_file(path) {
            Ok(()) => {
                self.ptr_scan_status = format!(
                    "[已保存 .utp] 已将 {} 条候选路径（第 {} 轮）保存至 {path}；现在可重启游戏，重新搜索地址后载入此文件并点击交叉过滤。",
                    session.paths.len(),
                    session.scan_rounds
                );
            }
            Err(e) => {
                self.ptr_scan_status = format!("保存 .utp 失败: {e}");
            }
        }
    }

    fn load_pointer_session(&mut self) {
        let path = self.ptr_scan_file_input.trim();
        if path.is_empty() {
            self.ptr_scan_status = String::from("载入路径不能为空");
            return;
        }
        match PointerScanSession::load_from_file(path) {
            Ok(session) => {
                let count = session.paths.len();
                let rounds = session.scan_rounds;
                let proc_name = session.target_process_name.clone();
                self.ptr_scan_session = Some(session);
                self.ptr_scan_status = format!(
                    "[已载入 .utp] 来自 {proc_name}，第 {rounds} 轮，共 {count} 条候选路径。请填入重启后的新目标地址并点击“2. 重启后交叉过滤”。"
                );
            }
            Err(e) => {
                self.ptr_scan_status = format!("载入 .utp 失败: {e}");
            }
        }
    }

    fn clear_pointer_session(&mut self) {
        self.ptr_scan_session = None;
        self.ptr_scan_status = String::from("已清空当前指针扫描会话");
    }

    /// 立即将发现的内存地址加入常驻锁定表（回读真实数值），并在后台异步升级为模块基址指针链。
    fn anchor_address_and_add_watch(
        &mut self,
        address: u64,
        description: String,
        value_type: ValueType,
        boost_value: Option<String>,
    ) {
        if self.details.is_none() {
            self.status = String::from("错误：未连接目标游戏进程");
            return;
        }

        let target = AddressTarget::Absolute(address);
        let initial_value = self.read_target_display_value(&target, value_type, None);
        let hotkey = self.next_available_numpad();
        let entry_id = self.next_watch_id;
        let entry = WatchEntry {
            id: entry_id,
            description,
            target,
            value_type,
            codec: None,
            current_value: initial_value.or_else(|| Some(String::from("<不可读>"))),
            frozen: boost_value.is_some(),
            freeze_value: boost_value,
            hotkey,
        };
        self.next_watch_id += 1;
        self.watch_entries.push(entry);
        self.bottom_dock_open = true;
        self.bottom_dock_tab = 0;
        self.sync_freeze_daemon();
        self.anchor_entry_to_pointer_path(entry_id);
    }

    // ==========================================
    // 空间物理坐标 (3×f32 / UE5 3×f64 / 2×f32) 后台采集与瞬移方法
    // ==========================================
    fn coord_baseline(&mut self) {
        if self.details.is_none() {
            self.coord_status = String::from("错误：请先连接目标游戏进程");
            return;
        }
        self.sync_runtime_daemon();
        self.coord_status = String::from("正在后台采集坐标静止基准...");
        self.runtime_daemon
            .request_capture(CaptureJob::CoordBaseline);
    }

    fn coord_active_analyze(&mut self) {
        if self.details.is_none() {
            self.coord_status = String::from("错误：请先连接目标游戏进程");
            return;
        }
        self.sync_runtime_daemon();
        self.coord_status = String::from("正在后台流式比对坐标位移...");
        self.runtime_daemon.request_capture(CaptureJob::CoordActive);
    }

    fn coord_refine(&mut self, expect_moved: bool) {
        if self.details.is_none() {
            self.coord_status = String::from("错误：请先连接目标游戏进程");
            return;
        }
        self.sync_runtime_daemon();
        self.runtime_daemon
            .request_capture(CaptureJob::CoordRefine { expect_moved });
    }

    fn coord_undo(&mut self) {
        self.runtime_daemon.request_capture(CaptureJob::CoordUndo);
    }

    fn reset_coord_capture(&mut self) {
        self.coord_candidates.clear();
        self.coord_active_address = None;
        self.coord_current_val = None;
        self.coord_current_raw_f64 = None;
        self.coord_step = 0;
        self.coord_can_undo = false;
        self.sync_runtime_daemon();
        self.runtime_daemon.request_capture(CaptureJob::CoordReset);
    }

    fn select_coord_candidate(&mut self, idx: usize) {
        if let Some(cand) = self.coord_candidates.get(idx) {
            self.coord_active_address = Some(cand.address);
            self.coord_active_precision = cand.precision;
            self.coord_current_val = Some(cand.active_coord);
            self.coord_current_raw_f64 = Some(cand.active_raw_f64);
            self.coord_status = format!(
                "已切换当前激活坐标为候选 #{} [{}] @ 0x{:016X} (位移 {:.1})",
                idx + 1,
                cand.precision.short_tag(),
                cand.address,
                cand.displacement
            );
        }
    }

    fn ensure_read_handle_slot(
        slot: &mut Option<(u32, OwnedHandle)>,
        pid: u32,
    ) -> Option<&OwnedHandle> {
        let valid = slot
            .as_ref()
            .is_some_and(|(p, h)| *p == pid && h.is_active().unwrap_or(false));
        if !valid {
            *slot = OwnedHandle::open_memory(pid, false).ok().map(|h| (pid, h));
        }
        slot.as_ref().map(|(_, h)| h)
    }

    fn ensure_write_handle_slot(
        slot: &mut Option<(u32, OwnedHandle)>,
        pid: u32,
    ) -> Option<&OwnedHandle> {
        let valid = slot
            .as_ref()
            .is_some_and(|(p, h)| *p == pid && h.is_active().unwrap_or(false));
        if !valid {
            *slot = OwnedHandle::open_memory(pid, true).ok().map(|h| (pid, h));
        }
        slot.as_ref().map(|(_, h)| h)
    }

    fn poll_coordinates(&mut self) {
        if self.coord_active_address.is_none()
            || self.last_coord_poll.elapsed() < Duration::from_millis(100)
        {
            return;
        }
        let Some(pid) = self.attached_pid() else {
            return;
        };
        let Some(addr) = self.coord_active_address else {
            return;
        };
        let prec = self.coord_active_precision;
        self.last_coord_poll = Instant::now();
        if let Some(handle) = Self::ensure_read_handle_slot(&mut self.cached_read_handle, pid)
            && let Ok(raw_f64) = read_coordinate_f64(handle, addr, prec)
        {
            self.coord_current_raw_f64 = Some(raw_f64);
            self.coord_current_val = Some(Coordinate3D::from_f64_lossy(raw_f64));
        }
    }

    fn teleport_player_to(&mut self, target: Coordinate3D) {
        self.teleport_player_to_f64(target.to_f64_array());
    }

    fn teleport_player_to_f64(&mut self, raw_f64: [f64; 3]) {
        let Some(pid) = self.attached_pid() else {
            self.coord_status = String::from("错误：请先连接目标游戏进程");
            return;
        };
        let Some(addr) = self.coord_active_address else {
            self.coord_status = String::from("错误：尚未定位到角色底层坐标地址");
            return;
        };
        let prec = self.coord_active_precision;

        if let Ok(handle) = OwnedHandle::open_memory(pid, true) {
            if let Ok(orig) = handle.read_memory(addr, prec.byte_size()) {
                self.write_backups.push(WriteBackupRecord {
                    pid,
                    address: addr,
                    original_bytes: orig,
                    label: format!("坐标瞬移 0x{addr:X}"),
                });
            }
            match write_coordinate_f64(&handle, addr, raw_f64, prec) {
                Ok(()) => {
                    self.coord_current_raw_f64 = Some(raw_f64);
                    self.coord_current_val = Some(Coordinate3D::from_f64_lossy(raw_f64));
                    self.coord_status = format!(
                        "[瞬移完成] 已写入 ({:.2}, {:.2}, {:.2}) [{}]",
                        raw_f64[0],
                        raw_f64[1],
                        raw_f64[2],
                        prec.short_tag()
                    );
                }
                Err(e) => {
                    self.coord_status = format!("瞬移写入失败: {e}");
                }
            }
        }
    }

    fn resolve_current_offset(&mut self) {
        let Some(details) = &self.details else {
            self.resolved_address_text.clear();
            return;
        };

        let trimmed = self.offset_input.trim();
        let offset = if let Some(stripped) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            i64::from_str_radix(stripped, 16)
        } else {
            trimmed.parse::<i64>()
        };

        let offset = match offset {
            Ok(val) => val,
            Err(_) => {
                self.resolved_address_text =
                    String::from("偏移量输入无效（支持十进制或 0x 前缀十六进制）");
                return;
            }
        };

        let resolver = ModuleOffset::new(&self.selected_module_name, offset);
        match resolver.resolve(&details.modules) {
            Ok(addr) => {
                self.resolved_address_text = format!("0x{:016X}", addr);
            }
            Err(err) => {
                self.resolved_address_text = format!("解析失败: {err}");
            }
        }
    }

    fn next_available_numpad(&self) -> Option<Hotkey> {
        for digit in 1..=9 {
            // NumPad 3 预留给单体目标清零，同时避开当前采集方案已占用的小键盘按键
            if digit == 3 {
                continue;
            }
            if let Some(candidate) = Hotkey::numpad(digit)
                && !self
                    .watch_entries
                    .iter()
                    .any(|w| w.hotkey == Some(candidate))
                && !self.capture_profile.uses_hotkey(candidate)
            {
                return Some(candidate);
            }
        }
        None
    }

    pub(crate) fn add_watch_entry(
        &mut self,
        target: AddressTarget,
        description: String,
        value_type: ValueType,
    ) {
        let hotkey = self.next_available_numpad();
        let initial_value = self.read_target_display_value(&target, value_type, None);
        let default_freeze = initial_value.clone();
        let entry = WatchEntry {
            id: self.next_watch_id,
            description,
            target,
            value_type,
            codec: None,
            current_value: initial_value.or_else(|| Some(String::from("<不可读>"))),
            frozen: false,
            freeze_value: default_freeze,
            hotkey,
        };
        self.next_watch_id += 1;
        self.watch_entries.push(entry);
    }

    pub(crate) fn add_expert_scan_result_to_watch(
        &mut self,
        addr: u64,
        description: String,
        value_type: ValueType,
    ) {
        let codec = self.parse_active_codec_from_ui().ok().flatten();
        let target = AddressTarget::Absolute(addr);
        let hotkey = self.next_available_numpad();
        let initial_value = self.read_target_display_value(&target, value_type, codec.as_ref());
        let default_freeze = initial_value.clone();
        let entry = WatchEntry {
            id: self.next_watch_id,
            description,
            target,
            value_type,
            codec,
            current_value: initial_value.or_else(|| Some(String::from("<不可读>"))),
            frozen: false,
            freeze_value: default_freeze,
            hotkey,
        };
        self.next_watch_id += 1;
        self.watch_entries.push(entry);
    }

    pub(crate) fn bind_guardian_from_target(
        &mut self,
        target: AddressTarget,
        vt: ValueType,
        cur_val: Option<String>,
        desc: &str,
    ) {
        self.guardian_config.current_health_target = target.clone();
        self.guardian_config.health_type = vt;
        if let Some(val_str) = cur_val
            .as_deref()
            .map(str::trim)
            .filter(|s| s.parse::<f64>().is_ok_and(|v| v.is_finite() && v > 0.0))
        {
            self.guardian_config.fallback_health_value = val_str.to_string();
        }
        self.guardian_cur_target_text = format_address_target(&target);
        self.guardian_configured = true;
        self.guardian_status = format!(
            "已绑定生命守护目标: {desc}（基准回填值: {}，勾选上方开关或按 F2 即可启用）",
            self.guardian_config.fallback_health_value
        );
        self.status = format!("生命守护已绑定目标: {desc}");
    }

    fn read_target_display_value(
        &mut self,
        target: &AddressTarget,
        value_type: ValueType,
        codec: Option<&ValueCodec>,
    ) -> Option<String> {
        let details = self.details.as_ref()?;
        let pid = details.identity.pid;
        let pw = details.pointer_width;
        let modules = details.modules.clone();
        let handle = Self::ensure_read_handle_slot(&mut self.cached_read_handle, pid)?;
        let addr = match target {
            AddressTarget::Absolute(a) => *a,
            AddressTarget::Dynamic(path) => {
                let mut read_fn = |a: u64, w: TargetPointerWidth| {
                    handle
                        .read_pointer(a, w)
                        .map_err(|e| CoreError::PointerResolutionFailed(e.to_string()))
                };
                path.resolve(&modules, pw, &mut read_fn).ok()?
            }
        };
        read_formatted_value(handle, addr, value_type, codec)
    }

    pub(crate) fn poll_watch_values(&mut self) {
        if self.watch_entries.is_empty()
            || self.last_watch_poll.elapsed() < Duration::from_millis(200)
        {
            return;
        }
        let Some(details) = self.details.as_ref() else {
            return;
        };
        let pid = details.identity.pid;
        let pw = details.pointer_width;
        let modules = details.modules.clone();
        self.last_watch_poll = Instant::now();

        let Some(handle) = Self::ensure_read_handle_slot(&mut self.cached_read_handle, pid) else {
            return;
        };

        for entry in &mut self.watch_entries {
            let resolved = match &entry.target {
                AddressTarget::Absolute(a) => Ok(*a),
                AddressTarget::Dynamic(path) => {
                    let mut read_fn = |a: u64, w: TargetPointerWidth| {
                        handle
                            .read_pointer(a, w)
                            .map_err(|e| CoreError::PointerResolutionFailed(e.to_string()))
                    };
                    path.resolve(&modules, pw, &mut read_fn)
                }
            };
            match resolved {
                Ok(addr) => {
                    entry.current_value =
                        read_formatted_value(handle, addr, entry.value_type, entry.codec.as_ref())
                            .or_else(|| Some(String::from("<不可读>")));
                }
                Err(_) => {
                    entry.current_value = Some(String::from("<未解析>"));
                }
            }
        }
    }

    pub(crate) fn write_watch_entry_once(&mut self, entry_id: u64) {
        let Some(details) = self.details.as_ref() else {
            self.status = String::from("未连接目标进程，无法写入内存");
            return;
        };
        let pid = details.identity.pid;
        let pw = details.pointer_width;
        let modules = details.modules.clone();

        let Some(entry_snapshot) = self
            .watch_entries
            .iter()
            .find(|w| w.id == entry_id)
            .cloned()
        else {
            return;
        };
        let Some(val_str) = entry_snapshot
            .freeze_value
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            self.status = format!("条目 #{entry_id} 目标值为空，请输入有效数值后再写入");
            return;
        };

        let encoded_bytes = if let Some(codec) = entry_snapshot
            .codec
            .as_ref()
            .filter(|c| c.rule != CodecRule::Identity)
        {
            let parsed_num = match codec.storage {
                StorageType::I8 | StorageType::I16 | StorageType::I32 | StorageType::I64 => {
                    val_str.parse::<i64>().map(NumericValue::Integer).ok()
                }
                StorageType::U8 | StorageType::U16 | StorageType::U32 | StorageType::U64 => {
                    val_str.parse::<u64>().map(NumericValue::Unsigned).ok()
                }
                StorageType::F32 | StorageType::F64 => val_str
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite())
                    .map(NumericValue::Float),
            };
            match parsed_num.and_then(|n| codec.encode(&n).ok()) {
                Some(b) => b,
                None => {
                    self.status = format!("条目 #{entry_id} 编码失败，请检查数值格式: {val_str}");
                    return;
                }
            }
        } else {
            let raw = match entry_snapshot.value_type {
                ValueType::Int8 => val_str.parse::<i8>().ok().map(|v| vec![v as u8]),
                ValueType::UInt8 => val_str.parse::<u8>().ok().map(|v| vec![v]),
                ValueType::Int16 => val_str
                    .parse::<i16>()
                    .ok()
                    .map(|v| v.to_le_bytes().to_vec()),
                ValueType::UInt16 => val_str
                    .parse::<u16>()
                    .ok()
                    .map(|v| v.to_le_bytes().to_vec()),
                ValueType::Int32 => val_str
                    .parse::<i32>()
                    .ok()
                    .map(|v| v.to_le_bytes().to_vec()),
                ValueType::Int64 => val_str
                    .parse::<i64>()
                    .ok()
                    .map(|v| v.to_le_bytes().to_vec()),
                ValueType::Float32 => val_str
                    .parse::<f32>()
                    .ok()
                    .filter(|v| v.is_finite())
                    .map(|v| v.to_le_bytes().to_vec()),
                ValueType::Float64 => val_str
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite())
                    .map(|v| v.to_le_bytes().to_vec()),
            };
            match raw {
                Some(b) => b,
                None => {
                    self.status = format!(
                        "条目 #{entry_id} 无效 {:?} 数值: {val_str}",
                        entry_snapshot.value_type
                    );
                    return;
                }
            }
        };

        let Some(handle) = Self::ensure_write_handle_slot(&mut self.cached_write_handle, pid)
        else {
            self.status = format!("无法以写入权限打开进程 PID {pid}");
            return;
        };

        let resolved_addr = match &entry_snapshot.target {
            AddressTarget::Absolute(a) => Ok(*a),
            AddressTarget::Dynamic(path) => {
                let mut read_fn = |a: u64, w: TargetPointerWidth| {
                    handle
                        .read_pointer(a, w)
                        .map_err(|e| CoreError::PointerResolutionFailed(e.to_string()))
                };
                path.resolve(&modules, pw, &mut read_fn)
            }
        };

        let addr = match resolved_addr {
            Ok(a) => a,
            Err(e) => {
                self.status = format!("条目 #{entry_id} 指针解析失败: {e}");
                return;
            }
        };

        match handle.write_memory(addr, &encoded_bytes) {
            Ok(()) => {
                let readback = read_formatted_value(
                    handle,
                    addr,
                    entry_snapshot.value_type,
                    entry_snapshot.codec.as_ref(),
                );
                if let Some(entry) = self.watch_entries.iter_mut().find(|w| w.id == entry_id) {
                    entry.current_value = readback.or_else(|| Some(val_str.to_string()));
                }
                self.status = format!(
                    "已写入条目 #{} ({}) @ 0x{:X} = {}",
                    entry_id, entry_snapshot.description, addr, val_str
                );
            }
            Err(e) => {
                self.status = format!("条目 #{entry_id} 写入失败: {e}");
            }
        }
    }

    pub(crate) fn add_manual_watch_from_ui(&mut self) {
        let target = match parse_address_target(&self.manual_watch_addr) {
            Ok(t) => t,
            Err(e) => {
                self.status = format!("手动添加失败: {e}");
                return;
            }
        };
        let desc = if self.manual_watch_desc.trim().is_empty() {
            format!("自定义 {}", format_address_target(&target))
        } else {
            self.manual_watch_desc.trim().to_string()
        };
        let vt = self.manual_watch_type;
        self.add_watch_entry(target, desc.clone(), vt);
        self.status = format!("已手动添加监视项: {desc}");
        self.manual_watch_addr.clear();
        self.manual_watch_desc.clear();
        self.bottom_dock_open = true;
        self.bottom_dock_tab = 0;
    }

    pub(crate) fn add_resolved_static_to_watch(&mut self) {
        let Some(details) = &self.details else {
            self.status = String::from("未连接目标进程");
            return;
        };
        let trimmed = self.offset_input.trim();
        let parsed = if let Some(stripped) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            i64::from_str_radix(stripped, 16)
        } else {
            trimmed.parse::<i64>()
        };
        let Ok(offset) = parsed else {
            self.status = String::from("静态偏移输入无效，无法加入监视列表");
            return;
        };
        let resolver = ModuleOffset::new(&self.selected_module_name, offset);
        match resolver.resolve(&details.modules) {
            Ok(addr) => {
                let desc = format!("{}+0x{:X}", self.selected_module_name, offset);
                self.add_watch_entry(
                    AddressTarget::Absolute(addr),
                    desc.clone(),
                    self.scan_value_type,
                );
                self.status = format!("已将静态地址 {desc} (0x{addr:X}) 加入监视列表");
                self.bottom_dock_open = true;
                self.bottom_dock_tab = 0;
            }
            Err(e) => {
                self.status = format!("静态地址解析失败: {e}");
            }
        }
    }

    pub(crate) fn add_resolved_pointer_to_watch(&mut self) {
        let rva_trimmed = self.pointer_rva_input.trim();
        let rva = if let Some(stripped) = rva_trimmed
            .strip_prefix("0x")
            .or_else(|| rva_trimmed.strip_prefix("0X"))
        {
            u64::from_str_radix(stripped, 16)
        } else {
            rva_trimmed.parse::<u64>()
        };
        let Ok(base_rva) = rva else {
            self.status = String::from("Base RVA 无效，无法加入监视列表");
            return;
        };
        let mut offsets = Vec::new();
        for item in self
            .pointer_offsets_input
            .split([',', ' ', ';'])
            .filter(|s| !s.trim().is_empty())
        {
            match parse_hex_or_dec_i64(item) {
                Ok(v) => offsets.push(v),
                Err(e) => {
                    self.status = format!("多级偏移无效: {e}");
                    return;
                }
            }
        }
        let path = PointerPath::new(&self.selected_module_name, base_rva, offsets);
        let desc = format!("指针链 {}", path);
        self.add_watch_entry(
            AddressTarget::Dynamic(path),
            desc.clone(),
            self.scan_value_type,
        );
        self.status = format!("已加入监视列表: {desc}");
        self.bottom_dock_open = true;
        self.bottom_dock_tab = 0;
    }

    fn update_pointer_path_preview(&mut self) {
        let rva_trimmed = self.pointer_rva_input.trim();
        let rva = if let Some(stripped) = rva_trimmed
            .strip_prefix("0x")
            .or_else(|| rva_trimmed.strip_prefix("0X"))
        {
            u64::from_str_radix(stripped, 16)
        } else {
            rva_trimmed.parse::<u64>()
        };

        let rva = match rva {
            Ok(v) => v,
            Err(_) => {
                self.pointer_path_preview = String::from("Base RVA 无效");
                return;
            }
        };

        let mut offsets = Vec::new();
        for item in self
            .pointer_offsets_input
            .split([',', ' ', ';'])
            .filter(|s| !s.trim().is_empty())
        {
            let s = item.trim();
            let parsed =
                if let Some(stripped) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    i64::from_str_radix(stripped, 16)
                } else {
                    s.parse::<i64>()
                };
            match parsed {
                Ok(v) => offsets.push(v),
                Err(_) => {
                    self.pointer_path_preview = format!("多级偏移包含无效项: {s}");
                    return;
                }
            }
        }

        let path = PointerPath::new(&self.selected_module_name, rva, offsets);
        let offsets_fmt: Vec<String> = path
            .offsets
            .iter()
            .map(|o| {
                if *o >= 0 {
                    format!("+0x{:X}", o)
                } else {
                    format!("-0x{:X}", o.abs())
                }
            })
            .collect();

        self.pointer_path_preview = format!(
            "[{}+0x{:X}] -> {}",
            path.module_name,
            path.base_rva,
            offsets_fmt.join(" -> ")
        );
    }

    fn update_codec_preview(&mut self) {
        let rule = match self.codec_rule_type {
            0 => CodecRule::Identity,
            1 => {
                let s = self.codec_xor_mask_text.trim();
                let mask =
                    if let Some(stripped) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                        u32::from_str_radix(stripped, 16)
                    } else {
                        s.parse::<u32>()
                    };
                match mask {
                    Ok(m) => CodecRule::Xor32 { mask: m },
                    Err(_) => {
                        self.codec_encoded_result_text = String::from("XOR 掩码输入无效");
                        return;
                    }
                }
            }
            2 => {
                let scale = self
                    .codec_linear_scale_text
                    .trim()
                    .parse::<f64>()
                    .unwrap_or(1.0);
                let offset = self
                    .codec_linear_offset_text
                    .trim()
                    .parse::<f64>()
                    .unwrap_or(0.0);
                CodecRule::Linear { scale, offset }
            }
            3 => match parse_hex_or_dec_u64(&self.codec_xor_mask_text) {
                Ok(m) => CodecRule::Xor64 { mask: m },
                Err(_) => {
                    self.codec_encoded_result_text = String::from("XOR64 掩码输入无效");
                    return;
                }
            },
            _ => CodecRule::Identity,
        };

        let codec = ValueCodec::new(self.codec_storage, rule);
        let val_trimmed = self.codec_display_input.trim();
        let numeric = match self.codec_storage {
            StorageType::I8 | StorageType::I16 | StorageType::I32 | StorageType::I64 => {
                match val_trimmed.parse::<i64>() {
                    Ok(i) => NumericValue::Integer(i),
                    Err(_) => {
                        self.codec_encoded_result_text = String::from("整型展示值无效");
                        return;
                    }
                }
            }
            StorageType::U8 | StorageType::U16 | StorageType::U32 | StorageType::U64 => {
                match val_trimmed.parse::<u64>() {
                    Ok(u) => NumericValue::Unsigned(u),
                    Err(_) => {
                        self.codec_encoded_result_text = String::from("无符号整型展示值无效");
                        return;
                    }
                }
            }
            StorageType::F32 | StorageType::F64 => match val_trimmed.parse::<f64>() {
                Ok(f) => NumericValue::Float(f),
                Err(_) => {
                    self.codec_encoded_result_text = String::from("浮点展示值无效");
                    return;
                }
            },
        };

        match codec.encode(&numeric) {
            Ok(bytes) => {
                let hex_str: Vec<String> = bytes.iter().map(|b| format!("{:02X}", b)).collect();
                let decode_back = codec.decode(&bytes);
                self.codec_encoded_result_text = format!(
                    "内存字节: [{}] | 回读解码确认: {:?}",
                    hex_str.join(" "),
                    decode_back.ok()
                );
            }
            Err(e) => {
                self.codec_encoded_result_text = format!("编码失败: {e}");
            }
        }
    }

    pub(crate) fn apply_hotkey_preset(&mut self, preset: CaptureHotkeyPreset) {
        self.cancel_hotkey_recording();
        self.capture_profile.apply_preset_keys(preset);
        if !cfg!(test) {
            let _ = self.capture_profile.save_to_file(HOTKEY_PROFILE_PATH);
        }
        self.last_hotkey_sig = None;
        self.status = format!("已切换采集快捷键方案为: {}", preset.label());
    }

    pub(crate) fn begin_hotkey_recording(&mut self, action: CaptureAction) {
        self.recording_capture_hotkey = Some(action);
        self.runtime_daemon.set_hotkey_suspended(true);
        self.status = format!(
            "正在录制“{}”快捷键：请直接按下新按键（Esc 取消）",
            action.label()
        );
    }

    pub(crate) fn cancel_hotkey_recording(&mut self) {
        if self.recording_capture_hotkey.take().is_some() {
            self.runtime_daemon.set_hotkey_suspended(false);
        }
    }

    pub(crate) fn poll_hotkey_recorder(&mut self) {
        let Some(action) = self.recording_capture_hotkey else {
            return;
        };
        match Hotkey::poll_record_live() {
            Err(_) => {
                self.cancel_hotkey_recording();
                self.status = String::from("已取消快捷键录制");
            }
            Ok(Some(new_hk)) => {
                self.capture_profile.set_hotkey_for(action, Some(new_hk));
                self.cancel_hotkey_recording();
                if !cfg!(test) {
                    let _ = self.capture_profile.save_to_file(HOTKEY_PROFILE_PATH);
                }
                self.last_hotkey_sig = None;
                self.sync_hotkey_bindings();
                self.status = format!("已将“{}”绑定为 {}", action.label(), new_hk);
            }
            Ok(None) => {}
        }
    }

    pub(crate) fn save_and_apply_feedback_prefs(&mut self) {
        self.runtime_daemon.set_feedback_prefs(
            self.capture_profile.audio_feedback,
            self.capture_profile.topmost_overlay,
        );
        if !cfg!(test) {
            let _ = self.capture_profile.save_to_file(HOTKEY_PROFILE_PATH);
        }
    }

    pub(crate) fn set_wizard_type_group(&mut self, mode_idx: usize, engine_type: EngineType) {
        self.wizard_type_group = mode_idx;
        match mode_idx {
            0 => {
                self.wizard_manual_types = engine_type.recommended_scan_types().to_vec();
            }
            1 => {
                self.wizard_manual_types = vec![
                    ValueType::UInt8,
                    ValueType::Int16,
                    ValueType::UInt16,
                    ValueType::Int32,
                    ValueType::Int64,
                ];
            }
            2 => {
                self.wizard_manual_types = vec![ValueType::Float32, ValueType::Float64];
            }
            _ => {
                if self.wizard_manual_types.is_empty() {
                    self.wizard_manual_types = vec![ValueType::Int32, ValueType::Float32];
                }
            }
        }
    }

    pub(crate) fn effective_wizard_types(&self, engine_type: EngineType) -> Vec<ValueType> {
        match self.wizard_type_group {
            0 => engine_type.recommended_scan_types().to_vec(),
            1 => vec![
                ValueType::UInt8,
                ValueType::Int16,
                ValueType::UInt16,
                ValueType::Int32,
                ValueType::Int64,
            ],
            2 => vec![ValueType::Float32, ValueType::Float64],
            _ => {
                if self.wizard_manual_types.is_empty() {
                    vec![ValueType::Int32, ValueType::Float32]
                } else {
                    self.wizard_manual_types.clone()
                }
            }
        }
    }

    pub(crate) fn active_wizard_codec(&self) -> Option<ValueCodec> {
        if self.wizard_submode != 0 {
            return None;
        }
        match self.wizard_encoding_kind {
            1 => Some(ValueCodec::new(
                StorageType::I32,
                CodecRule::Linear {
                    scale: 100.0,
                    offset: 0.0,
                },
            )),
            2 => Some(ValueCodec::new(
                StorageType::F32,
                CodecRule::Linear {
                    scale: 0.01,
                    offset: 0.0,
                },
            )),
            3 => Some(ValueCodec::new(
                StorageType::I32,
                CodecRule::Linear {
                    scale: 2.0,
                    offset: 0.0,
                },
            )),
            4 => {
                let mask = parse_hex_or_dec_u64(&self.codec_xor_mask_text).ok()?;
                let mask32 = u32::try_from(mask).ok()?;
                Some(ValueCodec::new(
                    StorageType::I32,
                    CodecRule::Xor32 { mask: mask32 },
                ))
            }
            _ => None,
        }
    }

    pub(crate) fn select_unknown_scene(
        &mut self,
        scene_id: usize,
        engine_type: EngineType,
        actions: &mut crate::ui_actions::UiActions,
    ) {
        self.wizard_unknown_scene = scene_id;
        match scene_id {
            0 => {
                self.wizard_preset = AttributePreset::StaminaOrEnergy;
                self.set_wizard_type_group(0, engine_type);
            }
            1 => {
                self.wizard_preset = AttributePreset::CooldownTimer;
                actions.radar_target_to_set = Some(DifferentialTargetType::CooldownTimer);
            }
            2 => {
                self.wizard_preset = AttributePreset::MovementSpeed;
                actions.radar_target_to_set = Some(DifferentialTargetType::MovementSpeed);
            }
            _ => {
                self.wizard_preset = AttributePreset::ActionSpeedMultiplier;
                actions.radar_target_to_set = Some(DifferentialTargetType::StatMultiplier);
            }
        }
    }

    fn select_wizard_preset(&mut self, preset: AttributePreset) {
        self.wizard_preset = preset;
        match preset {
            AttributePreset::HealthOrMana | AttributePreset::StaminaOrEnergy => {
                self.action_exact_input = String::from("100");
            }
            AttributePreset::MovementSpeed => {
                self.action_exact_input = String::from("600.0");
            }
            AttributePreset::CooldownTimer => {
                self.action_exact_input = String::from("0.0");
            }
            AttributePreset::ActionSpeedMultiplier | AttributePreset::AttackSpeedOrCooldown => {
                self.action_exact_input = String::from("1.0");
            }
            AttributePreset::CurrencyOrAmmo => {
                self.action_exact_input = String::from("30");
            }
            AttributePreset::Custom => {
                self.action_exact_input = String::from("100");
            }
        }
    }

    fn execute_action_start_scan(&mut self, initial_exact: Option<f64>) {
        if self.details.is_none() {
            self.action_view.status = String::from("未连接目标进程，请先在左侧双击连接游戏进程");
            return;
        }
        self.abort_bisection_trial();
        self.sync_runtime_daemon();
        self.runtime_daemon
            .request_capture(CaptureJob::ActionStart { initial_exact });
    }

    fn execute_action_apply_step(
        &mut self,
        action: PlayerAction,
        primary: Option<f64>,
        secondary: Option<f64>,
    ) {
        if self.details.is_none() {
            self.action_view.status = String::from("未连接目标进程，请先在左侧双击连接游戏进程");
            return;
        }
        self.abort_bisection_trial();
        self.sync_runtime_daemon();
        self.runtime_daemon
            .request_capture(CaptureJob::ActionApply {
                action,
                primary,
                secondary,
            });
    }

    fn execute_action_undo_step(&mut self) {
        self.abort_bisection_trial();
        self.runtime_daemon.request_capture(CaptureJob::ActionUndo);
    }

    fn execute_action_reset(&mut self) {
        self.abort_bisection_trial();
        self.runtime_daemon.request_capture(CaptureJob::ActionReset);
    }

    pub(crate) fn poll_live_candidates_if_due(&mut self) {
        if self.ui_mode != 0
            || self.wizard_submode == 2
            || (self.wizard_submode == 1 && self.wizard_unknown_scene != 0)
            || self.action_view.has_raw_snapshot
            || self.action_view.visible_candidates.is_empty()
            || self.bisection_session.is_some()
            || self.runtime_daemon.is_capture_busy()
            || self.last_live_candidate_poll.elapsed() < Duration::from_millis(350)
        {
            return;
        }
        self.last_live_candidate_poll = Instant::now();
        self.runtime_daemon
            .request_capture(CaptureJob::ActionRefreshVisible);
    }

    pub(crate) fn start_bisection_trial(&mut self) {
        let Some(pid) = self.attached_pid() else {
            return;
        };
        let Ok(handle) = OwnedHandle::open_memory(pid, true) else {
            self.status = format!("无法打开进程 PID {pid} 写入权限以执行二分试改");
            return;
        };
        let codec = self.active_wizard_codec();
        let Some(mut sess) =
            BisectionSession::start(self.action_view.visible_candidates.clone(), codec)
        else {
            return;
        };
        match sess.apply_test_to_first_half(&handle) {
            Ok(modified) => {
                self.status = format!(
                    "[二分试改已启动] 已备份并温和修改前 {modified} 个候选地址，请回游戏观察数值是否变化"
                );
                self.bisection_session = Some(sess);
            }
            Err(e) => {
                self.status = format!("二分试改写入失败: {e}");
            }
        }
    }

    pub(crate) fn record_bisection_outcome(&mut self, outcome: BisectionOutcome) {
        let Some(pid) = self.attached_pid() else {
            return;
        };
        let Some(mut sess) = self.bisection_session.take() else {
            return;
        };
        let Ok(handle) = OwnedHandle::open_memory(pid, true) else {
            return;
        };
        let rem = sess.record_outcome(&handle, outcome);
        let narrowed = sess.remaining().to_vec();
        self.action_view.candidate_count = narrowed.len();
        self.action_view.visible_candidates = narrowed.clone();
        self.runtime_daemon
            .request_capture(CaptureJob::ActionReplaceCandidates(narrowed));

        if rem <= 1 {
            if let Some(winner) = sess.remaining().first() {
                self.status = format!(
                    "[二分定位成功] 已排除 UI 镜像副本，锁定唯一真实逻辑地址 0x{:016X}",
                    winner.address
                );
                self.action_view.status = self.status.clone();
            }
        } else {
            let _ = sess.apply_test_to_first_half(&handle);
            self.status = format!(
                "[二分继续收敛] 剩余 {rem} 个候选，已自动还原上一批并试改当前前半批，请回游戏观察"
            );
            self.bisection_session = Some(sess);
        }
    }

    pub(crate) fn abort_bisection_trial(&mut self) {
        if let Some(mut sess) = self.bisection_session.take()
            && let Some(pid) = self.attached_pid()
            && let Ok(handle) = OwnedHandle::open_memory(pid, true)
        {
            sess.abort_and_restore(&handle);
            self.status = String::from("已退出二分试改并完整恢复所有地址原始字节");
        }
    }

    pub(crate) fn lock_candidate_to_watch(
        &mut self,
        address: u64,
        value_type: ValueType,
        freeze_val: String,
        desc: String,
    ) {
        let codec = self.active_wizard_codec();
        let target = AddressTarget::Absolute(address);
        let current = self.read_target_display_value(&target, value_type, codec.as_ref());
        let hotkey = self.next_available_numpad();
        let hk_desc = hotkey
            .map(|h| format!(" [锁定热键: {}]", h))
            .unwrap_or_default();
        let entry = WatchEntry {
            id: self.next_watch_id,
            description: desc.clone(),
            target,
            value_type,
            codec,
            current_value: current.or_else(|| Some(freeze_val.clone())),
            frozen: true,
            freeze_value: Some(freeze_val.clone()),
            hotkey,
        };
        self.next_watch_id += 1;
        self.watch_entries.push(entry);
        self.bottom_dock_open = true;
        self.bottom_dock_tab = 0;
        self.status = format!("已加入监视表并锁定 {desc} = {freeze_val}{hk_desc}");
    }

    fn execute_radar_baseline(&mut self) {
        if self.details.is_none() {
            self.diff_view.status = String::from("未连接目标进程");
            return;
        }
        self.sync_runtime_daemon();
        self.runtime_daemon
            .request_capture(CaptureJob::RadarBaseline);
    }

    fn execute_radar_active(&mut self) {
        if self.details.is_none() {
            self.diff_view.status = String::from("未连接目标进程");
            return;
        }
        self.sync_runtime_daemon();
        self.runtime_daemon.request_capture(CaptureJob::RadarActive);
    }

    fn execute_radar_restored(&mut self) {
        if self.details.is_none() {
            self.diff_view.status = String::from("未连接目标进程");
            return;
        }
        self.sync_runtime_daemon();
        self.runtime_daemon
            .request_capture(CaptureJob::RadarRestored);
    }

    fn execute_radar_undo(&mut self) {
        self.runtime_daemon.request_capture(CaptureJob::RadarUndo);
    }

    fn reset_radar(&mut self) {
        self.sync_runtime_daemon();
        self.runtime_daemon.request_capture(CaptureJob::RadarReset);
    }

    fn apply_radar_candidate_boost(&mut self, cand: &DifferentialCandidate) {
        let hotkey = self.next_available_numpad();
        let hk_desc = hotkey
            .map(|h| format!(" [快捷键: {}]", h))
            .unwrap_or_default();
        let entry = WatchEntry {
            id: self.next_watch_id,
            description: format!("{} [锁定]", self.diff_target_type.label()),
            target: AddressTarget::Absolute(cand.address),
            value_type: cand.value_type,
            codec: None,
            current_value: Some(format!("{:.2}", cand.active_value)),
            frozen: true,
            freeze_value: Some(cand.suggested_boost.clone()),
            hotkey,
        };
        self.next_watch_id += 1;
        self.watch_entries.push(entry);
        self.status = format!(
            "[已加入锁定表] 锁定 {} 为 [{}] @ 0x{:016X}{}",
            self.diff_target_type.label(),
            cand.suggested_boost,
            cand.address,
            hk_desc
        );
    }

    fn execute_companion_scan(&mut self, anchor_addr: u64, anchor_desc: String) {
        let Some(pid) = self.attached_pid() else {
            self.companion_status = String::from("未连接目标进程，无法执行邻域结构观察");
            return;
        };

        let handle = match OwnedHandle::open_memory(pid, false) {
            Ok(h) => h,
            Err(e) => {
                self.companion_status = format!("打开进程失败 (PID {}): {}", pid, e);
                return;
            }
        };

        let scanner = CompanionStructScanner::default();
        match scanner.scan_entity_around(&handle, anchor_addr) {
            Ok(candidates) => {
                let count = candidates.len();
                self.companion_anchor_desc =
                    format!("{} (锚点: 0x{:016X})", anchor_desc, anchor_addr);
                self.companion_results = candidates;
                self.companion_status = format!(
                    "邻域观察完成：在 [-0x200 ~ +0x400] 范围内发现 {} 个相邻数值/向量字段（试改前自动备份原字节）",
                    count
                );
            }
            Err(e) => {
                self.companion_status = format!("读取锚点周边内存失败: {}", e);
            }
        }
    }

    fn apply_quick_field_test(&mut self, address: u64, val_str: &str, vt: ValueType) {
        let Some(pid) = self.attached_pid() else {
            self.companion_status = String::from("未连接目标进程，无法写入试改数值");
            return;
        };

        let handle = match OwnedHandle::open_memory(pid, true) {
            Ok(h) => h,
            Err(e) => {
                let msg = format!("打开进程失败 (PID {}): {}", pid, e);
                self.companion_status = msg.clone();
                self.status = msg;
                return;
            }
        };

        let codec = self.active_wizard_codec();
        let bytes = if let Some(c) = codec.as_ref() {
            let Ok(num_f) = val_str.trim().parse::<f64>() else {
                self.status = format!("无效数值: {val_str}");
                return;
            };
            let Some(b) =
                trainer_core::ActionScanEngine::encode_value_with_codec(num_f, vt, Some(c))
            else {
                self.status = format!("数值编码失败: {val_str}");
                return;
            };
            b
        } else {
            let parsed = match vt {
                ValueType::Int8 => val_str.parse::<i8>().ok().map(|v| vec![v as u8]),
                ValueType::UInt8 => val_str.parse::<u8>().ok().map(|v| vec![v]),
                ValueType::Int16 => val_str
                    .parse::<i16>()
                    .ok()
                    .map(|v| v.to_le_bytes().to_vec()),
                ValueType::UInt16 => val_str
                    .parse::<u16>()
                    .ok()
                    .map(|v| v.to_le_bytes().to_vec()),
                ValueType::Int32 => val_str
                    .parse::<i32>()
                    .ok()
                    .map(|v| v.to_le_bytes().to_vec()),
                ValueType::Int64 => val_str
                    .parse::<i64>()
                    .ok()
                    .map(|v| v.to_le_bytes().to_vec()),
                ValueType::Float32 => val_str
                    .parse::<f32>()
                    .ok()
                    .filter(|v| v.is_finite())
                    .map(|v| v.to_le_bytes().to_vec()),
                ValueType::Float64 => val_str
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite())
                    .map(|v| v.to_le_bytes().to_vec()),
            };
            let Some(b) = parsed else {
                self.companion_status = format!("无效 {} 数值: {}", vt.short_name(), val_str);
                self.status = self.companion_status.clone();
                return;
            };
            b
        };

        let orig_bytes = handle.read_memory(address, bytes.len()).ok();
        match handle.write_memory(address, &bytes) {
            Ok(()) => {
                if let Some(orig) = orig_bytes {
                    self.write_backups.push(WriteBackupRecord {
                        pid,
                        address,
                        original_bytes: orig,
                        label: format!("0x{address:X} ({})", vt.short_name()),
                    });
                }
                let readback = read_formatted_value(&handle, address, vt, codec.as_ref())
                    .unwrap_or_else(|| val_str.to_string());
                let msg = format!(
                    "已向 0x{:016X} 试改写入 [{}]（回读: {}，可点击顶部/底部“撤销试改 ({})”恢复原字节）",
                    address,
                    val_str,
                    readback,
                    self.write_backups.len()
                );
                self.status = msg.clone();
                self.companion_status = msg.clone();
                self.action_view.status = msg;
                for cand in &mut self.companion_results {
                    if cand.address == address {
                        cand.current_value = readback.clone();
                    }
                }
                if let Ok(parsed_rb) = readback.parse::<f64>() {
                    for cand in &mut self.action_view.visible_candidates {
                        if cand.address == address {
                            cand.current_value = parsed_rb;
                        }
                    }
                }
            }
            Err(e) => {
                let msg = format!("写入内存失败 @ 0x{:016X}: {}", address, e);
                self.companion_status = msg.clone();
                self.status = msg;
            }
        }
    }

    pub(crate) fn revert_last_quick_write(&mut self) {
        let Some(pid) = self.attached_pid() else {
            self.status = String::from("未连接目标进程，无法写回撤销字节");
            return;
        };
        let msg = match OwnedHandle::open_memory(pid, true) {
            Ok(handle) => match self.write_backups.revert_last(&handle) {
                Ok(m) => m,
                Err(e) => format!("撤销试改写回失败: {e}"),
            },
            Err(e) => format!("撤销试改打开进程失败 (PID {pid}): {e}"),
        };
        self.status = msg.clone();
        self.companion_status = msg.clone();
        self.action_view.status = msg;
    }

    pub(crate) fn revert_all_quick_writes(&mut self) {
        let Some(pid) = self.attached_pid() else {
            return;
        };
        if let Ok(handle) = OwnedHandle::open_memory(pid, true) {
            let n = self.write_backups.revert_all(&handle);
            let msg = format!("已一次性还原全部 {n} 处试改地址的原始字节");
            self.status = msg.clone();
            self.action_view.status = msg;
        }
    }

    fn add_companion_to_watch(&mut self, candidate: &CompanionCandidate) {
        let hotkey = self.next_available_numpad();
        let hk_desc = hotkey
            .map(|h| format!(" [快捷键: {}]", h))
            .unwrap_or_default();
        let entry = WatchEntry {
            id: self.next_watch_id,
            description: format!(
                "{} [偏移 {:+X}]",
                candidate.inferred_semantic.short_badge(),
                candidate.offset_from_anchor
            ),
            target: AddressTarget::Absolute(candidate.address),
            value_type: candidate.value_type,
            codec: None,
            current_value: Some(candidate.current_value.clone()),
            frozen: false,
            freeze_value: Some(candidate.suggested_boost_value.clone()),
            hotkey,
        };
        self.next_watch_id += 1;
        self.watch_entries.push(entry);
        self.status = format!(
            "[已加入监视表] {} (偏移 {:+X}){}，确认试改无误后可勾选锁定",
            candidate.inferred_semantic.label(),
            candidate.offset_from_anchor,
            hk_desc
        );
    }

    fn resolve_address_target(&self, target: &AddressTarget) -> Option<u64> {
        let details = self.details.as_ref()?;
        let pid = details.identity.pid;
        let handle = OwnedHandle::open_memory(pid, false).ok()?;
        let mut read_fn = |addr: u64, pw: TargetPointerWidth| -> Result<u64, CoreError> {
            let bytes = handle
                .read_memory(addr, pw.byte_width())
                .map_err(|e| CoreError::Backend(e.to_string()))?;
            match pw {
                TargetPointerWidth::Bits64 => {
                    let arr: [u8; 8] = bytes
                        .as_slice()
                        .try_into()
                        .map_err(|_| CoreError::Backend("invalid 8 bytes".into()))?;
                    Ok(u64::from_le_bytes(arr))
                }
                TargetPointerWidth::Bits32 => {
                    let arr: [u8; 4] = bytes
                        .as_slice()
                        .try_into()
                        .map_err(|_| CoreError::Backend("invalid 4 bytes".into()))?;
                    Ok(u32::from_le_bytes(arr) as u64)
                }
            }
        };
        target
            .resolve(&details.modules, details.pointer_width, &mut read_fn)
            .ok()
    }

    fn save_current_to_table(&mut self) {
        if self.watch_entries.is_empty() {
            self.table_status_message =
                String::from("当前修改列表为空，请先在上方扫描或添加修改项后再固化工程");
            return;
        }

        let (target_proc, target_arch, target_engine) = if let Some(details) = &self.details {
            let proc_name = std::path::Path::new(&details.identity.exe_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("game.exe")
                .to_string();
            let arch = details.identity.architecture;
            let engine = EngineDetector::detect(&details.modules);
            (proc_name, Some(arch), Some(engine))
        } else {
            (String::from("game.exe"), None, None)
        };

        let title = if self.table_project_name.trim().is_empty() {
            format!("{target_proc} 修改工程")
        } else {
            self.table_project_name.trim().to_string()
        };

        let table = TrainerTable::from_watch_entries(
            title,
            target_proc,
            target_arch,
            target_engine,
            format!(
                "固化自 UniversalTrainer (包含 {} 项修改条目)",
                self.watch_entries.len()
            ),
            &self.watch_entries,
        );

        let count = table.entries.len();
        let name = table.title.clone();
        self.saved_tables.push(table);
        self.selected_table_idx = Some(self.saved_tables.len() - 1);
        self.table_status_message =
            format!("[成功] 已将当前 {count} 个修改项固化进工程 [{name}]，可随时调用或导出。");
    }

    fn export_selected_table(&mut self) {
        let Some(idx) = self.selected_table_idx else {
            self.table_status_message = String::from("请先在工程列表中选择一个工程");
            return;
        };
        let Some(table) = self.saved_tables.get(idx) else {
            self.table_status_message = String::from("所选工程无效");
            return;
        };

        let path = self.table_file_path_input.trim();
        if path.is_empty() {
            self.table_status_message = String::from("导出路径不能为空");
            return;
        }

        match table.save_to_file(path) {
            Ok(()) => {
                self.table_status_message =
                    format!("[导出成功] 工程 [{}] 已保存至: {path}", table.title);
            }
            Err(e) => {
                self.table_status_message = format!("[导出失败] 错误信息: {e}");
            }
        }
    }

    fn import_table_from_file(&mut self) {
        let path = self.table_file_path_input.trim();
        if path.is_empty() {
            self.table_status_message = String::from("导入文件路径不能为空");
            return;
        }

        match TrainerTable::load_from_file(path) {
            Ok(table) => {
                let name = table.title.clone();
                let count = table.entries.len();
                self.saved_tables.push(table);
                self.selected_table_idx = Some(self.saved_tables.len() - 1);
                self.table_status_message =
                    format!("[导入成功] 工程 [{name}] 已载入 (包含 {count} 项修改条目)。");
            }
            Err(e) => {
                self.table_status_message = format!("[导入失败] 错误信息: {e}");
            }
        }
    }

    fn apply_selected_table_to_game(&mut self) {
        let Some(idx) = self.selected_table_idx else {
            self.table_status_message = String::from("请先在工程列表中选择一个工程");
            return;
        };
        let Some(table) = self.saved_tables.get(idx).cloned() else {
            self.table_status_message = String::from("所选工程无效");
            return;
        };

        let Some(details) = &self.details else {
            self.table_status_message =
                String::from("[警告] 请先连接目标游戏进程，以便自动解引用和绑定物理内存地址。");
            return;
        };

        if let Err(err) = table.validate_for_target(
            &details.identity.exe_path,
            details.identity.architecture,
            env!("CARGO_PKG_VERSION"),
        ) {
            self.table_status_message = format!("[工程表校验失败] {err}");
            self.status = format!("工程表校验失败: {err}");
            return;
        }

        let handle = match OwnedHandle::open_memory(details.identity.pid, true) {
            Ok(h) => h,
            Err(e) => {
                self.table_status_message = format!("[警告] 无法打开目标进程读写权限: {e}");
                return;
            }
        };

        let mut loaded_entries = table.to_watch_entries();
        let mut resolved_count = 0usize;
        let mut unresolved_count = 0usize;

        for entry in &mut loaded_entries {
            entry.id = self.next_watch_id;
            self.next_watch_id += 1;

            let mut read_ptr = |addr: u64, pw: TargetPointerWidth| {
                handle
                    .read_pointer(addr, pw)
                    .map_err(|e| CoreError::MemoryReadFailed(e.to_string()))
            };

            match entry
                .target
                .resolve(&details.modules, details.pointer_width, &mut read_ptr)
            {
                Ok(resolved) => {
                    resolved_count += 1;
                    entry.current_value = read_formatted_value(
                        &handle,
                        resolved,
                        entry.value_type,
                        entry.codec.as_ref(),
                    )
                    .or_else(|| Some(format!("0x{:X}", resolved)));
                }
                Err(err) => {
                    unresolved_count += 1;
                    entry.frozen = false;
                    entry.current_value = Some(format!("未解析: {err}"));
                }
            }

            self.watch_entries.push(entry.clone());
        }

        // 载入并尝试匹配工程表中的 AOB Code Cave Hook 项（仅支持 x64 目标）
        let mut hook_resolved_count = 0;
        let mut hook_skipped_x86 = 0;
        for entry in &table.entries {
            if entry.is_code_hook() {
                if details.identity.architecture != Architecture::X64 {
                    hook_skipped_x86 += 1;
                    continue;
                }
                match entry.resolve_hook(&handle, &details.modules) {
                    Ok(hook) => {
                        self.cave_hooks.push(ActiveHookItem {
                            id: self.next_hook_id,
                            description: entry.description.clone(),
                            hook,
                            hotkey: entry.hotkey,
                        });
                        self.next_hook_id += 1;
                        hook_resolved_count += 1;
                    }
                    Err(e) => {
                        self.status =
                            format!("工程 Hook 项 '{}' 匹配失败: {}", entry.description, e);
                    }
                }
            }
        }

        self.last_freeze_sig = None;
        self.last_hotkey_sig = None;
        let x86_note = if hook_skipped_x86 > 0 {
            format!("（已跳过 {hook_skipped_x86} 个仅限 x64 的代码挂钩项）")
        } else {
            String::new()
        };
        self.table_status_message = format!(
            "[应用完成] 工程 [{}] 载入 {} 个数值项 ({} 个已解析, {} 个未解析), {} 个 AOB Hook 项已锚定。{x86_note}",
            table.title,
            loaded_entries.len(),
            resolved_count,
            unresolved_count,
            hook_resolved_count
        );
    }

    fn parse_active_codec_from_ui(&self) -> Result<Option<ValueCodec>, String> {
        if !self.expert_apply_codec {
            return Ok(None);
        }
        let rule = match self.codec_rule_type {
            0 => CodecRule::Identity,
            1 => {
                let mask = parse_hex_or_dec_u64(&self.codec_xor_mask_text)
                    .map_err(|e| format!("XOR 掩码无效: {e}"))?;
                let mask32 =
                    u32::try_from(mask).map_err(|_| "XOR32 掩码超出 u32 范围".to_string())?;
                CodecRule::Xor32 { mask: mask32 }
            }
            2 => {
                let scale = self
                    .codec_linear_scale_text
                    .trim()
                    .parse::<f64>()
                    .map_err(|_| "Linear scale 无效".to_string())?;
                let offset = self
                    .codec_linear_offset_text
                    .trim()
                    .parse::<f64>()
                    .map_err(|_| "Linear offset 无效".to_string())?;
                CodecRule::Linear { scale, offset }
            }
            3 => {
                let mask = parse_hex_or_dec_u64(&self.codec_xor_mask_text)
                    .map_err(|e| format!("XOR64 掩码无效: {e}"))?;
                CodecRule::Xor64 { mask }
            }
            _ => CodecRule::Identity,
        };
        Ok(Some(ValueCodec::new(self.codec_storage, rule)))
    }

    fn refresh_expert_scan_page(&mut self) {
        self.expert_total_results = self.expert_backend.result_count();
        let total_pages = self.expert_total_results.div_ceil(EXPERT_PAGE_SIZE).max(1);
        if self.expert_scan_page >= total_pages {
            self.expert_scan_page = total_pages - 1;
        }
        let offset = self.expert_scan_page * EXPERT_PAGE_SIZE;
        self.scan_results = self
            .expert_backend
            .get_results_page(offset, EXPERT_PAGE_SIZE);
    }

    fn start_expert_first_scan(&mut self) {
        if self.expert_scan_busy.load(Ordering::Acquire) {
            return;
        }
        let Some(details) = &self.details else {
            self.scan_summary_text = String::from("请先连接目标进程");
            return;
        };
        let codec = match self.parse_active_codec_from_ui() {
            Ok(c) => c,
            Err(e) => {
                self.scan_summary_text = format!("编解码规则错误: {e}");
                return;
            }
        };
        self.expert_backend.set_codec(codec);
        let req = ScanRequest {
            session_id: format!("expert-{}", details.identity.pid),
            identity: details.identity.clone(),
            value_type: self.scan_value_type,
            mode: self.expert_scan_mode,
            value: if self.expert_scan_mode == ScanMode::Exact {
                Some(self.scan_value_input.clone())
            } else {
                None
            },
            value2: None,
            alignment: Some(self.scan_value_type.byte_size() as u32),
            mapped_memory: self.expert_mapped_memory,
        };
        if let Err(e) = self.expert_backend.attach(details.identity.clone()) {
            self.scan_summary_text = format!("附加扫描句柄失败: {e}");
            return;
        }

        let backend = Arc::clone(&self.expert_backend);
        let busy = Arc::clone(&self.expert_scan_busy);
        busy.store(true, Ordering::Release);
        let (tx, rx) = mpsc::channel();
        self.expert_scan_rx = Some(rx);
        self.expert_scan_page = 0;
        self.scan_summary_text = String::from("正在扫描目标进程内存...");

        std::thread::Builder::new()
            .name("UniversalTrainer-FirstScan".into())
            .spawn(move || {
                let res = backend.first_scan(&req).map(|_| {
                    let count = backend.result_count();
                    let prog = backend.last_progress();
                    let mib = prog.scanned_addresses / (1024 * 1024);
                    let disk_note = if backend.is_disk_backed() {
                        "，含磁盘临时缓存"
                    } else {
                        ""
                    };
                    let trunc_note = if backend.was_truncated() {
                        " [已触发安全上限截断，建议结合次扫缩小范围]"
                    } else {
                        ""
                    };
                    if backend.is_snapshot_mode() {
                        format!(
                            "未知初值快照完成：覆盖 {mib} MiB（约 {count} 个槽位{disk_note}），请切回游戏改变数值后执行二次筛选"
                        )
                    } else {
                        format!(
                            "首次扫描完成：已扫描 {mib} MiB，匹配 {count} 个地址{trunc_note}"
                        )
                    }
                });
                busy.store(false, Ordering::Release);
                let _ = tx.send(res.map_err(|e| e.to_string()));
            })
            .ok();
    }

    fn start_expert_next_scan(&mut self) {
        if self.expert_scan_busy.load(Ordering::Acquire) {
            return;
        }
        let codec = match self.parse_active_codec_from_ui() {
            Ok(c) => c,
            Err(e) => {
                self.scan_summary_text = format!("编解码规则错误: {e}");
                return;
            }
        };
        self.expert_backend.set_codec(codec);
        let filter = self.scan_filter;
        let val = if filter == NextScanFilter::Between {
            Some(format!(
                "{}..{}",
                self.scan_value_input.trim(),
                self.scan_value2_input.trim()
            ))
        } else if filter.requires_value_input() {
            Some(self.scan_value_input.clone())
        } else {
            None
        };
        let backend = Arc::clone(&self.expert_backend);
        let busy = Arc::clone(&self.expert_scan_busy);
        busy.store(true, Ordering::Release);
        let (tx, rx) = mpsc::channel();
        self.expert_scan_rx = Some(rx);
        self.expert_scan_page = 0;
        self.scan_summary_text = String::from("正在执行二次筛选...");

        std::thread::Builder::new()
            .name("UniversalTrainer-NextScan".into())
            .spawn(move || {
                let res = backend.next_scan(filter, val.as_deref()).map(|_| {
                    let count = backend.result_count();
                    let trunc_note = if backend.was_truncated() {
                        " [结果较多已触发上限截断，请继续筛选]"
                    } else {
                        ""
                    };
                    format!("二次筛选完成：剩余 {count} 个匹配地址{trunc_note}")
                });
                busy.store(false, Ordering::Release);
                let _ = tx.send(res.map_err(|e| e.to_string()));
            })
            .ok();
    }

    fn undo_expert_scan(&mut self) {
        if self.expert_scan_busy.load(Ordering::Acquire) {
            return;
        }
        if self.expert_backend.undo_scan() {
            self.expert_scan_page = 0;
            self.refresh_expert_scan_page();
            self.scan_summary_text = format!(
                "已撤销上一轮筛选：恢复 {} 个候选地址",
                self.expert_total_results
            );
        } else {
            self.scan_summary_text = String::from("没有可撤销的扫描历史");
        }
    }

    fn cancel_expert_scan(&mut self) {
        let _ = self.expert_backend.cancel_scan();
        self.scan_summary_text = String::from("已发送取消扫描信号...");
    }

    fn reset_expert_scan(&mut self) {
        let _ = self.expert_backend.cancel_scan();
        self.expert_backend.reset_scan();
        self.scan_results.clear();
        self.expert_total_results = 0;
        self.expert_scan_page = 0;
        self.scan_summary_text = String::from("就绪：等待发起首次扫描");
    }

    fn poll_async_workers(&mut self) {
        let snap = self.speedhack_worker.take_snapshot_update();
        let active_matches_selected = self
            .details
            .as_ref()
            .is_some_and(|d| snap.injected_pid == Some(d.identity.pid));
        self.speedhack_active = snap.connected && active_matches_selected;
        if snap.connected {
            self.speedhack_injected_pid = snap.injected_pid;
        } else if snap.injected_pid.is_none()
            && self.speedhack_injected_pid.is_some()
            && !snap.connected
        {
            self.speedhack_injected_pid = None;
        }
        if self.details.is_some() || snap.global_status.is_some() {
            self.speedhack_status = snap.status;
        }
        if let Some(msg) = snap.global_status {
            self.status = msg;
        }

        if let Some(rx) = &self.expert_scan_rx
            && let Ok(res) = rx.try_recv()
        {
            self.expert_scan_rx = None;
            match res {
                Ok(msg) => {
                    self.scan_summary_text = msg;
                    self.refresh_expert_scan_page();
                }
                Err(err) => {
                    self.scan_summary_text = format!("扫描失败: {err}");
                }
            }
        }

        if let Some(rx) = &self.bg_task_rx
            && let Ok(res) = rx.try_recv()
        {
            self.bg_task_rx = None;
            self.bg_task_label.clear();
            match res {
                BgTaskResult::AnchorEntry {
                    entry_id,
                    target_address,
                    process_name,
                    pointer_width,
                    paths,
                } => match paths {
                    Ok(found) => {
                        let total = found.len();
                        if let Some(best_path) = found.first() {
                            let desc = best_path.to_string();
                            if let Some(entry) =
                                self.watch_entries.iter_mut().find(|w| w.id == entry_id)
                            {
                                entry.target = AddressTarget::Dynamic(best_path.clone());
                            }
                            self.ptr_scan_session = Some(PointerScanSession::new(
                                process_name,
                                pointer_width,
                                target_address,
                                3,
                                0x1000,
                                found,
                            ));
                            self.ptr_scan_status = format!(
                                "已保存条目 #{entry_id} 的 {total} 条单会话候选路径，可在专家模式“指针与模块”保存 .utp 并在游戏重启后交叉过滤。"
                            );
                            self.status = format!(
                                "[成功解析基址指针] 条目 #{entry_id} 已暂选 {desc}（共 {total} 条候选，建议在“指针与模块”保存 .utp 并重启复核）"
                            );
                            self.sync_freeze_daemon();
                        } else {
                            self.status = format!(
                                "[指针扫描完成] 未找到条目 #{entry_id} 的直接模块指针链，继续使用当前绝对地址"
                            );
                        }
                    }
                    Err(err) => {
                        self.status = format!("条目 #{entry_id} 指针扫描失败: {err}");
                    }
                },
                BgTaskResult::PtrSessionScan { session } => match session {
                    Ok(sess) => {
                        let count = sess.paths.len();
                        self.ptr_scan_status = if count == 0 {
                            String::from(
                                "[首次指针扫描完成] 未找到指向该地址的模块根路径，可尝试增大扫描深度或最大偏移。",
                            )
                        } else {
                            format!(
                                "[首次指针扫描完成] 发现 {count} 条候选路径！建议点击“保存 .utp”，重启游戏重新搜到该数值的新地址后再点击“2. 重启后交叉过滤”。"
                            )
                        };
                        self.ptr_scan_session = Some(sess);
                    }
                    Err(err) => {
                        self.ptr_scan_status = format!("首次指针扫描失败: {err}");
                    }
                },
                BgTaskResult::PtrSessionRescan {
                    target_address,
                    paths,
                } => match paths {
                    Ok(survived) => {
                        let count = survived.len();
                        if let Some(sess) = &mut self.ptr_scan_session {
                            sess.paths = survived;
                            sess.scan_rounds = sess.scan_rounds.saturating_add(1);
                            sess.last_target_address = target_address;
                            let rounds = sess.scan_rounds;
                            self.ptr_scan_status = if count == 0 {
                                format!(
                                    "[第 {rounds} 轮交叉过滤完成] 0 条路径存活。请确认新地址输入无误，或调大首次扫描的深度/偏移后重新初扫。"
                                )
                            } else {
                                format!(
                                    "[第 {rounds} 轮交叉过滤完成] 剩余 {count} 条跨重启存活路径！可点击“加入动态监视”并导出为长期有效的 .utt 工程表。"
                                )
                            };
                        }
                    }
                    Err(err) => {
                        self.ptr_scan_status = format!("交叉过滤失败: {err}");
                    }
                },
                BgTaskResult::AobScan {
                    module_name,
                    matches,
                } => match matches {
                    Ok(addrs) => {
                        let count = addrs.len();
                        self.aob_matches = addrs;
                        self.aob_status = format!(
                            "特征码扫描完成：在模块 {module_name} 中命中 {count} 个匹配地址"
                        );
                    }
                    Err(e) => {
                        self.aob_status = format!("扫描模块 {module_name} 内存出错: {e}");
                    }
                },
            }
            if !self.bg_task_busy.load(Ordering::Acquire) {
                self.pump_anchor_queue();
            }
        }

        // 专家扫描结果页每 500ms 实时回读当前页值（跳过全量快照态及空闲模拟态）
        if self.ui_mode == 1
            && self.expert_tab == 1
            && !self.expert_scan_busy.load(Ordering::Acquire)
            && self.expert_backend.result_count() > 0
            && !self.expert_backend.is_snapshot_mode()
            && self.last_expert_live_poll.elapsed() >= Duration::from_millis(500)
        {
            self.last_expert_live_poll = Instant::now();
            let offset = self.expert_scan_page * EXPERT_PAGE_SIZE;
            self.scan_results = self
                .expert_backend
                .get_results_page_live(offset, EXPERT_PAGE_SIZE);
        }
    }

    fn set_game_speed(&mut self, speed: f64) {
        self.speedhack_speed = speed;
        if self.speedhack_active {
            self.speedhack_worker.request_speed(speed);
            self.speedhack_status = format!("正在同步目标倍率: {speed:.2}x...");
        } else {
            self.speedhack_status = format!("当前预设倍率: {speed:.2}x (未连接目标进程)");
            self.status = format!("SpeedHack 未连接目标进程，当前预设: {speed:.2}x");
        }
    }

    fn toggle_speedhack_attach(&mut self) {
        let Some(details) = &self.details else {
            self.speedhack_status = String::from("未连接目标进程，无法启动时间拦截");
            self.status = String::from("未连接目标进程");
            return;
        };

        let pid = details.identity.pid;

        // 若当前已经连接并注入了同一进程，则异步断开
        if self.speedhack_active && self.speedhack_injected_pid == Some(pid) {
            self.speedhack_active = false;
            self.speedhack_status = String::from("正在停止时间拦截并断开连接...");
            self.speedhack_worker.disconnect();
            return;
        }

        if details.identity.architecture != Architecture::X64 {
            self.speedhack_status = String::from(
                "SpeedHack 代理 DLL 当前仅支持 x64 进程，不支持注入 32 位 (x86 WOW64) 目标",
            );
            self.status = self.speedhack_status.clone();
            return;
        }

        // 查找 speedhack_agent.dll
        let mut dll_path = std::env::current_exe().unwrap_or_default();
        dll_path.pop();
        dll_path.push("speedhack_agent.dll");
        if !dll_path.exists() {
            dll_path = std::path::PathBuf::from("target/debug/speedhack_agent.dll");
        }

        // 为每个 PID 分配随机不可预测的非零 Session ID（若该 PID 已由本进程注入过则沿用同会话令牌）
        let session_id = *self
            .speedhack_sessions
            .entry(pid)
            .or_insert_with(|| generate_speedhack_session_id(pid));

        self.speedhack_status = format!("正在向 PID {pid} 注入并建立认证 IPC 会话...");
        self.speedhack_worker
            .connect(pid, dll_path, session_id, self.speedhack_speed);
    }

    fn toggle_cave_hook(&mut self, hook_idx: usize) {
        let Some(details) = &self.details else {
            self.status = String::from("未连接目标进程，无法修改目标内存");
            return;
        };
        if details.identity.architecture != Architecture::X64 {
            self.status = String::from("Code Cave Hook 与指令重定位当前仅支持 x64 进程，已中止");
            return;
        }
        let Ok(handle) = OwnedHandle::open_memory(details.identity.pid, true) else {
            self.status = String::from("无法以写入权限打开目标进程句柄");
            return;
        };

        if let Some(item) = self.cave_hooks.get_mut(hook_idx) {
            if item.hook.is_applied {
                if let Err(e) = item.hook.revert(&handle) {
                    self.status = format!("还原 Hook 失败: {}", e);
                } else {
                    self.status = format!("已成功还原挂钩项 '{}'", item.description);
                }
            } else {
                if let Err(e) = item.hook.apply(&handle) {
                    self.status = format!("应用 Code Cave Hook 失败: {}", e);
                } else {
                    let cave_addr = item.hook.cave_address.unwrap_or(0);
                    self.status = format!(
                        "Code Cave Hook 已生效！跳板写入 0x{:X}，代码洞位于 0x{:X}",
                        item.hook.target_address, cave_addr
                    );
                }
            }
        }
    }

    fn delete_selected_table(&mut self) {
        if let Some(idx) = self.selected_table_idx
            && idx < self.saved_tables.len()
        {
            let removed = self.saved_tables.remove(idx);
            self.selected_table_idx = if self.saved_tables.is_empty() {
                None
            } else {
                Some(idx.saturating_sub(1).min(self.saved_tables.len() - 1))
            };
            self.table_status_message = format!("[移除] 已从列表中移除工程 [{}]", removed.title);
        }
    }

    fn sync_freeze_daemon(&mut self) {
        self.sync_runtime_daemon();
    }

    pub(crate) fn sync_runtime_daemon(&mut self) {
        let target_pid = self.details.as_ref().map(|d| d.identity.pid);
        if self.last_daemon_target_pid != target_pid {
            self.last_daemon_target_pid = target_pid;
            let attached = self.details.as_ref().map(|d| AttachedTarget {
                pid: d.identity.pid,
                architecture: d.identity.architecture,
                pointer_width: d.pointer_width,
                modules: d.modules.clone(),
            });
            self.runtime_daemon.sync_target(attached);
            self.last_freeze_sig = None;
            self.last_daemon_guardian_sig = None;
            self.last_daemon_sentinel_sig = None;
            self.last_daemon_patches_sig = None;
        }

        if let Some(details) = &self.details {
            let watch_sig: FreezeSig = (
                details.identity.pid,
                self.watch_entries
                    .iter()
                    .map(|w| {
                        (
                            w.id,
                            w.frozen,
                            w.freeze_value.clone(),
                            format_address_target(&w.target),
                        )
                    })
                    .collect(),
            );
            if self.last_freeze_sig.as_ref() != Some(&watch_sig) {
                self.last_freeze_sig = Some(watch_sig);
                self.runtime_daemon
                    .sync_watch_entries(self.watch_entries.clone());
            }
        } else {
            self.last_freeze_sig = None;
            self.freeze_daemon_status = String::from("未连接目标进程");
        }

        let guardian_sig: GuardianSyncSig = (
            self.guardian_enabled,
            self.guardian_configured,
            format_address_target(&self.guardian_config.current_health_target),
            self.guardian_config
                .max_health_target
                .as_ref()
                .map(format_address_target)
                .unwrap_or_default(),
            self.guardian_config.trigger_threshold_percent.to_bits(),
            self.guardian_config.health_type,
            self.guardian_config.fallback_health_value.clone(),
        );
        if self.last_daemon_guardian_sig.as_ref() != Some(&guardian_sig) {
            self.last_daemon_guardian_sig = Some(guardian_sig);
            self.runtime_daemon.sync_guardian(
                self.guardian_enabled,
                self.guardian_configured,
                self.guardian_config.clone(),
            );
        }

        let sentinel_sig: SentinelSyncSig = (
            self.sentinel_polling_enabled,
            self.auto_kill_target,
            self.sentinel_config.target_pointer_path.to_string(),
            self.sentinel_config.health_offset,
            self.sentinel_config.max_health_offset,
            self.sentinel_config
                .player_pointer_path
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default(),
            self.sentinel_config.kill_value_str.clone(),
        );
        if self.last_daemon_sentinel_sig.as_ref() != Some(&sentinel_sig) {
            self.last_daemon_sentinel_sig = Some(sentinel_sig);
            self.runtime_daemon.sync_sentinel(
                self.sentinel_polling_enabled,
                self.auto_kill_target,
                self.sentinel_config.clone(),
            );
        }

        let patches_sig: Vec<(u64, bool)> = self
            .aob_patches
            .iter()
            .map(|p| (p.address, p.is_applied))
            .collect();
        if self.last_daemon_patches_sig.as_ref() != Some(&patches_sig) {
            self.last_daemon_patches_sig = Some(patches_sig);
            self.runtime_daemon.sync_patches(self.aob_patches.clone());
        }

        if self.last_daemon_speed_active != Some(self.speedhack_active) {
            self.last_daemon_speed_active = Some(self.speedhack_active);
            self.runtime_daemon
                .sync_speedhack_active(self.speedhack_active);
        }

        let engine_type = self
            .details
            .as_ref()
            .map(|d| EngineDetector::detect_with_exe_path(&d.modules, Some(&d.identity.exe_path)))
            .unwrap_or(EngineType::NativeWin32);
        let route = if self.ui_mode == 1 && self.expert_tab == 1 {
            ActiveCaptureRoute::ExpertScanner
        } else if self.ui_mode == 0 && self.wizard_submode == 2 {
            ActiveCaptureRoute::CoordinateRadar
        } else if self.ui_mode == 0 && self.wizard_submode == 1 && self.wizard_unknown_scene != 0 {
            ActiveCaptureRoute::DifferentialRadar
        } else {
            ActiveCaptureRoute::ActionScan
        };

        let hk_hint = format!(
            "{} 首采 | {} 减 | {} 增 | {} 未变 | {} 撤销",
            self.capture_profile
                .hotkey_for(CaptureAction::SnapshotInitial)
                .map(|h| h.to_string())
                .unwrap_or_default(),
            self.capture_profile
                .hotkey_for(CaptureAction::FilterDecreased)
                .map(|h| h.to_string())
                .unwrap_or_default(),
            self.capture_profile
                .hotkey_for(CaptureAction::FilterIncreased)
                .map(|h| h.to_string())
                .unwrap_or_default(),
            self.capture_profile
                .hotkey_for(CaptureAction::FilterUnchanged)
                .map(|h| h.to_string())
                .unwrap_or_default(),
            self.capture_profile
                .hotkey_for(CaptureAction::UndoLastScan)
                .map(|h| h.to_string())
                .unwrap_or_default(),
        );

        let cap_cfg = CaptureRoutingConfig {
            route,
            wizard_is_known_tab: self.ui_mode == 0 && self.wizard_submode == 0,
            preset: self.wizard_preset,
            custom_types: self.effective_wizard_types(engine_type),
            alignment_step: None,
            active_codec: self.active_wizard_codec(),
            exact_input: self.action_exact_input.clone(),
            diff_target: self.diff_target_type,
            coord_precision: self.coord_precision,
            expert_identity: self.details.as_ref().map(|d| d.identity.clone()),
            expert_scan_mode: self.expert_scan_mode,
            expert_value_type: self.scan_value_type,
            expert_filter: self.scan_filter,
            expert_value_input: self.scan_value_input.clone(),
            expert_value2_input: self.scan_value2_input.clone(),
            expert_mapped_memory: self.expert_mapped_memory,
            expert_codec: self.parse_active_codec_from_ui().ok().flatten(),
            hotkey_bar_hint: hk_hint.clone(),
        };
        self.runtime_daemon.sync_capture_config(cap_cfg);
        if !self.action_view.is_active && self.coord_step == 0 && self.diff_view.step == 0 {
            self.runtime_daemon.update_overlay_idle_hint(format!(
                "[{}] 待命 | {}",
                route.label(),
                hk_hint
            ));
        }
    }

    pub(crate) fn poll_runtime_daemon(&mut self) {
        let snap = self.runtime_daemon.take_status_snapshot();
        if self.details.is_some() {
            self.freeze_daemon_status = snap.freeze_daemon_status;
        }
        if let Some(msg) = snap.guardian_status {
            self.guardian_status = msg;
        }
        if let Some(msg) = snap.sentinel_status {
            self.sentinel_status = msg;
        }
        if let Some(target_snap) = snap.target_snapshot {
            self.target_snapshot = target_snap;
        }

        for ev in self.runtime_daemon.drain_ui_sync() {
            match ev {
                DaemonUiSync::WatchFrozenChanged {
                    entry_id,
                    frozen,
                    status,
                } => {
                    if let Some(entry) = self.watch_entries.iter_mut().find(|w| w.id == entry_id) {
                        entry.frozen = frozen;
                    }
                    self.status = status;
                }
                DaemonUiSync::GuardianEnabledChanged { enabled, status } => {
                    self.guardian_enabled = enabled;
                    self.status = status;
                }
                DaemonUiSync::PatchStateChanged {
                    patch_index,
                    is_applied,
                    status,
                } => {
                    if let Some(patch) = self.aob_patches.get_mut(patch_index) {
                        patch.is_applied = is_applied;
                    }
                    self.aob_status = status.clone();
                    self.status = status;
                }
                DaemonUiSync::SpeedRequested { speed, status } => {
                    self.speedhack_speed = speed;
                    self.speedhack_status = status.clone();
                    self.status = status;
                }
                DaemonUiSync::PauseStateChanged { paused, status } => {
                    self.status = if paused {
                        format!("[暂停采样中] {status}")
                    } else {
                        status
                    };
                }
                DaemonUiSync::ActionScanSnapshot(mut view) => {
                    if view.status.is_empty() {
                        view.status = self.action_view.status.clone();
                    } else {
                        self.status = view.status.clone();
                    }
                    self.action_view = view;
                }
                DaemonUiSync::DiffRadarSnapshot(view) => {
                    self.status = view.status.clone();
                    self.diff_view = view;
                }
                DaemonUiSync::CoordRadarSnapshot(CoordRadarUiSnapshot {
                    step,
                    can_undo,
                    candidates,
                    status,
                }) => {
                    self.coord_step = step;
                    self.coord_can_undo = can_undo;
                    if let Some(first) = candidates.first() {
                        let keep_existing = self.coord_active_address.and_then(|cur_addr| {
                            candidates.iter().find(|c| {
                                c.address == cur_addr && c.precision == self.coord_active_precision
                            })
                        });
                        let chosen = keep_existing.unwrap_or(first);
                        self.coord_active_address = Some(chosen.address);
                        self.coord_active_precision = chosen.precision;
                        self.coord_current_val = Some(chosen.active_coord);
                        self.coord_current_raw_f64 = Some(chosen.active_raw_f64);
                    } else if step <= 1 {
                        self.coord_active_address = None;
                        self.coord_current_val = None;
                        self.coord_current_raw_f64 = None;
                    }
                    self.coord_candidates = candidates;
                    self.coord_status = status.clone();
                    self.status = status;
                }
                DaemonUiSync::ExpertScanUpdated { summary } => {
                    self.expert_scan_page = 0;
                    self.refresh_expert_scan_page();
                    self.scan_summary_text = summary.clone();
                    self.status = summary;
                }
                DaemonUiSync::StatusNotice(msg) => {
                    self.status = msg;
                }
                DaemonUiSync::ForwardToUi(action) => {
                    self.handle_ui_forwarded_hotkey(action);
                }
            }
        }
    }

    fn execute_aob_scan(&mut self) {
        let Some(details) = &self.details else {
            self.aob_status = String::from("错误：请先连接目标游戏进程");
            return;
        };

        let pattern = match Pattern::parse(&self.aob_pattern_input) {
            Ok(p) => p,
            Err(e) => {
                self.aob_status = format!("特征码格式错误: {e}");
                return;
            }
        };

        let selected_mod = details
            .modules
            .iter()
            .find(|m| m.name.eq_ignore_ascii_case(&self.selected_module_name))
            .or_else(|| details.modules.first())
            .cloned();

        let Some(module) = selected_mod else {
            self.aob_status = String::from("未找到有效的目标模块进行特征码扫描");
            return;
        };

        let pid = details.identity.pid;
        let module_name = module.name.clone();
        let Some((tx, busy, _cancel)) = self.begin_bg_task(format!("AOB 扫描 {module_name}..."))
        else {
            self.aob_status = String::from("已有后台扫描任务正在执行，请等待或点击取消");
            return;
        };

        self.aob_status = format!("正在后台扫描模块 {module_name} 中的特征码...");
        std::thread::Builder::new()
            .name("UniversalTrainer-AobScan".into())
            .spawn(move || {
                let matches = OwnedHandle::open_memory(pid, false)
                    .map_err(|e| format!("打开进程读取失败: {e}"))
                    .and_then(|handle| {
                        scan_module(&handle, &module, &pattern).map_err(|e| e.to_string())
                    });
                busy.store(false, Ordering::Release);
                let _ = tx.send(BgTaskResult::AobScan {
                    module_name,
                    matches,
                });
            })
            .ok();
    }

    /// 自动反编译单条完整 x64 指令边界并部署 NOP 补丁（绝不盲目覆盖固定 5 字节）
    fn apply_nop_patch_at(&mut self, address: u64) {
        let Some(details) = &self.details else {
            self.aob_status = String::from("请先连接目标进程");
            return;
        };
        if details.identity.architecture != Architecture::X64 {
            self.aob_status = String::from(
                "当前目标为非 x64 (如 32 位 x86 WOW64) 进程：反编译指令边界器与代码补丁仅支持 x64 目标，已中止以免损坏指令",
            );
            return;
        }

        let handle = match OwnedHandle::open_memory(details.identity.pid, true) {
            Ok(h) => h,
            Err(e) => {
                self.aob_status = format!("打开可写句柄失败: {e}");
                return;
            }
        };

        let peek = match handle.read_memory(address, 16) {
            Ok(b) => b,
            Err(e) => {
                self.aob_status = format!("读取目标指令字节失败: {e}");
                return;
            }
        };

        let preamble = match InstructionDecoder::decode_preamble(&peek, address, 1) {
            Ok(p) => p,
            Err(e) => {
                self.aob_status = format!("反编译识别指令长度失败，已中止以免截断下一条指令: {e}");
                return;
            }
        };
        let exact_len = preamble.total_len;
        let original_bytes = preamble.original_bytes;

        let mut patch = CodePatch::new_nop(address, original_bytes);
        match patch.apply(&handle) {
            Ok(()) => {
                self.aob_status = format!(
                    "[补丁生效] 自动识别指令长度 {exact_len} 字节并在 0x{address:016X} 写入 NOP",
                );
                self.aob_patches.push(patch);
            }
            Err(e) => {
                self.aob_status = format!("应用代码补丁失败: {e}");
            }
        }
    }

    fn reapply_code_patch(&mut self, patch_idx: usize) {
        let Some(details) = &self.details else {
            return;
        };
        if patch_idx >= self.aob_patches.len() {
            return;
        }
        let handle = match OwnedHandle::open_memory(details.identity.pid, true) {
            Ok(h) => h,
            Err(e) => {
                self.aob_status = format!("打开句柄失败: {e}");
                return;
            }
        };
        let patch = &mut self.aob_patches[patch_idx];
        match patch.apply(&handle) {
            Ok(()) => {
                self.aob_status = format!(
                    "[补丁重新应用] 0x{:016X} 已恢复生效 ({} 字节)",
                    patch.address,
                    patch.patched_bytes.len()
                );
            }
            Err(e) => {
                self.aob_status = format!("重新应用补丁失败: {e}");
            }
        }
    }

    fn revert_code_patch(&mut self, patch_idx: usize) {
        let Some(details) = &self.details else {
            return;
        };
        if patch_idx >= self.aob_patches.len() {
            return;
        }

        let handle = match OwnedHandle::open_memory(details.identity.pid, true) {
            Ok(h) => h,
            Err(e) => {
                self.aob_status = format!("打开句柄失败: {e}");
                return;
            }
        };

        let patch = &mut self.aob_patches[patch_idx];
        match patch.revert(&handle) {
            Ok(()) => {
                self.aob_status = format!("[补丁还原] 0x{:016X} 指令已恢复原样", patch.address);
            }
            Err(e) => {
                self.aob_status = format!("还原补丁失败: {e}");
            }
        }
    }

    fn sync_hotkey_bindings(&mut self) {
        let mut candidate_bindings = Vec::new();
        for entry in &self.watch_entries {
            if let Some(hk) = entry.hotkey {
                candidate_bindings.push(HotkeyBinding {
                    hotkey: hk,
                    action: HotkeyAction::ToggleFreeze { entry_id: entry.id },
                    description: entry.description.clone(),
                    enabled: true,
                });
            }
        }

        // 代码补丁按 F9, F10, F11, F12 顺延绑定，避免与监视项 F1..F4、守护 F2、变速 F5..F8 冲突
        let patch_f_keys = [9u8, 10, 11, 12];
        for (idx, _patch) in self.aob_patches.iter().enumerate() {
            if let Some(&f_num) = patch_f_keys.get(idx)
                && let Some(hk) = Hotkey::f_key(f_num)
            {
                candidate_bindings.push(HotkeyBinding {
                    hotkey: hk,
                    action: HotkeyAction::TogglePatch { patch_index: idx },
                    description: format!("代码补丁 #{}", idx + 1),
                    enabled: true,
                });
            }
        }

        // 保留系统战斗快捷键：NumPad 3 单体清零, F2 生命守护
        if let Some(hk) = Hotkey::numpad(3) {
            candidate_bindings.push(HotkeyBinding {
                hotkey: hk,
                action: HotkeyAction::ExecuteTargetKill,
                description: String::from("清零当前目标生命值 (单体目标生命值置零)"),
                enabled: true,
            });
        }
        if let Some(hk) = Hotkey::f_key(2) {
            candidate_bindings.push(HotkeyBinding {
                hotkey: hk,
                action: HotkeyAction::ToggleGodMode,
                description: String::from("生命值自动维持开关"),
                enabled: true,
            });
        }

        // Code Cave Hook 热键绑定
        for (idx, item) in self.cave_hooks.iter().enumerate() {
            if let Some(hk) = item.hotkey {
                candidate_bindings.push(HotkeyBinding {
                    hotkey: hk,
                    action: HotkeyAction::Custom(format!("cave_hook_{}", idx)),
                    description: format!("Hook: {}", item.description),
                    enabled: true,
                });
            }
        }

        // 变速快捷键: F5: 0.5x, F6: 1.0x, F7: 2.0x, F8: 0.0x (Pause)
        for (f_num, action_name, desc) in [
            (5u8, "speed_0_5", "变速齿轮: 0.5x 减速"),
            (6, "speed_1_0", "变速齿轮: 1.0x 原速"),
            (7, "speed_2_0", "变速齿轮: 2.0x 双倍速"),
            (8, "speed_pause", "变速齿轮: 0.0x 暂停时钟"),
        ] {
            if let Some(hk) = Hotkey::f_key(f_num) {
                candidate_bindings.push(HotkeyBinding {
                    hotkey: hk,
                    action: HotkeyAction::Custom(String::from(action_name)),
                    description: String::from(desc),
                    enabled: true,
                });
            }
        }

        // 游戏内免切屏后台采集快捷键：由 CaptureHotkeyProfile 生成，直接由 BackgroundRuntime 后台执行
        candidate_bindings.extend(self.capture_profile.to_bindings());

        // 检测并剔除热键冲突，杜绝单按键双触发
        let mut seen = HashSet::new();
        let mut conflicts = Vec::new();
        let mut unique_bindings = Vec::with_capacity(candidate_bindings.len());
        for b in candidate_bindings {
            let key = (b.hotkey.vkey, b.hotkey.ctrl, b.hotkey.alt, b.hotkey.shift);
            if seen.insert(key) {
                unique_bindings.push(b);
            } else {
                conflicts.push(format!("{}({})", b.hotkey, b.description));
            }
        }

        let new_sig: Vec<(u16, bool, bool, bool, String)> = unique_bindings
            .iter()
            .map(|b| {
                (
                    b.hotkey.vkey,
                    b.hotkey.ctrl,
                    b.hotkey.alt,
                    b.hotkey.shift,
                    b.description.clone(),
                )
            })
            .collect();
        if self.last_hotkey_sig.as_ref() == Some(&new_sig) {
            return;
        }
        self.last_hotkey_sig = Some(new_sig);

        self.hotkey_status = if conflicts.is_empty() {
            format!(
                "[热键守护运行中] 活跃绑定 {} 项无冲突快捷键 (游戏内免切屏即时生效)",
                unique_bindings.len()
            )
        } else {
            format!(
                "[热键存在冲突已忽略重复] 生效 {} 项；冲突项: {}",
                unique_bindings.len(),
                conflicts.join(", ")
            )
        };

        self.runtime_daemon.set_hotkey_bindings(unique_bindings);
    }

    fn apply_guardian_config_from_ui(&mut self) -> Result<(), String> {
        let cur = parse_address_target(&self.guardian_cur_target_text)?;
        let max_t = if self.guardian_max_target_text.trim().is_empty() {
            None
        } else {
            Some(parse_address_target(&self.guardian_max_target_text)?)
        };
        self.guardian_config.current_health_target = cur;
        self.guardian_config.max_health_target = max_t;
        self.guardian_configured = true;
        Ok(())
    }

    fn apply_sentinel_config_from_ui(&mut self) -> Result<(), String> {
        let target_addr = parse_address_target(&self.sentinel_ptr_text)?;
        let AddressTarget::Dynamic(path) = target_addr else {
            return Err(
                "目标实体指针必须为 模块+RVA 指针路径格式 (如 Game.exe+0x1000 -> +0x28)".into(),
            );
        };
        let hp_off = parse_hex_or_dec_i64(&self.sentinel_health_off_text)?;
        let max_hp_off = if self.sentinel_max_health_off_text.trim().is_empty() {
            None
        } else {
            Some(parse_hex_or_dec_i64(&self.sentinel_max_health_off_text)?)
        };
        let player_path = if self.sentinel_player_ptr_text.trim().is_empty() {
            None
        } else if let AddressTarget::Dynamic(p) =
            parse_address_target(&self.sentinel_player_ptr_text)?
        {
            Some(p)
        } else {
            return Err("玩家防自杀指针须为 模块+RVA 指针路径格式".into());
        };
        self.sentinel_config.target_pointer_path = path;
        self.sentinel_config.health_offset = hp_off;
        self.sentinel_config.max_health_offset = max_hp_off;
        self.sentinel_config.player_pointer_path = player_path;
        Ok(())
    }

    fn probe_sentinel_once(&mut self) {
        let Some(details) = &self.details else {
            self.sentinel_status = String::from("未连接目标进程");
            return;
        };
        let pid = details.identity.pid;
        let modules = details.modules.clone();
        let pw = details.pointer_width;
        let sentinel = TargetSentinel::new(self.sentinel_config.clone());
        let auto_kill = self.auto_kill_target;

        let Some(handle) = Self::ensure_write_handle_slot(&mut self.cached_write_handle, pid)
        else {
            return;
        };
        match sentinel.inspect_target_live(handle, &modules, pw) {
            Ok(snapshot) => {
                let is_safe = snapshot.is_safe_to_kill;
                let hp_str = snapshot.current_health.clone();
                let addr = snapshot.entity_address;
                if auto_kill && is_safe {
                    let _ = sentinel.execute_kill_live(handle, &modules, pw);
                    self.sentinel_status =
                        format!("[自动清零生效中] 检测到锁定目标 0x{addr:016X}，生命值已置零");
                } else {
                    self.sentinel_status = format!(
                        "[锁定目标] 实体: 0x{addr:016X} | 生命: {hp_str} | 安全状态: {}",
                        if is_safe {
                            "非自身 (安全)"
                        } else {
                            "自身实体 (已保护)"
                        }
                    );
                }
                self.target_snapshot = Some(snapshot);
            }
            Err(SentinelError::NoTargetLocked) => {
                self.target_snapshot = None;
                self.sentinel_status = String::from("未锁定目标 (指针为空)");
            }
            Err(e) => {
                self.target_snapshot = None;
                self.sentinel_status = format!("探测目标失败: {e}");
            }
        }
    }

    fn trigger_target_kill(&mut self) {
        let Some(details) = &self.details else {
            self.sentinel_status = String::from("未连接目标进程");
            return;
        };

        let handle = match OwnedHandle::open_memory(details.identity.pid, true) {
            Ok(h) => h,
            Err(e) => {
                self.sentinel_status = format!("打开进程句柄失败: {e}");
                return;
            }
        };

        let sentinel = TargetSentinel::new(self.sentinel_config.clone());
        match sentinel.execute_kill_live(&handle, &details.modules, details.pointer_width) {
            Ok(snapshot) => {
                self.sentinel_status = format!(
                    "[修改成功] 已将目标 0x{:016X} 生命值清零",
                    snapshot.entity_address
                );
                self.status = String::from("[单体修改] 已将当前锁定目标生命值置零");
                self.target_snapshot = Some(snapshot);
            }
            Err(SentinelError::SuicidePrevented) => {
                self.sentinel_status =
                    String::from("[安全拦截] 检测到目标实体等于玩家自身，已拦截写入操作");
                self.status = String::from("[安全拦截] 目标为玩家自身，已阻止误修改自身！");
            }
            Err(SentinelError::NoTargetLocked) => {
                self.sentinel_status = String::from("未锁定目标：当前目标指针为空");
            }
            Err(e) => {
                self.sentinel_status = format!("写入失败: {e}");
            }
        }
    }

    fn handle_ui_forwarded_hotkey(&mut self, action: HotkeyAction) {
        if let HotkeyAction::Custom(cmd) = action
            && let Some(idx_str) = cmd.strip_prefix("cave_hook_")
            && let Ok(idx) = idx_str.parse::<usize>()
        {
            self.toggle_cave_hook(idx);
        }
    }
}

impl eframe::App for TrainerApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        ui_shell::render_app(self, ui);
    }
}

pub fn run() -> eframe::Result<()> {
    let mut options = eframe::NativeOptions::default();
    options.viewport.inner_size = Some(egui::vec2(1200.0, 780.0));
    options.viewport.min_inner_size = Some(egui::vec2(920.0, 620.0));
    eframe::run_native(
        "UniversalTrainer",
        options,
        Box::new(|creation_context| {
            setup_custom_fonts(&creation_context.egui_ctx);
            setup_theme(&creation_context.egui_ctx);
            let app = TrainerApp::new();
            app.runtime_daemon
                .set_egui_context(creation_context.egui_ctx.clone());
            Ok(Box::new(app))
        }),
    )
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_font_api() {
        let ctx = egui::Context::default();
        setup_custom_fonts(&ctx);
        let mut output = ctx.run_ui(Default::default(), |ctx| {
            ctx.fonts(|_f| {
                println!("Fonts initialized and built successfully!");
            });
        });
        output.textures_delta.clear();
    }

    #[test]
    fn test_process_filtering() {
        let processes = vec![
            ProcessSummary {
                pid: 1001,
                name: "helper-target.exe".to_string(),
            },
            ProcessSummary {
                pid: 1002,
                name: "steam.exe".to_string(),
            },
            ProcessSummary {
                pid: 2003,
                name: "HelperService.exe".to_string(),
            },
            ProcessSummary {
                pid: 5000,
                name: "game_x64.exe".to_string(),
            },
        ];

        // 1. 空查询匹配全部
        let all = TrainerApp::filter_processes(&processes, "");
        assert_eq!(all.len(), 4);

        // 2. 忽略大小写进程名匹配
        let helper = TrainerApp::filter_processes(&processes, "helper");
        assert_eq!(helper.len(), 2);
        assert_eq!(helper[0].0, 1001);
        assert_eq!(helper[1].0, 2003);

        // 3. PID 字符串匹配
        let by_pid = TrainerApp::filter_processes(&processes, "2003");
        assert_eq!(by_pid.len(), 1);
        assert_eq!(by_pid[0].1, "HelperService.exe");

        // 4. 无匹配项
        let none = TrainerApp::filter_processes(&processes, "nonexistent");
        assert!(none.is_empty());
    }

    #[test]
    fn test_theme_api() {
        let ctx = egui::Context::default();
        setup_theme(&ctx);
        let frame = theme::card_frame();
        let _ = frame;
    }

    #[test]
    fn test_process_panel_stable_width_on_input() {
        let ctx = egui::Context::default();
        setup_theme(&ctx);
        setup_custom_fonts(&ctx);

        let mut app_test = TrainerApp::new();
        app_test.processes = vec![
      ProcessSummary {
        pid: 1001,
        name: "Normal.exe".to_string(),
      },
      ProcessSummary {
        pid: 1002,
        name: "A_Super_Ultra_Long_Process_Name_From_Some_Game_Directory_With_Many_Subfolders_Shipping_Binaries_Win64_GameClient.exe".to_string(),
      },
    ];

        let mut widths_test = Vec::new();
        for frame_idx in 0..20 {
            if frame_idx == 3 {
                app_test.process_filter = "Super".to_string();
            } else if frame_idx == 12 {
                app_test.process_filter.clear();
            }

            let raw_input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1200.0, 800.0),
                )),
                ..Default::default()
            };
            let mut output = ctx.run_ui(raw_input, |ctx| {
                egui::CentralPanel::default().show(ctx, |root_ui| {
                    egui::Panel::left("ptest")
                        .resizable(true)
                        .default_size(270.0)
                        .size_range(200.0..=420.0)
                        .show(root_ui, |ui| {
                            let has_filter = !app_test.process_filter.is_empty();
                            ui.horizontal(|ui| {
                                if has_filter {
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui
                                                .button("×")
                                                .on_hover_text("清空搜索过滤")
                                                .clicked()
                                            {
                                                app_test.process_filter.clear();
                                            }
                                            let edit_w = ui.available_width().max(40.0);
                                            let text_edit = egui::TextEdit::singleline(
                                                &mut app_test.process_filter,
                                            )
                                            .hint_text(" 搜索进程名或 PID...")
                                            .desired_width(edit_w)
                                            .clip_text(true);
                                            ui.add(text_edit);
                                        },
                                    );
                                } else {
                                    let edit_w = ui.available_width().max(40.0);
                                    let text_edit =
                                        egui::TextEdit::singleline(&mut app_test.process_filter)
                                            .hint_text(" 搜索进程名或 PID...")
                                            .desired_width(edit_w)
                                            .clip_text(true);
                                    ui.add(text_edit);
                                }
                            });

                            let matched = TrainerApp::filter_processes(
                                &app_test.processes,
                                &app_test.process_filter,
                            );
                            egui::ScrollArea::vertical()
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    for (pid, name) in matched {
                                        let text = format!("{} (PID {})", name, pid);
                                        let _ = ui
                                            .add(egui::Button::selectable(false, text).truncate());
                                    }
                                });
                        });
                });
            });
            output.textures_delta.clear();
            let state = egui::containers::panel::PanelState::load(&ctx, egui::Id::new("ptest"));
            widths_test.push(state.map(|s| s.outer_rect.width()).unwrap_or(0.0));
        }

        for (idx, w) in widths_test.iter().enumerate() {
            assert_eq!(
                *w, 270.0,
                "Frame {}: Panel width must remain exactly 270.0, found {}",
                idx, w
            );
        }
    }

    #[test]
    fn test_apply_selected_table_resolves_real_pointer_and_validates_target() {
        let pid = std::process::id();
        let details = ProcessManager::inspect(pid).expect("inspect self");
        let handle = OwnedHandle::open_memory(pid, true).expect("open self");
        let module = details.modules.first().expect("main module").clone();

        // 在当前进程内构建真实两级指针测试数据：ptr_slot -> value_slot (1337)
        let mut boxed_val: i32 = 1337;
        let val_addr = (&mut boxed_val as *mut i32) as u64;
        // 通过虚拟地址分配一页作为模块内不可修改替代不行——直接找一个可读数据，或者测试 Absolute + validate_for_target + 无法解析的真实指针链
        // 使用当前进程可执行文件名创建匹配的 table 与不匹配的 table
        let mut bad_table = TrainerTable::new("WrongGame", "completely_different_game.exe");
        bad_table.target_architecture = Some(Architecture::X64);
        bad_table.entries.push(trainer_core::table::TableEntry {
            id: 1,
            description: "Fake".into(),
            target: AddressTarget::Absolute(val_addr),
            value_type: ValueType::Int32,
            codec: None,
            freeze_value: Some("999".into()),
            auto_freeze: true,
            preset_tag: None,
            hotkey: None,
            hook_config: None,
        });

        let mut app = TrainerApp::new();
        app.details = Some(details.clone());
        app.saved_tables.push(bad_table);
        app.selected_table_idx = Some(0);
        app.apply_selected_table_to_game();
        assert!(
            app.watch_entries.is_empty(),
            "mismatched exe_path must block table load"
        );
        assert!(app.table_status_message.contains("校验失败"));

        // 构造匹配当前进程名的 table：包含真实绝对地址 + 必定失败的坏指针链（不得被 dummy_read 伪造为成功！）
        let mut good_table = TrainerTable::new("SelfTest", &details.identity.exe_path);
        good_table.target_architecture = Some(details.identity.architecture);
        good_table.entries.push(trainer_core::table::TableEntry {
            id: 1,
            description: "RealAbs".into(),
            target: AddressTarget::Absolute(val_addr),
            value_type: ValueType::Int32,
            codec: None,
            freeze_value: Some("777".into()),
            auto_freeze: false,
            preset_tag: None,
            hotkey: None,
            hook_config: None,
        });
        good_table.entries.push(trainer_core::table::TableEntry {
            id: 2,
            description: "NullChain".into(),
            target: AddressTarget::Dynamic(PointerPath::new(&module.name, 0, vec![0x10, 0x20])),
            value_type: ValueType::Int32,
            codec: None,
            freeze_value: Some("777".into()),
            auto_freeze: true,
            preset_tag: None,
            hotkey: None,
            hook_config: None,
        });

        app.saved_tables = vec![good_table];
        app.selected_table_idx = Some(0);
        app.apply_selected_table_to_game();

        assert_eq!(app.watch_entries.len(), 2);
        assert_eq!(app.watch_entries[0].current_value.as_deref(), Some("1337"));
        // 坏指针链不得由 dummy_read 返回假地址，也不应盲目开启 frozen
        assert!(
            app.watch_entries[1]
                .current_value
                .as_deref()
                .is_some_and(|s| s.starts_with("未解析")),
            "failed pointer chain must report real failure: {:?}",
            app.watch_entries[1].current_value
        );
        assert!(!app.watch_entries[1].frozen);
        drop(handle);
    }

    #[test]
    fn test_hotkey_conflict_detection_and_nop_patch_no_duplicate() {
        let mut app = TrainerApp::new();
        // next_available_numpad 必须跳过系统保留的 NumPad 3
        let mut assigned = Vec::new();
        for id in 1..=8 {
            let hk = app.next_available_numpad().unwrap();
            assert_ne!(
                hk,
                Hotkey::numpad(3).unwrap(),
                "must never auto-assign reserved NumPad 3"
            );
            app.add_watch_entry(
                AddressTarget::Absolute(0x10000 + id * 4),
                format!("Item {id}"),
                ValueType::Int32,
            );
            assigned.push(hk);
        }

        // 手动制造一个与系统 F2 (ToggleGodMode) 冲突的 WatchEntry，验证冲突状态告警而非静默重叠
        app.watch_entries[0].hotkey = Hotkey::f_key(2);
        app.sync_hotkey_bindings();
        assert!(
            app.hotkey_status.contains("冲突"),
            "must detect F2 hotkey conflict: {}",
            app.hotkey_status
        );

        // 验证 apply_nop_patch_at 自动解码真实指令长度并避免重复 push
        let pid = std::process::id();
        let details = ProcessManager::inspect(pid).expect("self");
        let main_base = details.modules[0].base_address;
        app.details = Some(details);
        let handle = OwnedHandle::open_memory(pid, true).expect("open self");
        let fn_addr = trainer_core::hook::allocate_near_code_cave(&handle, main_base, 4096)
            .expect("alloc test code page");
        // 3 字节指令: sub [rdi+0x18], eax (29 47 18) + ret (C3)
        handle
            .write_memory(fn_addr, &[0x29, 0x47, 0x18, 0xC3])
            .unwrap();

        app.apply_nop_patch_at(fn_addr);
        assert_eq!(app.aob_patches.len(), 1);
        assert_eq!(
            app.aob_patches[0].patched_bytes.len(),
            3,
            "must auto-detect 3-byte instruction instead of blind 5 bytes"
        );
        assert_eq!(
            handle.read_memory(fn_addr, 4).unwrap(),
            vec![0x90, 0x90, 0x90, 0xC3]
        );

        app.revert_code_patch(0);
        assert!(!app.aob_patches[0].is_applied);
        assert_eq!(
            handle.read_memory(fn_addr, 4).unwrap(),
            vec![0x29, 0x47, 0x18, 0xC3]
        );

        // 热键切换重新应用时不得新增重复 CodePatch 项
        app.reapply_code_patch(0);
        assert_eq!(app.aob_patches.len(), 1);
        assert!(app.aob_patches[0].is_applied);
        assert_eq!(
            handle.read_memory(fn_addr, 4).unwrap(),
            vec![0x90, 0x90, 0x90, 0xC3]
        );

        let _ = trainer_core::hook::free_code_cave(&handle, fn_addr);
    }

    #[test]
    fn test_expert_mode_tabs_layout_and_scroll_at_min_size() {
        let ctx = egui::Context::default();
        setup_theme(&ctx);
        setup_custom_fonts(&ctx);

        let mut app = TrainerApp::new();
        let pid = std::process::id();
        app.details = Some(ProcessManager::inspect(pid).expect("inspect self"));
        app.selected_pid = Some(pid);
        app.ui_mode = 1; // 专家逆向模式

        // 填充扫描结果、AOB 命中与监视项，验证真实负载下的布局与滚动
        app.expert_total_results = 25;
        app.scan_results = (0..25)
            .map(|i| ScanResult {
                address: 0x0001_4000_0000 + i * 4,
                value: Some((100 + i).to_string()),
            })
            .collect();
        app.aob_matches = (0..8).map(|i| 0x7FF6_0000_1000 + i * 16).collect();
        app.add_watch_entry(
            AddressTarget::Absolute(0x0001_4000_0000),
            "测试条目 A".into(),
            ValueType::Int32,
        );
        app.add_watch_entry(
            AddressTarget::Dynamic(PointerPath::new("Game.exe", 0x1000, vec![0x10, 0x28])),
            "测试指针链 B".into(),
            ValueType::Float32,
        );

        // 同时测试最小窗口 (920x620) 与默认宽屏 (1280x800，覆盖 Tab 1 左右分屏)
        let mut sim_time = 0.0_f64;
        for (w, h) in [(920.0_f32, 620.0_f32), (1280.0_f32, 800.0_f32)] {
            let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(w, h));
            for tab in 0..5 {
                app.expert_tab = tab;
                app.last_expert_scroll_metrics = None;

                for frame in 0..6 {
                    sim_time += 0.05;
                    let mut raw_input = egui::RawInput {
                        screen_rect: Some(screen),
                        time: Some(sim_time),
                        ..Default::default()
                    };
                    // 在 Tab 0 模拟鼠标悬停于主工作区并向下滚轮滚动，验证确实能下拉
                    if tab == 0 && (2..=4).contains(&frame) {
                        raw_input
                            .events
                            .push(egui::Event::PointerMoved(egui::pos2(w * 0.65, 220.0)));
                        raw_input.events.push(egui::Event::MouseWheel {
                            unit: egui::MouseWheelUnit::Point,
                            delta: egui::vec2(0.0, -180.0),
                            phase: egui::TouchPhase::Move,
                            modifiers: egui::Modifiers::NONE,
                        });
                    }
                    let mut output = ctx.run_ui(raw_input, |ui| {
                        ui_shell::render_app(&mut app, ui);
                    });
                    output.textures_delta.clear();
                }

                // 验证顶栏、底栏、状态栏都不超出视口边界
                let top_state =
                    egui::containers::panel::PanelState::load(&ctx, egui::Id::new("toolbar"))
                        .expect("toolbar panel must exist");
                assert!(
                    top_state.outer_rect.right() <= w + 1.0,
                    "({w}x{h}) Tab {tab}: toolbar overflowed right edge: {:?}",
                    top_state.outer_rect
                );

                let dock_state =
                    egui::containers::panel::PanelState::load(&ctx, egui::Id::new("bottom_dock"))
                        .expect("bottom_dock panel must be rendered");
                assert!(
                    dock_state.outer_rect.top() >= 38.0
                        && dock_state.outer_rect.bottom() <= h + 0.5
                        && dock_state.outer_rect.right() <= w + 1.0,
                    "({w}x{h}) Tab {tab}: bottom_dock out of viewport: {:?}",
                    dock_state.outer_rect
                );

                let footer_state =
                    egui::containers::panel::PanelState::load(&ctx, egui::Id::new("status_footer"))
                        .expect("status_footer must be rendered");
                assert!(
                    footer_state.outer_rect.bottom() <= h + 0.5
                        && footer_state.outer_rect.right() <= w + 1.0,
                    "({w}x{h}) Tab {tab}: status_footer out of viewport: {:?}",
                    footer_state.outer_rect
                );

                // Tab 0 专项硬断言：1) 内容高度大于视口且滚轮后 offset.y 真实递增；2) 水平方向零溢出
                if tab == 0 {
                    let (offset, content_size, inner_rect) = app
                        .last_expert_scroll_metrics
                        .expect("Tab 0 scroll metrics must be recorded");
                    assert!(
                        content_size.y > inner_rect.height(),
                        "({w}x{h}) Tab 0 content_size.y ({}) should exceed inner height ({})",
                        content_size.y,
                        inner_rect.height()
                    );
                    assert!(
                        offset.y > 40.0,
                        "({w}x{h}) Tab 0 ScrollArea did not scroll down on mouse wheel! offset.y={}",
                        offset.y
                    );
                    assert!(
                        content_size.x <= inner_rect.width() + 2.0,
                        "({w}x{h}) Tab 0 horizontal overflow detected: content_w={} > viewport_w={}",
                        content_size.x,
                        inner_rect.width()
                    );
                }

                // Tab 2 / Tab 4 也验证水平方向零溢出
                if tab == 2 || tab == 4 {
                    let (_offset, content_size, inner_rect) = app
                        .last_expert_scroll_metrics
                        .expect("Tab scroll metrics must be recorded");
                    assert!(
                        content_size.x <= inner_rect.width() + 2.0,
                        "({w}x{h}) Tab {tab} horizontal overflow: content_w={} > viewport_w={}",
                        content_size.x,
                        inner_rect.width()
                    );
                }
            }
        }

        // 测试底部手动添加条展开态、底部停靠栏折叠态、左侧边栏折叠态
        let min_screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(920.0, 620.0));
        app.expert_tab = 0;
        app.show_manual_add_bar = true;
        for _ in 0..2 {
            sim_time += 0.05;
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(min_screen),
                    time: Some(sim_time),
                    ..Default::default()
                },
                |ui| ui_shell::render_app(&mut app, ui),
            );
            output.textures_delta.clear();
        }

        app.bottom_dock_open = false;
        app.sidebar_open = false;
        for _ in 0..2 {
            sim_time += 0.05;
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(min_screen),
                    time: Some(sim_time),
                    ..Default::default()
                },
                |ui| ui_shell::render_app(&mut app, ui),
            );
            output.textures_delta.clear();
        }
        let collapsed =
            egui::containers::panel::PanelState::load(&ctx, egui::Id::new("bottom_dock_collapsed"))
                .expect("collapsed bottom dock must be rendered");
        assert!(collapsed.outer_rect.bottom() <= 620.5);
    }

    #[test]
    fn test_watch_entry_real_memory_read_and_write_once() {
        let mut app = TrainerApp::new();
        let pid = std::process::id();
        app.details = Some(ProcessManager::inspect(pid).expect("inspect self"));
        app.selected_pid = Some(pid);

        let mut target_val: i32 = 4242;
        let addr = (&mut target_val as *mut i32) as u64;

        // 1. 添加监视项应立刻读取真实内存值（不再硬编码 "100"）
        app.add_watch_entry(
            AddressTarget::Absolute(addr),
            "LiveHP".into(),
            ValueType::Int32,
        );
        assert_eq!(app.watch_entries.len(), 1);
        assert_eq!(app.watch_entries[0].current_value.as_deref(), Some("4242"));
        assert_eq!(app.watch_entries[0].freeze_value.as_deref(), Some("4242"));

        // 2. 修改目标值并执行单次写入，验证内存与 UI 显示同步更新
        let id = app.watch_entries[0].id;
        app.watch_entries[0].freeze_value = Some(String::from("9876"));
        app.write_watch_entry_once(id);
        assert_eq!(
            unsafe { std::ptr::read_volatile(&target_val) },
            9876,
            "write_watch_entry_once must update real process memory"
        );
        assert_eq!(app.watch_entries[0].current_value.as_deref(), Some("9876"));

        // 3. 外部修改内存值后，poll_watch_values 应自动回读最新值
        unsafe { std::ptr::write_volatile(&mut target_val, 13579) };
        app.last_watch_poll = Instant::now() - Duration::from_secs(1);
        app.poll_watch_values();
        assert_eq!(app.watch_entries[0].current_value.as_deref(), Some("13579"));
    }

    #[test]
    fn test_wizard_mode_submodes_layout_at_min_size() {
        let ctx = egui::Context::default();
        setup_theme(&ctx);
        setup_custom_fonts(&ctx);

        let mut app = TrainerApp::new();
        let pid = std::process::id();
        app.details = Some(ProcessManager::inspect(pid).expect("inspect self"));
        app.selected_pid = Some(pid);
        app.ui_mode = 0; // 玩家向导模式

        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(920.0, 620.0));
        for submode in 0..3 {
            app.wizard_submode = submode;
            for _ in 0..2 {
                let raw_input = egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                };
                let mut output = ctx.run_ui(raw_input, |ui| {
                    ui_shell::render_app(&mut app, ui);
                });
                output.textures_delta.clear();
            }
            let dock_state =
                egui::containers::panel::PanelState::load(&ctx, egui::Id::new("bottom_dock"))
                    .expect("bottom_dock must stay visible in wizard mode");
            assert!(dock_state.outer_rect.bottom() <= 620.5);
        }
    }

    #[test]
    fn test_expert_watch_preserves_xor_codec_quick_write_revert_and_guardian_bind() {
        let mut app = TrainerApp::new();
        let pid = std::process::id();
        app.details = Some(ProcessManager::inspect(pid).expect("inspect self"));
        app.selected_pid = Some(pid);

        // 1. 专家模式启用 XOR32 编解码后，将扫描结果加入监视列表必须保留 codec 并正确编解码读写
        let xor_mask: u32 = 0x5A5A_A5A5;
        let mut encoded_slot: u32 = (777i32 as u32) ^ xor_mask;
        let slot_addr = (&mut encoded_slot as *mut u32) as u64;

        app.expert_apply_codec = true;
        app.codec_storage = StorageType::I32;
        app.codec_rule_type = 1;
        app.codec_xor_mask_text = format!("0x{xor_mask:08X}");

        app.add_expert_scan_result_to_watch(slot_addr, "XorHP".into(), ValueType::Int32);
        assert_eq!(app.watch_entries.len(), 1);
        assert!(
            app.watch_entries[0].codec.is_some(),
            "watch entry added from expert scan must preserve active ValueCodec"
        );
        assert_eq!(app.watch_entries[0].current_value.as_deref(), Some("777"));

        let id = app.watch_entries[0].id;
        app.watch_entries[0].freeze_value = Some(String::from("1234"));
        app.write_watch_entry_once(id);
        assert_eq!(
            unsafe { std::ptr::read_volatile(&encoded_slot) },
            (1234i32 as u32) ^ xor_mask,
            "write_watch_entry_once must encode through preserved XOR codec"
        );
        assert_eq!(app.watch_entries[0].current_value.as_deref(), Some("1234"));

        // 2. 安全试改必须备份原字节且支持多步撤销恢复
        let mut plain_hp: f32 = 100.0;
        let hp_addr = (&mut plain_hp as *mut f32) as u64;
        app.apply_quick_field_test(hp_addr, "150.0", ValueType::Float32);
        app.apply_quick_field_test(hp_addr, "250.0", ValueType::Float32);
        assert_eq!(app.write_backups.len(), 2);
        assert!((unsafe { std::ptr::read_volatile(&plain_hp) } - 250.0).abs() < 1e-4);

        app.revert_last_quick_write();
        assert_eq!(app.write_backups.len(), 1);
        assert!((unsafe { std::ptr::read_volatile(&plain_hp) } - 150.0).abs() < 1e-4);

        app.revert_last_quick_write();
        assert!(app.write_backups.is_empty());
        assert!(
            (unsafe { std::ptr::read_volatile(&plain_hp) } - 100.0).abs() < 1e-4,
            "revert_last_quick_write must restore exact original memory bytes across multiple steps"
        );

        // 3. 绑定生命守护目标后 guardian_configured 应置 true 且更新配置
        assert!(!app.guardian_configured);
        app.bind_guardian_from_target(
            AddressTarget::Absolute(hp_addr),
            ValueType::Float32,
            Some("100.0".into()),
            "玩家血量",
        );
        assert!(app.guardian_configured);
        assert_eq!(
            app.guardian_config.current_health_target,
            AddressTarget::Absolute(hp_addr)
        );
        assert_eq!(app.guardian_config.fallback_health_value, "100.0");
    }

    #[test]
    fn test_background_daemon_runs_guardian_and_hotkeys_without_ui_frames() {
        let mut app = TrainerApp::new();
        let pid = std::process::id();
        app.details = Some(ProcessManager::inspect(pid).expect("inspect self"));
        app.selected_pid = Some(pid);

        // 1. 准备真实血量与冻结目标内存槽
        let mut hp_val: f32 = 40.0;
        let hp_addr = (&mut hp_val as *mut f32) as u64;
        let mut gold_val: i32 = 100;
        let gold_addr = (&mut gold_val as *mut i32) as u64;

        app.bind_guardian_from_target(
            AddressTarget::Absolute(hp_addr),
            ValueType::Float32,
            Some("100.0".into()),
            "测试血量",
        );
        app.add_watch_entry(
            AddressTarget::Absolute(gold_addr),
            "测试金币".into(),
            ValueType::Int32,
        );
        let gold_id = app.watch_entries[0].id;
        app.watch_entries[0].freeze_value = Some(String::from("8888"));
        app.watch_entries[0].frozen = false;

        // 同步配置到后台守护（此后完全不调用 render_app / ui，模拟桌面窗口已最小化）
        app.sync_runtime_daemon();

        // 2. 直接向后台守护注入 ToggleGodMode 与 ToggleFreeze 热键
        app.runtime_daemon.inject_hotkeys_for_test(vec![
            HotkeyAction::ToggleGodMode,
            HotkeyAction::ToggleFreeze { entry_id: gold_id },
        ]);

        // 3. 在零 GUI 帧刷新的条件下等待后台守护自主完成生命回填与金币锁定写入
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let cur_hp = unsafe { std::ptr::read_volatile(&hp_val) };
            let cur_gold = unsafe { std::ptr::read_volatile(&gold_val) };
            if (cur_hp - 100.0).abs() < 0.01 && cur_gold == 8888 {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        assert!(
            (unsafe { std::ptr::read_volatile(&hp_val) } - 100.0).abs() < 0.01,
            "GodModeGuardian must restore HP on background daemon thread even without UI frames"
        );
        assert_eq!(
            unsafe { std::ptr::read_volatile(&gold_val) },
            8888,
            "ToggleFreeze hotkey must activate FreezeController on background thread without UI frames"
        );

        // 4. 恢复窗口拉取一次同步事件时，UI 状态应与后台一致
        app.poll_runtime_daemon();
        assert!(app.guardian_enabled);
        assert!(app.watch_entries[0].frozen);
    }

    #[test]
    fn test_x86_guard_blocks_nop_patch_and_speedhack_and_utp_roundtrip() {
        let mut app = TrainerApp::new();
        let pid = std::process::id();
        let mut details = ProcessManager::inspect(pid).expect("inspect self");
        details.identity.architecture = Architecture::X86;
        details.pointer_width = TargetPointerWidth::Bits32;
        app.details = Some(details);
        app.selected_pid = Some(pid);

        // x86 目标必须 fail-closed 拦截 NOP 补丁与 SpeedHack 注入
        app.apply_nop_patch_at(0x1000_0000);
        assert!(app.aob_status.contains("仅支持 x64"));
        assert!(app.aob_patches.is_empty());

        app.toggle_speedhack_attach();
        assert!(app.speedhack_status.contains("仅支持 x64"));
        assert!(!app.speedhack_active);

        // 验证指针扫描会话 .utp 导出/导入往返
        let mut temp_utp = std::env::temp_dir();
        temp_utp.push(format!("ut_app_ptr_sess_{}.utp", std::process::id()));
        app.ptr_scan_file_input = temp_utp.to_string_lossy().to_string();
        app.ptr_scan_session = Some(PointerScanSession::new(
            "demo.exe",
            TargetPointerWidth::Bits32,
            0x2000_1234,
            3,
            0x1000,
            vec![PointerPath::new("demo.exe", 0x1000, vec![0x10, 0x20])],
        ));
        app.save_pointer_session();
        assert!(app.ptr_scan_status.contains("已保存 .utp"));

        app.clear_pointer_session();
        assert!(app.ptr_scan_session.is_none());

        app.load_pointer_session();
        let loaded = app
            .ptr_scan_session
            .as_ref()
            .expect("loaded pointer session");
        assert_eq!(loaded.paths.len(), 1);
        assert_eq!(loaded.paths[0].offsets, vec![0x10, 0x20]);
        let _ = std::fs::remove_file(&temp_utp);
    }

    #[test]
    fn test_headless_background_hotkey_capture_without_ui_frames() {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Child, Command, Stdio};

        struct ChildKillGuard(Child);
        impl Drop for ChildKillGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let mut target_exe = std::env::current_exe().expect("current_exe");
        target_exe.pop(); // deps
        target_exe.pop(); // debug
        target_exe.push("helper-target.exe");
        if !target_exe.exists() {
            let status = Command::new(env!("CARGO"))
                .args(["build", "-p", "helper-target"])
                .status()
                .expect("build helper-target");
            assert!(
                status.success(),
                "cargo build -p helper-target must succeed"
            );
        }

        let mut child = ChildKillGuard(
            Command::new(&target_exe)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("spawn helper-target"),
        );
        let mut stdout = BufReader::new(child.0.stdout.take().expect("helper stdout"));
        let drain_until_legacy = |stdout: &mut BufReader<_>| -> u64 {
            let mut line = String::new();
            let mut found_player = 0_u64;
            for _ in 0..20 {
                line.clear();
                if stdout.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if let Some(rest) = line.strip_prefix("[PlayerEntity @ 0x")
                    && let Some(end) = rest.find(']')
                {
                    found_player = u64::from_str_radix(&rest[..end], 16).unwrap_or(0);
                }
                if line.starts_with("legacy:") {
                    break;
                }
            }
            found_player
        };
        let player_addr = drain_until_legacy(&mut stdout);
        assert_ne!(
            player_addr, 0,
            "helper-target must report player struct address"
        );
        // helper-target PlayerEntity 首字段 (offset +0x00) 为 health: i32 = 100
        let target_hp_addr = player_addr;
        let target_pid = child.0.id();

        let mut app = TrainerApp::new();
        app.selected_pid = Some(target_pid);
        app.connect_selected();
        assert_eq!(app.attached_pid(), Some(target_pid));

        // 启用声音与置顶浮条（测试态静默计数与内存文本断言，不弹窗不发声）
        app.capture_profile.audio_feedback = true;
        app.capture_profile.topmost_overlay = true;
        app.save_and_apply_feedback_prefs();

        app.ui_mode = 0;
        app.wizard_submode = 1; // 未知数值快捷键采集
        app.wizard_unknown_scene = 0; // 无数字血条/耐力条 -> ActionScan 路由
        app.wizard_type_group = 3;
        app.wizard_manual_types = vec![ValueType::Int32];
        app.sync_runtime_daemon();

        assert!(
            app.runtime_daemon
                .overlay_current_text()
                .contains("数值采集"),
            "idle overlay hint should reflect active capture route"
        );

        let wait_until = |app: &mut TrainerApp, pred: &dyn Fn(&TrainerApp) -> bool| {
            let deadline = Instant::now() + Duration::from_secs(6);
            while Instant::now() < deadline {
                app.poll_runtime_daemon();
                if !app.runtime_daemon.is_capture_busy() && pred(app) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            app.poll_runtime_daemon();
            panic!(
                "timed out waiting for background capture worker; status={}",
                app.action_view.status
            );
        };

        let send_helper_cmd = |child: &mut ChildKillGuard, stdout: &mut BufReader<_>, cmd: &str| {
            let stdin = child.0.stdin.as_mut().expect("helper stdin");
            writeln!(stdin, "{cmd}").expect("write cmd");
            stdin.flush().expect("flush cmd");
            let _ = drain_until_legacy(stdout);
        };

        // 第 1 步：完全不渲染任何 GUI 帧，直接注入首采快捷键拍下目标进程全量快照
        app.runtime_daemon
            .inject_hotkeys_for_test(vec![HotkeyAction::Capture(CaptureAction::SnapshotInitial)]);
        wait_until(&mut app, &|a| {
            a.action_view.round == 1 && a.action_view.has_raw_snapshot
        });

        // 验证“暂停/恢复采样”快捷键在真实外部目标进程上可挂起与恢复线程
        app.runtime_daemon
            .inject_hotkeys_for_test(vec![HotkeyAction::Capture(
                CaptureAction::ToggleCapturePause,
            )]);
        wait_until(&mut app, &|a| a.runtime_daemon.is_target_paused());
        app.runtime_daemon
            .inject_hotkeys_for_test(vec![HotkeyAction::Capture(
                CaptureAction::ToggleCapturePause,
            )]);
        wait_until(&mut app, &|a| !a.runtime_daemon.is_target_paused());

        // 第 2 步：让 helper-target 执行 hit (HP: 100 -> 75)，注入“数值减少了”快捷键
        send_helper_cmd(&mut child, &mut stdout, "hit");
        app.runtime_daemon
            .inject_hotkeys_for_test(vec![HotkeyAction::Capture(CaptureAction::FilterDecreased)]);
        wait_until(&mut app, &|a| {
            a.action_view.round == 2 && !a.action_view.has_raw_snapshot
        });
        let round2_count = app.action_view.candidate_count;
        assert!(round2_count >= 1);

        // 第 3 步：让 helper-target 执行 heal (HP: 75 -> 100)，注入“回到初始值”快捷键
        send_helper_cmd(&mut child, &mut stdout, "heal");
        app.runtime_daemon
            .inject_hotkeys_for_test(vec![HotkeyAction::Capture(
                CaptureAction::FilterReturnedToInitial,
            )]);
        wait_until(&mut app, &|a| a.action_view.round == 3);

        assert!(
            app.action_view
                .visible_candidates
                .iter()
                .any(|c| c.address == target_hp_addr),
            "background hotkey capture must converge onto real target HP address 0x{target_hp_addr:X}"
        );
        assert!(
            app.runtime_daemon.audio_played_count() >= 5,
            "background capture must trigger audio cues for snapshot, pause/resume, and filter steps"
        );
        assert!(
            app.runtime_daemon.overlay_current_text().contains("剩余"),
            "overlay text must update on background hotkey filter: {}",
            app.runtime_daemon.overlay_current_text()
        );

        // 第 4 步：注入“撤销上一轮”快捷键，验证无 UI 帧下后台回退上一轮候选集
        app.runtime_daemon
            .inject_hotkeys_for_test(vec![HotkeyAction::Capture(CaptureAction::UndoLastScan)]);
        wait_until(&mut app, &|a| a.action_view.round == 2);
        assert_eq!(app.action_view.candidate_count, round2_count);

        let _ = writeln!(child.0.stdin.as_mut().unwrap(), "quit");
    }

    #[test]
    fn test_sidebar_single_click_preserves_attached_details_and_window_filter() {
        let mut app = TrainerApp::new();
        let self_pid = std::process::id();
        app.selected_pid = Some(self_pid);
        app.connect_selected();
        assert_eq!(app.attached_pid(), Some(self_pid));

        // 模拟进程快照：已连接自身进程 + 带可见窗口的游戏进程 + 无窗口后台服务
        app.processes = vec![
            ProcessSummary {
                pid: self_pid,
                name: String::from("trainer_app_self.exe"),
            },
            ProcessSummary {
                pid: 990_001,
                name: String::from("BlackMythWukong-Win64-Shipping.exe"),
            },
            ProcessSummary {
                pid: 990_002,
                name: String::from("svchost.exe"),
            },
        ];
        app.visible_windows.clear();
        app.visible_windows
            .insert(990_001, String::from("Black Myth: Wukong"));
        app.only_windowed_processes = true;
        app.process_filter.clear();

        let shown = app.filtered_sidebar_processes();
        assert!(
            shown.iter().any(|(pid, _)| *pid == 990_001),
            "windowed game process must be shown"
        );
        assert!(
            shown.iter().any(|(pid, _)| *pid == self_pid),
            "currently attached process must always stay visible"
        );
        assert!(
            !shown.iter().any(|(pid, _)| *pid == 990_002),
            "headless background service must be hidden when only_windowed_processes is enabled"
        );

        // 验证支持按窗口标题关键字搜索
        app.process_filter = String::from("wukong");
        let title_matched = app.filtered_sidebar_processes();
        assert_eq!(title_matched.len(), 1);
        assert_eq!(title_matched[0].0, 990_001);
        app.process_filter.clear();

        // 模拟用户在左侧列表单击选中另一个进程但未双击连接：严禁清空已连接的 app.details！
        app.selected_pid = Some(990_001);
        let ctx = egui::Context::default();
        setup_theme(&ctx);
        setup_custom_fonts(&ctx);
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1024.0, 700.0));
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            |ui| ui_shell::render_app(&mut app, ui),
        );
        output.textures_delta.clear();

        assert_eq!(
            app.attached_pid(),
            Some(self_pid),
            "selecting another PID in sidebar without connecting must never detach active target"
        );
    }

    #[test]
    fn test_bisection_ui_flow_and_expanded_panels_layout_at_min_size() {
        let mut app = TrainerApp::new();
        let pid = std::process::id();
        app.selected_pid = Some(pid);
        app.connect_selected();

        // 构造一对典型“UI 显示副本 (前半) + 真实逻辑变量 (后半)”候选地址
        let mut ui_mirror_hp: i32 = 200;
        let mut real_logic_hp: i32 = 200;
        let mirror_addr = (&mut ui_mirror_hp as *mut i32) as u64;
        let real_addr = (&mut real_logic_hp as *mut i32) as u64;

        let make_rec =
            |address: u64| trainer_core::ActionScanRecord::new(address, ValueType::Int32, 200.0);
        app.action_view.is_active = true;
        app.action_view.round = 2;
        app.action_view.candidate_count = 2;
        app.action_view.visible_candidates = vec![make_rec(mirror_addr), make_rec(real_addr)];

        // 启动二分试改：前半批 (ui_mirror_hp) 被临时试改，后半批 (real_logic_hp) 保持不变
        app.start_bisection_trial();
        assert!(app.bisection_session.is_some());
        assert_ne!(unsafe { std::ptr::read_volatile(&ui_mirror_hp) }, 200);
        assert_eq!(unsafe { std::ptr::read_volatile(&real_logic_hp) }, 200);

        // 玩家反馈“没生效” (因为前半是 UI 假副本)：必须自动还原 ui_mirror_hp 原字节并锁定后半批真实地址
        app.record_bisection_outcome(BisectionOutcome::NoEffect);
        assert!(app.bisection_session.is_none());
        assert_eq!(
            unsafe { std::ptr::read_volatile(&ui_mirror_hp) },
            200,
            "discarded UI mirror candidate must be automatically restored to exact original value"
        );
        assert_eq!(app.action_view.visible_candidates.len(), 1);
        assert_eq!(app.action_view.visible_candidates[0].address, real_addr);

        // 验证展开自定义键位录制栏 + 进阶数值过滤栏 + 二分工具条时，920x620 最小窗口无溢出
        let ctx = egui::Context::default();
        setup_theme(&ctx);
        setup_custom_fonts(&ctx);
        app.action_view.visible_candidates = vec![make_rec(mirror_addr), make_rec(real_addr)];
        app.action_view.candidate_count = 2;
        app.show_hotkey_customizer = true;
        app.show_advanced_step_filters = true;

        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(920.0, 620.0));
        for submode in 0..3 {
            app.wizard_submode = submode;
            for scene in 0..4 {
                app.wizard_unknown_scene = scene;
                let mut output = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(screen),
                        ..Default::default()
                    },
                    |ui| ui_shell::render_app(&mut app, ui),
                );
                output.textures_delta.clear();
            }
            let top_state =
                egui::containers::panel::PanelState::load(&ctx, egui::Id::new("toolbar"))
                    .expect("toolbar must exist");
            let dock_state =
                egui::containers::panel::PanelState::load(&ctx, egui::Id::new("bottom_dock"))
                    .expect("bottom_dock must exist");
            assert!(top_state.outer_rect.right() <= 921.0);
            assert!(
                dock_state.outer_rect.bottom() <= 620.5 && dock_state.outer_rect.right() <= 921.0
            );
        }
    }
}

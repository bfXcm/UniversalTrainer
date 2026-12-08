//! 后台常驻守护、免切屏快捷键采集工作线程与状态同步引擎（与 egui/winit 渲染帧完全解耦）。
//!
//! 包含两条职责隔离的后台线程：
//! 1. `UniversalTrainer-AssistDaemon`（50ms 高频实时辅助线程）：
//!    - `FreezeController`（高频数值锁定，热键即时开关）；
//!    - `GodModeGuardian`（50ms 周期血量阈值监测与受击回填）；
//!    - `TargetSentinel`（50ms 周期单体目标探测/清零）；
//!    - `CodePatch` / `SpeedHack` / `ProcessPauseGuard`（目标进程临时挂起采样与自动恢复）。
//! 2. `UniversalTrainer-CaptureWorker`（独立内存扫描与收敛工作线程）：
//!    - 直接消费 `HotkeyAction::Capture(CaptureAction)` 与界面按钮请求，零 `ForwardToUi` 帧依赖；
//!    - 统一托管 `ActionScanEngine`、`DifferentialRadar`、`CoordinateRadar` 与 `NativeBackend`；
//!    - 扫描期间保留界面上一轮候选展示不闪烁，完成后即时触发声音提示、更新置顶浮条并唤醒 UI 重绘。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use eframe::egui;
use trainer_core::codec::ValueCodec;
use trainer_core::freeze::{FreezeController, FreezeTarget};
use trainer_core::pattern::CodePatch;
use trainer_core::process::OwnedHandle;
use trainer_core::smart_scan::{AttributePreset, PlayerAction};
use trainer_core::{
    ActionHistoryStep, ActionScanEngine, ActionScanRecord, Architecture, CaptureAction,
    CoordPrecision, CoordinateCandidate, CoordinateRadar, DifferentialCandidate, DifferentialRadar,
    DifferentialTargetType, GodModeGuardian, GuardianConfig, HotkeyAction, HotkeyBinding,
    HotkeyDispatcher, MemoryBackend, ModuleInfo, NativeBackend, NextScanFilter, ProcessIdentity,
    ProcessPauseGuard, ScanMode, ScanRequest, SentinelError, TargetEntitySnapshot,
    TargetPointerWidth, TargetSentinel, TargetSentinelConfig, ValueType, WatchEntry,
};

use crate::feedback::{AudioCuePlayer, CueKind, OverlayHud};

const MAX_VISIBLE_SNAPSHOT_ITEMS: usize = 200;

#[derive(Clone, Debug)]
pub(crate) struct AttachedTarget {
    pub(crate) pid: u32,
    pub(crate) architecture: Architecture,
    pub(crate) pointer_width: TargetPointerWidth,
    pub(crate) modules: Vec<ModuleInfo>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum ActiveCaptureRoute {
    #[default]
    ActionScan,
    DifferentialRadar,
    CoordinateRadar,
    ExpertScanner,
}

impl ActiveCaptureRoute {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::ActionScan => "数值采集",
            Self::DifferentialRadar => "状态往返差分",
            Self::CoordinateRadar => "空间坐标采集",
            Self::ExpertScanner => "专家内存扫描",
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct CaptureRoutingConfig {
    pub(crate) route: ActiveCaptureRoute,
    pub(crate) wizard_is_known_tab: bool,
    pub(crate) preset: AttributePreset,
    pub(crate) custom_types: Vec<ValueType>,
    pub(crate) alignment_step: Option<usize>,
    pub(crate) active_codec: Option<ValueCodec>,
    pub(crate) exact_input: String,
    pub(crate) diff_target: DifferentialTargetType,
    pub(crate) coord_precision: CoordPrecision,
    pub(crate) expert_identity: Option<ProcessIdentity>,
    pub(crate) expert_scan_mode: ScanMode,
    pub(crate) expert_value_type: ValueType,
    pub(crate) expert_filter: NextScanFilter,
    pub(crate) expert_value_input: String,
    pub(crate) expert_value2_input: String,
    pub(crate) expert_mapped_memory: bool,
    pub(crate) expert_codec: Option<ValueCodec>,
    pub(crate) hotkey_bar_hint: String,
}

impl Default for CaptureRoutingConfig {
    fn default() -> Self {
        Self {
            route: ActiveCaptureRoute::ActionScan,
            wizard_is_known_tab: true,
            preset: AttributePreset::HealthOrMana,
            custom_types: Vec::new(),
            alignment_step: None,
            active_codec: None,
            exact_input: String::from("100"),
            diff_target: DifferentialTargetType::MovementSpeed,
            coord_precision: CoordPrecision::Auto3D,
            expert_identity: None,
            expert_scan_mode: ScanMode::Exact,
            expert_value_type: ValueType::Int32,
            expert_filter: NextScanFilter::Exact,
            expert_value_input: String::from("100"),
            expert_value2_input: String::new(),
            expert_mapped_memory: false,
            expert_codec: None,
            hotkey_bar_hint: String::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum CaptureJob {
    Hotkey(CaptureAction),
    ActionStart {
        initial_exact: Option<f64>,
    },
    ActionApply {
        action: PlayerAction,
        primary: Option<f64>,
        secondary: Option<f64>,
    },
    ActionUndo,
    ActionReset,
    ActionRefreshVisible,
    ActionReplaceCandidates(Vec<ActionScanRecord>),
    RadarBaseline,
    RadarActive,
    RadarRestored,
    RadarUndo,
    RadarReset,
    CoordBaseline,
    CoordActive,
    CoordRefine {
        expect_moved: bool,
    },
    CoordUndo,
    CoordReset,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ActionScanUiSnapshot {
    pub(crate) is_active: bool,
    pub(crate) has_raw_snapshot: bool,
    pub(crate) is_disk_backed: bool,
    pub(crate) was_truncated: bool,
    pub(crate) can_undo: bool,
    pub(crate) round: usize,
    pub(crate) candidate_count: usize,
    pub(crate) last_scanned_bytes: u64,
    pub(crate) history_steps: Vec<ActionHistoryStep>,
    pub(crate) visible_candidates: Vec<ActionScanRecord>,
    pub(crate) status: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct DiffRadarUiSnapshot {
    pub(crate) step: u8,
    pub(crate) can_undo: bool,
    pub(crate) total_candidates: usize,
    pub(crate) visible_candidates: Vec<DifferentialCandidate>,
    pub(crate) status: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct CoordRadarUiSnapshot {
    pub(crate) step: usize,
    pub(crate) can_undo: bool,
    pub(crate) candidates: Vec<CoordinateCandidate>,
    pub(crate) status: String,
}

#[derive(Clone, Debug)]
pub(crate) struct DaemonStatusSnapshot {
    pub(crate) freeze_daemon_status: String,
    pub(crate) guardian_status: Option<String>,
    pub(crate) sentinel_status: Option<String>,
    pub(crate) target_snapshot: Option<Option<TargetEntitySnapshot>>,
}

impl Default for DaemonStatusSnapshot {
    fn default() -> Self {
        Self {
            freeze_daemon_status: String::from("待命中：无活跃锁定项"),
            guardian_status: None,
            sentinel_status: None,
            target_snapshot: None,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum DaemonUiSync {
    WatchFrozenChanged {
        entry_id: u64,
        frozen: bool,
        status: String,
    },
    GuardianEnabledChanged {
        enabled: bool,
        status: String,
    },
    PatchStateChanged {
        patch_index: usize,
        is_applied: bool,
        status: String,
    },
    SpeedRequested {
        speed: f64,
        status: String,
    },
    PauseStateChanged {
        paused: bool,
        status: String,
    },
    ActionScanSnapshot(ActionScanUiSnapshot),
    DiffRadarSnapshot(DiffRadarUiSnapshot),
    CoordRadarSnapshot(CoordRadarUiSnapshot),
    ExpertScanUpdated {
        summary: String,
    },
    StatusNotice(String),
    ForwardToUi(HotkeyAction),
}

enum DaemonCmd {
    SyncTarget(Option<AttachedTarget>),
    SyncWatchEntries(Vec<WatchEntry>),
    SyncGuardian {
        enabled: bool,
        configured: bool,
        config: GuardianConfig,
    },
    SyncSentinel {
        polling_enabled: bool,
        auto_kill: bool,
        config: TargetSentinelConfig,
    },
    SyncPatches(Vec<CodePatch>),
    SyncSpeedhackActive(bool),
    SetEguiContext(egui::Context),
    TogglePauseTarget,
    ResumeTargetIfPaused,
    Hotkeys(Vec<HotkeyAction>),
    Shutdown,
}

enum CaptureWorkerMsg {
    Run(CaptureJob),
    ResetForNewTarget,
    Shutdown,
}

pub(crate) struct BackgroundRuntime {
    cmd_tx: mpsc::Sender<DaemonCmd>,
    capture_tx: mpsc::Sender<CaptureWorkerMsg>,
    ui_sync_rx: mpsc::Receiver<DaemonUiSync>,
    status_snap: Arc<Mutex<DaemonStatusSnapshot>>,
    capture_cfg: Arc<Mutex<CaptureRoutingConfig>>,
    capture_busy: Arc<AtomicBool>,
    capture_cancel: Arc<AtomicBool>,
    capture_label: Arc<Mutex<String>>,
    target_paused: Arc<AtomicBool>,
    audio_player: Arc<AudioCuePlayer>,
    overlay_hud: Arc<OverlayHud>,
    hotkey_dispatcher: Option<HotkeyDispatcher>,
    running: Arc<AtomicBool>,
    assist_thread: Option<JoinHandle<()>>,
    capture_thread: Option<JoinHandle<()>>,
}

impl BackgroundRuntime {
    pub(crate) fn spawn(
        speed_requester: Arc<dyn Fn(f64) + Send + Sync>,
        expert_backend: Arc<NativeBackend>,
        expert_scan_busy: Arc<AtomicBool>,
        initial_audio: bool,
        initial_overlay: bool,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<DaemonCmd>();
        let (capture_tx, capture_rx) = mpsc::channel::<CaptureWorkerMsg>();
        let (ui_sync_tx, ui_sync_rx) = mpsc::channel::<DaemonUiSync>();

        let status_snap = Arc::new(Mutex::new(DaemonStatusSnapshot::default()));
        let capture_cfg = Arc::new(Mutex::new(CaptureRoutingConfig::default()));
        let capture_busy = Arc::new(AtomicBool::new(false));
        let capture_cancel = Arc::new(AtomicBool::new(false));
        let capture_label = Arc::new(Mutex::new(String::new()));
        let target_paused = Arc::new(AtomicBool::new(false));
        let shared_target: Arc<Mutex<Option<AttachedTarget>>> = Arc::new(Mutex::new(None));
        let shared_egui_ctx: Arc<Mutex<Option<egui::Context>>> = Arc::new(Mutex::new(None));

        let audio_player = Arc::new(AudioCuePlayer::new(initial_audio));
        let overlay_hud = Arc::new(OverlayHud::new(initial_overlay));
        let running = Arc::new(AtomicBool::new(true));

        let hk_tx = cmd_tx.clone();
        let hotkey_dispatcher =
            HotkeyDispatcher::with_callback(Duration::from_millis(30), move |actions| {
                let _ = hk_tx.send(DaemonCmd::Hotkeys(actions));
            });

        // 启动独立内存采集与多轮收敛线程
        let cap_target = Arc::clone(&shared_target);
        let cap_cfg = Arc::clone(&capture_cfg);
        let cap_busy = Arc::clone(&capture_busy);
        let cap_cancel = Arc::clone(&capture_cancel);
        let cap_label = Arc::clone(&capture_label);
        let cap_paused = Arc::clone(&target_paused);
        let cap_audio = Arc::clone(&audio_player);
        let cap_overlay = Arc::clone(&overlay_hud);
        let cap_ui_tx = ui_sync_tx.clone();
        let cap_egui = Arc::clone(&shared_egui_ctx);

        let capture_thread = thread::Builder::new()
            .name("UniversalTrainer-CaptureWorker".into())
            .spawn(move || {
                let mut worker = CaptureWorkerState {
                    action_engine: ActionScanEngine::default(),
                    diff_radar: DifferentialRadar::default(),
                    coord_radar: CoordinateRadar::default(),
                    expert_backend,
                    expert_scan_busy,
                    shared_target: cap_target,
                    capture_cfg: cap_cfg,
                    capture_busy: cap_busy,
                    capture_cancel: cap_cancel,
                    capture_label: cap_label,
                    target_paused: cap_paused,
                    audio: cap_audio,
                    overlay: cap_overlay,
                    ui_sync_tx: cap_ui_tx,
                    egui_ctx: cap_egui,
                };
                worker.run_loop(capture_rx);
            })
            .expect("spawn UniversalTrainer-CaptureWorker");

        // 启动 50ms 实时辅助与热键分发线程
        let snap_clone = Arc::clone(&status_snap);
        let run_clone = Arc::clone(&running);
        let assist_cap_tx = capture_tx.clone();
        let assist_cap_busy = Arc::clone(&capture_busy);
        let assist_cap_cancel = Arc::clone(&capture_cancel);
        let assist_target = Arc::clone(&shared_target);
        let assist_paused = Arc::clone(&target_paused);
        let assist_audio = Arc::clone(&audio_player);
        let assist_overlay = Arc::clone(&overlay_hud);
        let assist_egui = Arc::clone(&shared_egui_ctx);

        let assist_thread = thread::Builder::new()
            .name("UniversalTrainer-AssistDaemon".into())
            .spawn(move || {
                let mut state = WorkerState::new(
                    snap_clone,
                    ui_sync_tx,
                    speed_requester,
                    assist_cap_tx,
                    assist_cap_busy,
                    assist_cap_cancel,
                    assist_target,
                    assist_paused,
                    assist_audio,
                    assist_overlay,
                    assist_egui,
                );
                let tick_interval = Duration::from_millis(50);

                while run_clone.load(Ordering::Acquire) {
                    match cmd_rx.recv_timeout(tick_interval) {
                        Ok(first_cmd) => {
                            if !state.handle_cmd(first_cmd) {
                                break;
                            }
                            while let Ok(next_cmd) = cmd_rx.try_recv() {
                                if !state.handle_cmd(next_cmd) {
                                    state.shutdown();
                                    return;
                                }
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }

                    state.tick_periodic();
                }

                state.shutdown();
            })
            .expect("spawn UniversalTrainer-AssistDaemon");

        Self {
            cmd_tx,
            capture_tx,
            ui_sync_rx,
            status_snap,
            capture_cfg,
            capture_busy,
            capture_cancel,
            capture_label,
            target_paused,
            audio_player,
            overlay_hud,
            hotkey_dispatcher: Some(hotkey_dispatcher),
            running,
            assist_thread: Some(assist_thread),
            capture_thread: Some(capture_thread),
        }
    }

    pub(crate) fn set_egui_context(&self, ctx: egui::Context) {
        let _ = self.cmd_tx.send(DaemonCmd::SetEguiContext(ctx));
    }

    pub(crate) fn set_hotkey_bindings(&self, bindings: Vec<HotkeyBinding>) {
        if let Some(dispatcher) = &self.hotkey_dispatcher {
            dispatcher.set_bindings(bindings);
        }
    }

    pub(crate) fn set_hotkey_suspended(&self, suspended: bool) {
        if let Some(dispatcher) = &self.hotkey_dispatcher {
            dispatcher.set_suspended(suspended);
        }
    }

    pub(crate) fn set_feedback_prefs(&self, audio_enabled: bool, overlay_enabled: bool) {
        self.audio_player.set_enabled(audio_enabled);
        self.overlay_hud.set_enabled(overlay_enabled);
    }

    pub(crate) fn update_overlay_idle_hint(&self, text: impl Into<String>) {
        if !self.is_capture_busy() {
            self.overlay_hud.set_text(text);
        }
    }

    pub(crate) fn sync_capture_config(&self, cfg: CaptureRoutingConfig) {
        let mut g = self.capture_cfg.lock().unwrap_or_else(|e| e.into_inner());
        *g = cfg;
    }

    pub(crate) fn request_capture(&self, job: CaptureJob) {
        self.capture_cancel.store(false, Ordering::Release);
        let _ = self.capture_tx.send(CaptureWorkerMsg::Run(job));
    }

    pub(crate) fn cancel_capture(&self) {
        self.capture_cancel.store(true, Ordering::Release);
        let _ = self.cmd_tx.send(DaemonCmd::ResumeTargetIfPaused);
    }

    pub(crate) fn is_capture_busy(&self) -> bool {
        self.capture_busy.load(Ordering::Acquire)
    }

    pub(crate) fn capture_busy_label(&self) -> String {
        self.capture_label
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn is_target_paused(&self) -> bool {
        self.target_paused.load(Ordering::Acquire)
    }

    pub(crate) fn toggle_process_pause(&self) {
        let _ = self.cmd_tx.send(DaemonCmd::TogglePauseTarget);
    }

    pub(crate) fn resume_target_if_paused(&self) {
        let _ = self.cmd_tx.send(DaemonCmd::ResumeTargetIfPaused);
    }

    pub(crate) fn sync_target(&self, target: Option<AttachedTarget>) {
        let _ = self.cmd_tx.send(DaemonCmd::SyncTarget(target));
    }

    pub(crate) fn sync_watch_entries(&self, entries: Vec<WatchEntry>) {
        let _ = self.cmd_tx.send(DaemonCmd::SyncWatchEntries(entries));
    }

    pub(crate) fn sync_guardian(&self, enabled: bool, configured: bool, config: GuardianConfig) {
        let _ = self.cmd_tx.send(DaemonCmd::SyncGuardian {
            enabled,
            configured,
            config,
        });
    }

    pub(crate) fn sync_sentinel(
        &self,
        polling_enabled: bool,
        auto_kill: bool,
        config: TargetSentinelConfig,
    ) {
        let _ = self.cmd_tx.send(DaemonCmd::SyncSentinel {
            polling_enabled,
            auto_kill,
            config,
        });
    }

    pub(crate) fn sync_patches(&self, patches: Vec<CodePatch>) {
        let _ = self.cmd_tx.send(DaemonCmd::SyncPatches(patches));
    }

    pub(crate) fn sync_speedhack_active(&self, active: bool) {
        let _ = self.cmd_tx.send(DaemonCmd::SyncSpeedhackActive(active));
    }

    /// 供自动化测试在零 GUI 帧刷新的条件下直接向后台守护注入热键事件，验证最小化态完整采集与守护链路。
    #[cfg(test)]
    pub(crate) fn inject_hotkeys_for_test(&self, actions: Vec<HotkeyAction>) {
        let _ = self.cmd_tx.send(DaemonCmd::Hotkeys(actions));
    }

    #[cfg(test)]
    pub(crate) fn audio_played_count(&self) -> usize {
        self.audio_player.played_count()
    }

    #[cfg(test)]
    pub(crate) fn overlay_current_text(&self) -> String {
        self.overlay_hud.current_text()
    }

    pub(crate) fn drain_ui_sync(&self) -> Vec<DaemonUiSync> {
        let mut out = Vec::new();
        while let Ok(ev) = self.ui_sync_rx.try_recv() {
            out.push(ev);
        }
        out
    }

    pub(crate) fn take_status_snapshot(&self) -> DaemonStatusSnapshot {
        let mut g = self.status_snap.lock().unwrap_or_else(|e| e.into_inner());
        let cloned = g.clone();
        g.guardian_status = None;
        g.sentinel_status = None;
        g.target_snapshot = None;
        cloned
    }
}

impl Drop for BackgroundRuntime {
    fn drop(&mut self) {
        self.hotkey_dispatcher.take();
        self.capture_cancel.store(true, Ordering::Release);
        self.running.store(false, Ordering::Release);
        let _ = self.cmd_tx.send(DaemonCmd::Shutdown);
        let _ = self.capture_tx.send(CaptureWorkerMsg::Shutdown);
        if let Some(handle) = self.assist_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.capture_thread.take() {
            let _ = handle.join();
        }
    }
}

struct WorkerState {
    target: Option<AttachedTarget>,
    shared_target: Arc<Mutex<Option<AttachedTarget>>>,
    write_handle: Option<(u32, OwnedHandle)>,
    pause_guard: Option<(u32, ProcessPauseGuard)>,
    target_paused: Arc<AtomicBool>,
    watch_entries: Vec<WatchEntry>,
    freeze_controller: Option<FreezeController>,
    guardian_enabled: bool,
    guardian_configured: bool,
    guardian_config: GuardianConfig,
    sentinel_polling_enabled: bool,
    auto_kill_target: bool,
    sentinel_config: TargetSentinelConfig,
    patches: Vec<CodePatch>,
    speedhack_active: bool,
    egui_ctx: Arc<Mutex<Option<egui::Context>>>,
    last_assist_tick: Instant,
    last_freeze_stats_tick: Instant,
    status_snap: Arc<Mutex<DaemonStatusSnapshot>>,
    ui_sync_tx: mpsc::Sender<DaemonUiSync>,
    speed_requester: Arc<dyn Fn(f64) + Send + Sync>,
    capture_tx: mpsc::Sender<CaptureWorkerMsg>,
    capture_busy: Arc<AtomicBool>,
    capture_cancel: Arc<AtomicBool>,
    audio: Arc<AudioCuePlayer>,
    overlay: Arc<OverlayHud>,
}

impl WorkerState {
    #[allow(clippy::too_many_arguments)]
    fn new(
        status_snap: Arc<Mutex<DaemonStatusSnapshot>>,
        ui_sync_tx: mpsc::Sender<DaemonUiSync>,
        speed_requester: Arc<dyn Fn(f64) + Send + Sync>,
        capture_tx: mpsc::Sender<CaptureWorkerMsg>,
        capture_busy: Arc<AtomicBool>,
        capture_cancel: Arc<AtomicBool>,
        shared_target: Arc<Mutex<Option<AttachedTarget>>>,
        target_paused: Arc<AtomicBool>,
        audio: Arc<AudioCuePlayer>,
        overlay: Arc<OverlayHud>,
        egui_ctx: Arc<Mutex<Option<egui::Context>>>,
    ) -> Self {
        Self {
            target: None,
            shared_target,
            write_handle: None,
            pause_guard: None,
            target_paused,
            watch_entries: Vec::new(),
            freeze_controller: None,
            guardian_enabled: false,
            guardian_configured: false,
            guardian_config: GuardianConfig::default(),
            sentinel_polling_enabled: false,
            auto_kill_target: false,
            sentinel_config: TargetSentinelConfig::default(),
            patches: Vec::new(),
            speedhack_active: false,
            egui_ctx,
            last_assist_tick: Instant::now() - Duration::from_secs(1),
            last_freeze_stats_tick: Instant::now() - Duration::from_secs(1),
            status_snap,
            ui_sync_tx,
            speed_requester,
            capture_tx,
            capture_busy,
            capture_cancel,
            audio,
            overlay,
        }
    }

    fn wake_ui(&self) {
        if let Some(ctx) = self
            .egui_ctx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            ctx.request_repaint();
        }
    }

    fn clear_pause_guard(&mut self, notify: bool) {
        if self.pause_guard.take().is_some() {
            self.target_paused.store(false, Ordering::Release);
            if notify {
                let status = String::from("[进程已恢复运行] 所有挂起线程已恢复");
                self.overlay
                    .set_text(format!("[UniversalTrainer] {status}"));
                let _ = self.ui_sync_tx.send(DaemonUiSync::PauseStateChanged {
                    paused: false,
                    status,
                });
            }
        }
    }

    fn toggle_target_pause(&mut self) {
        if self.pause_guard.is_some() {
            self.clear_pause_guard(true);
            self.audio.play(CueKind::UndoOrPause);
            return;
        }
        let Some(pid) = self.target.as_ref().map(|t| t.pid) else {
            self.audio.play(CueKind::EmptyOrError);
            let msg = String::from("未连接目标进程，无法暂停采样");
            self.overlay.set_text(format!("[UniversalTrainer] {msg}"));
            let _ = self.ui_sync_tx.send(DaemonUiSync::StatusNotice(msg));
            return;
        };
        match ProcessPauseGuard::pause(pid) {
            Ok(guard) => {
                let n = guard.thread_count();
                self.pause_guard = Some((pid, guard));
                self.target_paused.store(true, Ordering::Release);
                self.audio.play(CueKind::UndoOrPause);
                let status = format!(
                    "[已暂停目标进程] 挂起 {n} 个线程，可从容采样当前状态；再次按暂停键恢复"
                );
                self.overlay
                    .set_text(format!("[UniversalTrainer] {status}"));
                let _ = self.ui_sync_tx.send(DaemonUiSync::PauseStateChanged {
                    paused: true,
                    status,
                });
            }
            Err(e) => {
                self.audio.play(CueKind::EmptyOrError);
                let msg = format!("暂停目标进程失败: {e}");
                self.overlay.set_text(format!("[UniversalTrainer] {msg}"));
                let _ = self.ui_sync_tx.send(DaemonUiSync::StatusNotice(msg));
            }
        }
    }

    fn ensure_write_handle(&mut self) -> Option<&OwnedHandle> {
        let pid = self.target.as_ref()?.pid;
        let valid = self
            .write_handle
            .as_ref()
            .is_some_and(|(p, h)| *p == pid && h.is_active().unwrap_or(false));
        if !valid {
            self.write_handle = OwnedHandle::open_memory(pid, true).ok().map(|h| (pid, h));
        }
        self.write_handle.as_ref().map(|(_, h)| h)
    }

    fn set_freeze_status(&self, msg: String) {
        let mut g = self.status_snap.lock().unwrap_or_else(|e| e.into_inner());
        g.freeze_daemon_status = msg;
    }

    fn set_guardian_status(&self, msg: String) {
        let mut g = self.status_snap.lock().unwrap_or_else(|e| e.into_inner());
        g.guardian_status = Some(msg);
    }

    fn set_sentinel_update(&self, msg: String, snap: Option<TargetEntitySnapshot>) {
        let mut g = self.status_snap.lock().unwrap_or_else(|e| e.into_inner());
        g.sentinel_status = Some(msg);
        g.target_snapshot = Some(snap);
    }

    fn handle_cmd(&mut self, cmd: DaemonCmd) -> bool {
        match cmd {
            DaemonCmd::Shutdown => return false,
            DaemonCmd::SetEguiContext(ctx) => {
                let mut g = self.egui_ctx.lock().unwrap_or_else(|e| e.into_inner());
                *g = Some(ctx);
            }
            DaemonCmd::SyncTarget(new_target) => {
                let changed_pid =
                    self.target.as_ref().map(|t| t.pid) != new_target.as_ref().map(|t| t.pid);
                if changed_pid {
                    // 切换或断开目标进程时必须第一时间恢复原进程挂起线程并取消在途采集
                    self.clear_pause_guard(true);
                    self.capture_cancel.store(true, Ordering::Release);
                    let _ = self.capture_tx.send(CaptureWorkerMsg::ResetForNewTarget);
                    self.write_handle = None;
                    if let Some(mut ctrl) = self.freeze_controller.take() {
                        ctrl.stop();
                    }
                }
                {
                    let mut g = self.shared_target.lock().unwrap_or_else(|e| e.into_inner());
                    *g = new_target.clone();
                }
                self.target = new_target;
                self.reconcile_freeze_controller();
            }
            DaemonCmd::SyncWatchEntries(entries) => {
                self.watch_entries = entries;
                self.reconcile_freeze_controller();
            }
            DaemonCmd::SyncGuardian {
                enabled,
                configured,
                config,
            } => {
                self.guardian_enabled = enabled;
                self.guardian_configured = configured;
                self.guardian_config = config;
            }
            DaemonCmd::SyncSentinel {
                polling_enabled,
                auto_kill,
                config,
            } => {
                self.sentinel_polling_enabled = polling_enabled;
                self.auto_kill_target = auto_kill;
                self.sentinel_config = config;
            }
            DaemonCmd::SyncPatches(patches) => {
                self.patches = patches;
            }
            DaemonCmd::SyncSpeedhackActive(active) => {
                self.speedhack_active = active;
            }
            DaemonCmd::TogglePauseTarget => {
                self.toggle_target_pause();
                self.wake_ui();
            }
            DaemonCmd::ResumeTargetIfPaused => {
                self.clear_pause_guard(true);
                self.wake_ui();
            }
            DaemonCmd::Hotkeys(actions) => {
                for action in actions {
                    self.execute_hotkey_action(action);
                }
                self.wake_ui();
            }
        }
        true
    }

    fn reconcile_freeze_controller(&mut self) {
        let Some(target) = self.target.as_ref() else {
            if let Some(mut ctrl) = self.freeze_controller.take() {
                ctrl.stop();
            }
            self.set_freeze_status(String::from("未连接目标进程"));
            return;
        };

        let freeze_targets: Vec<FreezeTarget> = self
            .watch_entries
            .iter()
            .filter_map(FreezeTarget::from_watch_entry)
            .collect();

        if freeze_targets.is_empty() {
            if let Some(mut ctrl) = self.freeze_controller.take() {
                ctrl.stop();
            }
            self.set_freeze_status(String::from("待命中：当前无处于锁定状态的条目"));
            return;
        }

        if let Some(ctrl) = &self.freeze_controller {
            ctrl.update_targets(freeze_targets);
            ctrl.update_modules(target.modules.clone());
        } else {
            match FreezeController::spawn(
                target.pid,
                target.pointer_width,
                target.modules.clone(),
                freeze_targets,
                Duration::from_millis(50),
            ) {
                Ok(ctrl) => {
                    self.freeze_controller = Some(ctrl);
                    self.set_freeze_status(String::from(
                        "[守护已启动] 后台 50ms 周期锁定中（窗口最小化亦生效）",
                    ));
                    self.last_freeze_stats_tick = Instant::now();
                }
                Err(err) => {
                    self.set_freeze_status(format!("[启动失败] 无法打开目标进程写入权限: {err}"));
                }
            }
        }
    }

    fn execute_hotkey_action(&mut self, action: HotkeyAction) {
        match action {
            HotkeyAction::Capture(cap_action) => {
                if cap_action == CaptureAction::ToggleCapturePause {
                    self.toggle_target_pause();
                    return;
                }
                if self.target.is_none() {
                    self.audio.play(CueKind::EmptyOrError);
                    let msg = String::from("[快捷键采集未生效] 请先连接目标游戏进程");
                    self.overlay.set_text(msg.clone());
                    let _ = self.ui_sync_tx.send(DaemonUiSync::StatusNotice(msg));
                    return;
                }
                if self.capture_busy.load(Ordering::Acquire) {
                    self.audio.play(CueKind::BusyIgnored);
                    let msg =
                        String::from("[后台正在采集中] 上一轮内存扫描尚未结束，本次按键已忽略");
                    self.overlay.set_text(msg.clone());
                    let _ = self.ui_sync_tx.send(DaemonUiSync::StatusNotice(msg));
                    return;
                }
                self.capture_cancel.store(false, Ordering::Release);
                let _ = self
                    .capture_tx
                    .send(CaptureWorkerMsg::Run(CaptureJob::Hotkey(cap_action)));
            }
            HotkeyAction::ToggleFreeze { entry_id } => {
                if let Some(entry) = self.watch_entries.iter_mut().find(|w| w.id == entry_id) {
                    entry.frozen = !entry.frozen;
                    let frozen = entry.frozen;
                    let desc = entry.description.clone();
                    self.reconcile_freeze_controller();
                    let state_str = if frozen { "锁定" } else { "解除锁定" };
                    let status = format!("[后台热键触发] 已{state_str}属性“{desc}”");
                    self.audio.play(CueKind::StepFiltered);
                    let _ = self.ui_sync_tx.send(DaemonUiSync::WatchFrozenChanged {
                        entry_id,
                        frozen,
                        status,
                    });
                }
            }
            HotkeyAction::ToggleGodMode => {
                if !self.guardian_enabled && !self.guardian_configured {
                    self.audio.play(CueKind::EmptyOrError);
                    let msg = String::from("生命守护尚未绑定血量目标，请先搜索并点击[设为守护]");
                    self.set_guardian_status(msg.clone());
                    let _ = self.ui_sync_tx.send(DaemonUiSync::StatusNotice(msg));
                } else {
                    self.guardian_enabled = !self.guardian_enabled;
                    let enabled = self.guardian_enabled;
                    let state_str = if enabled { "开启" } else { "关闭" };
                    let status = format!("[后台热键触发] 生命值守护已{state_str}");
                    self.audio.play(CueKind::StepFiltered);
                    self.set_guardian_status(if enabled {
                        String::from("后台守护运行中：监测血量阈值并自动回填（窗口最小化亦生效）")
                    } else {
                        String::from("已停用生命值自动维持")
                    });
                    let _ = self
                        .ui_sync_tx
                        .send(DaemonUiSync::GuardianEnabledChanged { enabled, status });
                }
            }
            HotkeyAction::ExecuteTargetKill => {
                self.execute_target_kill_now();
            }
            HotkeyAction::TogglePatch { patch_index } => {
                self.toggle_patch_now(patch_index);
            }
            HotkeyAction::Custom(ref cmd)
                if matches!(
                    cmd.as_str(),
                    "speed_0_5" | "speed_1_0" | "speed_2_0" | "speed_pause"
                ) =>
            {
                let speed = match cmd.as_str() {
                    "speed_0_5" => 0.5,
                    "speed_1_0" => 1.0,
                    "speed_2_0" => 2.0,
                    _ => 0.0,
                };
                if self.speedhack_active {
                    (self.speed_requester)(speed);
                }
                let status = if self.speedhack_active {
                    format!("[后台热键触发] 已下发变速倍率 {speed:.2}x")
                } else {
                    format!("[后台热键] 预设倍率已更新为 {speed:.2}x（SpeedHack 未连接）")
                };
                let _ = self
                    .ui_sync_tx
                    .send(DaemonUiSync::SpeedRequested { speed, status });
            }
            other => {
                let _ = self.ui_sync_tx.send(DaemonUiSync::ForwardToUi(other));
            }
        }
    }

    fn toggle_patch_now(&mut self, patch_index: usize) {
        let Some(target) = self.target.as_ref() else {
            return;
        };
        if target.architecture != Architecture::X64 {
            let _ = self
                .ui_sync_tx
                .send(DaemonUiSync::StatusNotice(String::from(
                    "代码补丁仅支持 x64 目标进程，x86 目标已拒绝写入",
                )));
            return;
        }
        if patch_index >= self.patches.len() {
            return;
        }
        let pid = target.pid;
        let Ok(handle) = OwnedHandle::open_memory(pid, true) else {
            return;
        };
        let patch = &mut self.patches[patch_index];
        let result = if patch.is_applied {
            patch.revert(&handle).map(|()| (false, "还原"))
        } else {
            patch.apply(&handle).map(|()| (true, "重新应用"))
        };
        match result {
            Ok((is_applied, verb)) => {
                let status = format!("[后台热键触发] 已{verb}代码补丁 #{}", patch_index + 1);
                let _ = self.ui_sync_tx.send(DaemonUiSync::PatchStateChanged {
                    patch_index,
                    is_applied,
                    status,
                });
            }
            Err(e) => {
                let _ = self
                    .ui_sync_tx
                    .send(DaemonUiSync::StatusNotice(format!("代码补丁切换失败: {e}")));
            }
        }
    }

    fn execute_target_kill_now(&mut self) {
        let Some(target) = self.target.clone() else {
            self.set_sentinel_update(String::from("未连接目标进程"), None);
            return;
        };
        let cfg = self.sentinel_config.clone();
        let Some(handle) = self.ensure_write_handle() else {
            self.set_sentinel_update(String::from("打开进程写入句柄失败"), None);
            return;
        };
        let sentinel = TargetSentinel::new(cfg);
        match sentinel.execute_kill_live(handle, &target.modules, target.pointer_width) {
            Ok(snapshot) => {
                let msg = format!(
                    "[修改成功] 已将目标 0x{:016X} 生命值清零",
                    snapshot.entity_address
                );
                self.set_sentinel_update(msg, Some(snapshot));
                let _ = self
                    .ui_sync_tx
                    .send(DaemonUiSync::StatusNotice(String::from(
                        "[后台热键] 已将当前锁定目标生命值置零",
                    )));
            }
            Err(SentinelError::SuicidePrevented) => {
                let msg = String::from("[安全拦截] 目标实体等于玩家自身，已拦截写入");
                self.set_sentinel_update(msg.clone(), None);
                let _ = self.ui_sync_tx.send(DaemonUiSync::StatusNotice(msg));
            }
            Err(SentinelError::NoTargetLocked) => {
                self.set_sentinel_update(String::from("未锁定目标：当前目标指针为空"), None);
            }
            Err(e) => {
                self.set_sentinel_update(format!("写入失败: {e}"), None);
            }
        }
    }

    fn tick_periodic(&mut self) {
        if let Some(ctrl) = &self.freeze_controller
            && self.last_freeze_stats_tick.elapsed() >= Duration::from_millis(250)
        {
            self.last_freeze_stats_tick = Instant::now();
            let stats = ctrl.stats();
            self.set_freeze_status(format!(
                "[守护运行中] 周期: {} 次 | 成功写入: {} 次 | 失败: {} 次 | 活跃锁定: {} 项",
                stats.total_cycles,
                stats.successful_writes,
                stats.failed_writes,
                stats.active_targets
            ));
        }

        if self.last_assist_tick.elapsed() < Duration::from_millis(50) {
            return;
        }
        let need_guardian = self.guardian_enabled && self.guardian_configured;
        let need_sentinel = self.sentinel_polling_enabled || self.auto_kill_target;
        if !need_guardian && !need_sentinel {
            return;
        }
        let Some(target) = self.target.clone() else {
            return;
        };
        self.last_assist_tick = Instant::now();

        let guardian_cfg = self.guardian_config.clone();
        let sentinel_cfg = self.sentinel_config.clone();
        let auto_kill = self.auto_kill_target;

        let mut guardian_msg: Option<String> = None;
        let mut sentinel_update: Option<(String, Option<TargetEntitySnapshot>)> = None;

        {
            let Some(handle) = self.ensure_write_handle() else {
                return;
            };

            if need_guardian {
                let guardian = GodModeGuardian::new(guardian_cfg);
                match guardian.check_and_protect_live(handle, &target.modules, target.pointer_width)
                {
                    Ok(report) => {
                        let msg = if report.emergency_restored {
                            format!(
                                "[后台自动回填触发] 受击后当前 {:.1}，已恢复至基准值 {:.1}",
                                report.current_hp, report.target_hp
                            )
                        } else {
                            format!(
                                "[后台守护运行中] 当前生命值: {:.1} / 上限: {:.1} (状态位: {})",
                                report.current_hp,
                                report.target_hp,
                                if report.invulnerability_maintained {
                                    "生效中"
                                } else {
                                    "未配置"
                                }
                            )
                        };
                        guardian_msg = Some(msg);
                    }
                    Err(e) => {
                        guardian_msg = Some(format!("后台生命守护异常: {e}"));
                    }
                }
            }

            if need_sentinel {
                let sentinel = TargetSentinel::new(sentinel_cfg);
                match sentinel.inspect_target_live(handle, &target.modules, target.pointer_width) {
                    Ok(snapshot) => {
                        let is_safe = snapshot.is_safe_to_kill;
                        let hp_str = snapshot.current_health.clone();
                        let addr = snapshot.entity_address;
                        let msg = if auto_kill && is_safe {
                            let _ = sentinel.execute_kill_live(
                                handle,
                                &target.modules,
                                target.pointer_width,
                            );
                            format!(
                                "[后台自动清零生效中] 检测到锁定目标 0x{addr:016X}，生命值已置零"
                            )
                        } else {
                            format!(
                                "[锁定目标] 实体: 0x{addr:016X} | 生命: {hp_str} | 安全状态: {}",
                                if is_safe {
                                    "非自身 (安全)"
                                } else {
                                    "自身实体 (已保护)"
                                }
                            )
                        };
                        sentinel_update = Some((msg, Some(snapshot)));
                    }
                    Err(SentinelError::NoTargetLocked) => {
                        sentinel_update = Some((String::from("未锁定目标 (指针为空)"), None));
                    }
                    Err(e) => {
                        sentinel_update = Some((format!("探测目标失败: {e}"), None));
                    }
                }
            }
        }

        if let Some(msg) = guardian_msg {
            self.set_guardian_status(msg);
        }
        if let Some((msg, snap)) = sentinel_update {
            self.set_sentinel_update(msg, snap);
        }
    }

    fn shutdown(&mut self) {
        self.clear_pause_guard(false);
        if let Some(mut ctrl) = self.freeze_controller.take() {
            ctrl.stop();
        }
        self.write_handle = None;
    }
}

struct CaptureWorkerState {
    action_engine: ActionScanEngine,
    diff_radar: DifferentialRadar,
    coord_radar: CoordinateRadar,
    expert_backend: Arc<NativeBackend>,
    expert_scan_busy: Arc<AtomicBool>,
    shared_target: Arc<Mutex<Option<AttachedTarget>>>,
    capture_cfg: Arc<Mutex<CaptureRoutingConfig>>,
    capture_busy: Arc<AtomicBool>,
    capture_cancel: Arc<AtomicBool>,
    capture_label: Arc<Mutex<String>>,
    target_paused: Arc<AtomicBool>,
    audio: Arc<AudioCuePlayer>,
    overlay: Arc<OverlayHud>,
    ui_sync_tx: mpsc::Sender<DaemonUiSync>,
    egui_ctx: Arc<Mutex<Option<egui::Context>>>,
}

struct BusyResetGuard {
    busy: Arc<AtomicBool>,
    label: Arc<Mutex<String>>,
}

impl Drop for BusyResetGuard {
    fn drop(&mut self) {
        self.busy.store(false, Ordering::Release);
        if let Ok(mut g) = self.label.lock() {
            g.clear();
        }
    }
}

impl CaptureWorkerState {
    fn run_loop(&mut self, rx: mpsc::Receiver<CaptureWorkerMsg>) {
        while let Ok(msg) = rx.recv() {
            match msg {
                CaptureWorkerMsg::Shutdown => break,
                CaptureWorkerMsg::ResetForNewTarget => {
                    self.action_engine.reset();
                    self.diff_radar.clear();
                    self.coord_radar.clear();
                }
                CaptureWorkerMsg::Run(job) => {
                    self.handle_job(job);
                }
            }
        }
    }

    fn wake_ui(&self) {
        if let Some(ctx) = self
            .egui_ctx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            ctx.request_repaint();
        }
    }

    fn set_busy(&self, label: &str) -> BusyResetGuard {
        {
            let mut g = self.capture_label.lock().unwrap_or_else(|e| e.into_inner());
            *g = label.to_string();
        }
        self.capture_busy.store(true, Ordering::Release);
        self.wake_ui();
        BusyResetGuard {
            busy: Arc::clone(&self.capture_busy),
            label: Arc::clone(&self.capture_label),
        }
    }

    fn current_target(&self) -> Option<AttachedTarget> {
        self.shared_target
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn current_cfg(&self) -> CaptureRoutingConfig {
        self.capture_cfg
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn paused_warning_suffix(&self, expects_change: bool) -> &'static str {
        if expects_change && self.target_paused.load(Ordering::Acquire) {
            " [提示: 游戏进程仍处于暂停状态，请先恢复运行触发变化后再筛选]"
        } else {
            ""
        }
    }

    fn update_overlay(&self, route: ActiveCaptureRoute, status_summary: &str, hint: &str) {
        let line = if hint.is_empty() {
            format!("[{}] {}", route.label(), status_summary)
        } else {
            format!("[{}] {} | {}", route.label(), status_summary, hint)
        };
        self.overlay.set_text(line);
    }

    fn play_count_cue(&self, count: usize, is_baseline_round: bool) {
        if is_baseline_round {
            self.audio.play(CueKind::CaptureStart);
        } else if count == 0 {
            self.audio.play(CueKind::EmptyOrError);
        } else if count <= 10 {
            self.audio.play(CueKind::ConvergedReady);
        } else {
            self.audio.play(CueKind::StepFiltered);
        }
    }

    fn emit_action_snapshot(&self, status: String) {
        let visible: Vec<ActionScanRecord> = self
            .action_engine
            .candidates
            .iter()
            .take(MAX_VISIBLE_SNAPSHOT_ITEMS)
            .cloned()
            .collect();
        let snap = ActionScanUiSnapshot {
            is_active: self.action_engine.is_active(),
            has_raw_snapshot: self.action_engine.has_raw_snapshot(),
            is_disk_backed: self.action_engine.is_disk_backed(),
            was_truncated: self.action_engine.was_truncated(),
            can_undo: self.action_engine.can_undo(),
            round: self.action_engine.round,
            candidate_count: self.action_engine.candidate_count(),
            last_scanned_bytes: self.action_engine.last_scanned_bytes(),
            history_steps: self.action_engine.history_steps.clone(),
            visible_candidates: visible,
            status,
        };
        let _ = self.ui_sync_tx.send(DaemonUiSync::ActionScanSnapshot(snap));
        self.wake_ui();
    }

    fn emit_diff_snapshot(&self, status: String) {
        let visible: Vec<DifferentialCandidate> = self
            .diff_radar
            .candidates()
            .iter()
            .take(MAX_VISIBLE_SNAPSHOT_ITEMS)
            .cloned()
            .collect();
        let snap = DiffRadarUiSnapshot {
            step: self.diff_radar.current_step(),
            can_undo: self.diff_radar.can_undo(),
            total_candidates: self.diff_radar.candidates().len(),
            visible_candidates: visible,
            status,
        };
        let _ = self.ui_sync_tx.send(DaemonUiSync::DiffRadarSnapshot(snap));
        self.wake_ui();
    }

    fn emit_coord_snapshot(&self, step: usize, status: String) {
        let snap = CoordRadarUiSnapshot {
            step,
            can_undo: self.coord_radar.can_undo(),
            candidates: self.coord_radar.candidates.clone(),
            status,
        };
        let _ = self.ui_sync_tx.send(DaemonUiSync::CoordRadarSnapshot(snap));
        self.wake_ui();
    }

    fn handle_job(&mut self, job: CaptureJob) {
        let cfg = self.current_cfg();
        match job {
            CaptureJob::Hotkey(action) => self.handle_hotkey_capture(action, &cfg),
            CaptureJob::ActionStart { initial_exact } => {
                self.run_action_start(initial_exact, &cfg, false);
            }
            CaptureJob::ActionApply {
                action,
                primary,
                secondary,
            } => {
                self.run_action_apply(action, primary, secondary, &cfg, false);
            }
            CaptureJob::ActionUndo => self.run_action_undo(&cfg),
            CaptureJob::ActionReset => {
                self.action_engine.reset();
                self.emit_action_snapshot(String::from(
                    "已重置采集会话，等待发起首次扫描或按首采快捷键",
                ));
            }
            CaptureJob::ActionRefreshVisible => {
                if !self.action_engine.has_raw_snapshot()
                    && !self.action_engine.candidates.is_empty()
                    && let Some(target) = self.current_target()
                    && let Ok(handle) = OwnedHandle::open_memory(target.pid, false)
                {
                    self.action_engine
                        .refresh_visible_candidates_live(&handle, MAX_VISIBLE_SNAPSHOT_ITEMS);
                    self.emit_action_snapshot(String::new());
                }
            }
            CaptureJob::ActionReplaceCandidates(records) => {
                self.action_engine.candidates = records;
                let count = self.action_engine.candidates.len();
                self.emit_action_snapshot(format!(
                    "[二分试改收敛] 已更新候选池，当前剩余 {count} 个地址"
                ));
            }
            CaptureJob::RadarBaseline => self.run_diff_baseline(&cfg),
            CaptureJob::RadarActive => self.run_diff_active(&cfg),
            CaptureJob::RadarRestored => self.run_diff_restored(&cfg),
            CaptureJob::RadarUndo => self.run_diff_undo(&cfg),
            CaptureJob::RadarReset => {
                self.diff_radar.set_target_type(cfg.diff_target);
                self.diff_radar.clear();
                self.emit_diff_snapshot(String::from(
                    "就绪：保持常态按首采键拍下基准，触发状态变化后按次采键，恢复常态后按确证键",
                ));
            }
            CaptureJob::CoordBaseline => self.run_coord_baseline(&cfg),
            CaptureJob::CoordActive => self.run_coord_active(&cfg),
            CaptureJob::CoordRefine { expect_moved } => self.run_coord_refine(expect_moved, &cfg),
            CaptureJob::CoordUndo => self.run_coord_undo(&cfg),
            CaptureJob::CoordReset => {
                self.coord_radar = CoordinateRadar::with_precision(cfg.coord_precision);
                self.emit_coord_snapshot(
                    0,
                    String::from("就绪：角色静止时采样基准，移动后过滤位移"),
                );
            }
        }
    }

    fn handle_hotkey_capture(&mut self, action: CaptureAction, cfg: &CaptureRoutingConfig) {
        match cfg.route {
            ActiveCaptureRoute::ActionScan => match action {
                CaptureAction::SnapshotInitial => {
                    let initial_exact = if cfg.wizard_is_known_tab {
                        let trimmed = cfg.exact_input.trim();
                        if trimmed.is_empty() {
                            None
                        } else {
                            match trimmed.parse::<f64>() {
                                Ok(v) if v.is_finite() => Some(v),
                                _ => {
                                    self.audio.play(CueKind::EmptyOrError);
                                    let msg = format!(
                                        "[首采失败] 已知数值输入“{trimmed}”不是有效数字，请修正或切到未知数值页"
                                    );
                                    self.update_overlay(cfg.route, &msg, &cfg.hotkey_bar_hint);
                                    self.emit_action_snapshot(msg);
                                    return;
                                }
                            }
                        }
                    } else {
                        None
                    };
                    self.run_action_start(initial_exact, cfg, true);
                }
                CaptureAction::FilterDecreased => {
                    self.run_action_apply(PlayerAction::Decreased, None, None, cfg, true);
                }
                CaptureAction::FilterIncreased => {
                    self.run_action_apply(PlayerAction::Increased, None, None, cfg, true);
                }
                CaptureAction::FilterUnchanged => {
                    self.run_action_apply(PlayerAction::Unchanged, None, None, cfg, true);
                }
                CaptureAction::FilterChanged => {
                    self.run_action_apply(PlayerAction::Changed, None, None, cfg, true);
                }
                CaptureAction::FilterReturnedToInitial => {
                    self.run_action_apply(PlayerAction::ReturnedToInitial, None, None, cfg, true);
                }
                CaptureAction::UndoLastScan => self.run_action_undo(cfg),
                CaptureAction::ToggleCapturePause => {}
            },
            ActiveCaptureRoute::DifferentialRadar => match action {
                CaptureAction::SnapshotInitial => self.run_diff_baseline(cfg),
                CaptureAction::FilterDecreased
                | CaptureAction::FilterIncreased
                | CaptureAction::FilterChanged => {
                    if self.diff_radar.baseline_count() == 0 {
                        self.audio.play(CueKind::EmptyOrError);
                        let msg = String::from("请先按首采快捷键拍下第 1 步常态基准");
                        self.update_overlay(cfg.route, &msg, &cfg.hotkey_bar_hint);
                        self.emit_diff_snapshot(msg);
                    } else {
                        self.run_diff_active(cfg);
                    }
                }
                CaptureAction::FilterReturnedToInitial | CaptureAction::FilterUnchanged => {
                    if self.diff_radar.current_step() >= 2 {
                        self.run_diff_restored(cfg);
                    } else {
                        self.audio.play(CueKind::EmptyOrError);
                        let msg = String::from("请先完成第 1 步常态基准与第 2 步触发态采样");
                        self.update_overlay(cfg.route, &msg, &cfg.hotkey_bar_hint);
                        self.emit_diff_snapshot(msg);
                    }
                }
                CaptureAction::UndoLastScan => self.run_diff_undo(cfg),
                CaptureAction::ToggleCapturePause => {}
            },
            ActiveCaptureRoute::CoordinateRadar => match action {
                CaptureAction::SnapshotInitial => self.run_coord_baseline(cfg),
                CaptureAction::FilterDecreased
                | CaptureAction::FilterIncreased
                | CaptureAction::FilterChanged => {
                    if !self.coord_radar.has_baseline() {
                        self.audio.play(CueKind::EmptyOrError);
                        let msg = String::from("请先让角色静止并按首采快捷键采集坐标基准");
                        self.update_overlay(cfg.route, &msg, &cfg.hotkey_bar_hint);
                        self.emit_coord_snapshot(0, msg);
                    } else if !self.coord_radar.has_analyzed()
                        || self.coord_radar.candidates.is_empty()
                    {
                        self.run_coord_active(cfg);
                    } else {
                        self.run_coord_refine(true, cfg);
                    }
                }
                CaptureAction::FilterUnchanged | CaptureAction::FilterReturnedToInitial => {
                    if !self.coord_radar.candidates.is_empty() {
                        self.run_coord_refine(false, cfg);
                    } else {
                        self.audio.play(CueKind::EmptyOrError);
                        let msg = String::from("请先完成静止基准与首次移动采集后再执行静止排噪");
                        self.update_overlay(cfg.route, &msg, &cfg.hotkey_bar_hint);
                        self.emit_coord_snapshot(usize::from(self.coord_radar.has_baseline()), msg);
                    }
                }
                CaptureAction::UndoLastScan => self.run_coord_undo(cfg),
                CaptureAction::ToggleCapturePause => {}
            },
            ActiveCaptureRoute::ExpertScanner => {
                self.handle_expert_hotkey(action, cfg);
            }
        }
    }

    fn run_action_start(
        &mut self,
        initial_exact: Option<f64>,
        cfg: &CaptureRoutingConfig,
        from_hotkey: bool,
    ) {
        let Some(target) = self.current_target() else {
            self.audio.play(CueKind::EmptyOrError);
            self.emit_action_snapshot(String::from("未连接目标进程，请先在左侧双击连接游戏进程"));
            return;
        };
        let _guard = self.set_busy("正在采集初始内存快照...");
        self.update_overlay(cfg.route, "正在采集初始内存快照...", &cfg.hotkey_bar_hint);

        let mut next_engine = ActionScanEngine::new(cfg.preset);
        next_engine.custom_types = if cfg.custom_types.is_empty() {
            None
        } else {
            Some(cfg.custom_types.clone())
        };
        if let Some(step) = cfg.alignment_step {
            next_engine.alignment_step = step.max(1);
        }
        next_engine.active_codec = cfg.active_codec.clone();

        let prefix = if from_hotkey { "[热键首采] " } else { "" };
        match OwnedHandle::open_memory(target.pid, false) {
            Ok(handle) => match next_engine.start_scan_cancellable(
                &handle,
                cfg.preset,
                initial_exact,
                Some(self.capture_cancel.as_ref()),
            ) {
                Ok(count) => {
                    if !next_engine.has_raw_snapshot() && count > 0 {
                        next_engine.enrich_top_candidates_live(&handle, &target.modules, 100);
                    }
                    let mib = next_engine.last_scanned_bytes() / (1024 * 1024);
                    let disk_note = if next_engine.is_disk_backed() {
                        "，已启用临时磁盘溢出"
                    } else {
                        ""
                    };
                    let trunc_note = if next_engine.was_truncated() {
                        "（部分类型达到单轮候选上限，请继续筛选）"
                    } else {
                        ""
                    };
                    let status = if let Some(exact) = initial_exact {
                        self.play_count_cue(count, false);
                        format!(
                            "{prefix}首次扫描完成：覆盖 {mib} MiB，匹配精确值 {exact} 共 {count} 项{trunc_note}。回游戏改变该值后继续筛选。"
                        )
                    } else {
                        self.play_count_cue(count, true);
                        format!(
                            "{prefix}未知初值全量快照就绪：覆盖 {mib} MiB（约 {count} 槽位{disk_note}）。切回游戏改变数值后按减少/增加/未变快捷键。"
                        )
                    };
                    self.action_engine = next_engine;
                    self.update_overlay(
                        cfg.route,
                        &if initial_exact.is_some() {
                            format!("首扫命中 {count} 项")
                        } else {
                            format!("全量基准已拍下 ({mib} MiB)")
                        },
                        &cfg.hotkey_bar_hint,
                    );
                    self.emit_action_snapshot(status);
                }
                Err(e) => {
                    self.audio.play(CueKind::EmptyOrError);
                    let msg = format!("{prefix}初始扫描失败: {e}");
                    self.update_overlay(cfg.route, &msg, &cfg.hotkey_bar_hint);
                    self.emit_action_snapshot(msg);
                }
            },
            Err(e) => {
                self.audio.play(CueKind::EmptyOrError);
                let msg = format!("{prefix}打开目标进程失败 (PID {}): {e}", target.pid);
                self.update_overlay(cfg.route, &msg, &cfg.hotkey_bar_hint);
                self.emit_action_snapshot(msg);
            }
        }
    }

    fn run_action_apply(
        &mut self,
        action: PlayerAction,
        primary: Option<f64>,
        secondary: Option<f64>,
        cfg: &CaptureRoutingConfig,
        from_hotkey: bool,
    ) {
        let Some(target) = self.current_target() else {
            self.audio.play(CueKind::EmptyOrError);
            self.emit_action_snapshot(String::from("未连接目标进程"));
            return;
        };
        if !self.action_engine.is_active() {
            self.audio.play(CueKind::EmptyOrError);
            let msg = String::from("尚未采集初始快照，请先执行首次扫描或按首采快捷键");
            self.update_overlay(cfg.route, &msg, &cfg.hotkey_bar_hint);
            self.emit_action_snapshot(msg);
            return;
        }

        let _guard = self.set_busy(&format!("正在筛选: {}...", action.label()));
        self.update_overlay(
            cfg.route,
            &format!("正在筛选: {}...", action.label()),
            &cfg.hotkey_bar_hint,
        );

        self.action_engine.custom_types = if cfg.custom_types.is_empty() {
            None
        } else {
            Some(cfg.custom_types.clone())
        };
        if let Some(step) = cfg.alignment_step {
            self.action_engine.alignment_step = step.max(1);
        }
        self.action_engine.active_codec = cfg.active_codec.clone();

        let expects_change = matches!(
            action,
            PlayerAction::Decreased
                | PlayerAction::Increased
                | PlayerAction::Changed
                | PlayerAction::IncreasedBy
                | PlayerAction::DecreasedBy
        );
        let pause_note = self.paused_warning_suffix(expects_change);
        let prefix = if from_hotkey { "[热键筛选] " } else { "" };

        match OwnedHandle::open_memory(target.pid, false) {
            Ok(handle) => match self.action_engine.apply_action_ext_cancellable(
                &handle,
                action,
                primary,
                secondary,
                Some(self.capture_cancel.as_ref()),
            ) {
                Ok(count) => {
                    if count > 0 {
                        self.action_engine.enrich_top_candidates_live(
                            &handle,
                            &target.modules,
                            100,
                        );
                    }
                    self.play_count_cue(count, false);
                    let round_done = self.action_engine.round.saturating_sub(1);
                    let status = if count == 0 {
                        format!(
                            "{prefix}第 {round_done} 轮（{}）筛选后剩余 0 项。可按撤销键退回上一轮重试。{pause_note}",
                            action.label()
                        )
                    } else if count <= 10 {
                        format!(
                            "{prefix}第 {round_done} 轮（{}）已收敛至 {count} 项，可切回窗口锁定或用二分试改排除 UI 假副本。",
                            action.label()
                        )
                    } else {
                        let trunc = if self.action_engine.was_truncated() {
                            "（已达单类型上限，请继续做动作筛选）"
                        } else {
                            ""
                        };
                        format!(
                            "{prefix}第 {round_done} 轮（{}）完成：剩余 {count} 项{trunc}。{pause_note}",
                            action.label()
                        )
                    };
                    self.update_overlay(
                        cfg.route,
                        &format!("第 {round_done} 轮 ({}) -> 剩余 {count} 项", action.label()),
                        &cfg.hotkey_bar_hint,
                    );
                    self.emit_action_snapshot(status);
                }
                Err(e) => {
                    self.audio.play(CueKind::EmptyOrError);
                    let msg = format!("{prefix}筛选失败: {e}");
                    self.update_overlay(cfg.route, &msg, &cfg.hotkey_bar_hint);
                    self.emit_action_snapshot(msg);
                }
            },
            Err(e) => {
                self.audio.play(CueKind::EmptyOrError);
                let msg = format!("{prefix}打开目标进程失败: {e}");
                self.update_overlay(cfg.route, &msg, &cfg.hotkey_bar_hint);
                self.emit_action_snapshot(msg);
            }
        }
    }

    fn run_action_undo(&mut self, cfg: &CaptureRoutingConfig) {
        if self.action_engine.undo_last_step() {
            self.audio.play(CueKind::UndoOrPause);
            let count = self.action_engine.candidate_count();
            let round = self.action_engine.round.saturating_sub(1);
            let msg = if self.action_engine.has_raw_snapshot() {
                String::from("[已撤销至初始全量快照] 可重新在游戏内触发变化后筛选")
            } else {
                format!("[已撤销上一轮] 恢复至第 {round} 轮，候选数: {count} 项")
            };
            self.update_overlay(
                cfg.route,
                &format!("已撤销 -> 剩余 {count} 项"),
                &cfg.hotkey_bar_hint,
            );
            self.emit_action_snapshot(msg);
        } else {
            self.audio.play(CueKind::EmptyOrError);
            let msg = String::from("当前已是初始状态，没有可撤销的上一轮记录");
            self.update_overlay(cfg.route, &msg, &cfg.hotkey_bar_hint);
            self.emit_action_snapshot(msg);
        }
    }

    fn run_diff_baseline(&mut self, cfg: &CaptureRoutingConfig) {
        let Some(target) = self.current_target() else {
            self.audio.play(CueKind::EmptyOrError);
            self.emit_diff_snapshot(String::from("未连接目标进程"));
            return;
        };
        let _guard = self.set_busy("正在采集状态差分常态基准...");
        self.diff_radar.set_target_type(cfg.diff_target);
        match OwnedHandle::open_memory(target.pid, false) {
            Ok(handle) => match self
                .diff_radar
                .sample_baseline_cancellable(&handle, Some(self.capture_cancel.as_ref()))
            {
                Ok(slots) => {
                    self.audio.play(CueKind::CaptureStart);
                    let msg = format!(
                        "[第 1 步常态基准就绪] 已快照 {slots} 个槽位。请切回游戏触发状态（冲刺/施法进冷却/开启增益）后执行第 2 步。"
                    );
                    self.update_overlay(cfg.route, "第 1 步常态基准就绪", &cfg.hotkey_bar_hint);
                    self.emit_diff_snapshot(msg);
                }
                Err(e) => {
                    self.audio.play(CueKind::EmptyOrError);
                    self.emit_diff_snapshot(format!("常态基准采样失败: {e}"));
                }
            },
            Err(e) => {
                self.audio.play(CueKind::EmptyOrError);
                self.emit_diff_snapshot(format!("打开进程失败: {e}"));
            }
        }
    }

    fn run_diff_active(&mut self, cfg: &CaptureRoutingConfig) {
        let Some(target) = self.current_target() else {
            self.audio.play(CueKind::EmptyOrError);
            self.emit_diff_snapshot(String::from("未连接目标进程"));
            return;
        };
        let _guard = self.set_busy("正在比对触发态变化...");
        let pause_note = self.paused_warning_suffix(true);
        match OwnedHandle::open_memory(target.pid, false) {
            Ok(handle) => match self
                .diff_radar
                .sample_active_cancellable(&handle, Some(self.capture_cancel.as_ref()))
            {
                Ok(count) => {
                    self.play_count_cue(count, false);
                    let msg = format!(
                        "[第 2 步触发态完成] 命中 {count} 项变动候选。请让状态恢复常态（停下/冷却推进或结束）后执行第 3 步确证。{pause_note}"
                    );
                    self.update_overlay(
                        cfg.route,
                        &format!("第 2 步触发态: {count} 项候选"),
                        &cfg.hotkey_bar_hint,
                    );
                    self.emit_diff_snapshot(msg);
                }
                Err(e) => {
                    self.audio.play(CueKind::EmptyOrError);
                    self.emit_diff_snapshot(format!("触发态采样失败: {e}"));
                }
            },
            Err(e) => {
                self.audio.play(CueKind::EmptyOrError);
                self.emit_diff_snapshot(format!("打开进程失败: {e}"));
            }
        }
    }

    fn run_diff_restored(&mut self, cfg: &CaptureRoutingConfig) {
        let Some(target) = self.current_target() else {
            self.audio.play(CueKind::EmptyOrError);
            self.emit_diff_snapshot(String::from("未连接目标进程"));
            return;
        };
        let _guard = self.set_busy("正在验证恢复常态...");
        match OwnedHandle::open_memory(target.pid, false) {
            Ok(handle) => match self.diff_radar.sample_restored(&handle) {
                Ok(count) => {
                    self.play_count_cue(count, false);
                    let msg = if count == 0 {
                        String::from(
                            "[第 3 步确证后剩余 0 项] 可按撤销键退回第 2 步候选重新确认恢复时机",
                        )
                    } else {
                        format!(
                            "[第 3 步恢复确证完成] 锁定 {count} 项往返吻合候选，可按顺序小幅试改验证。"
                        )
                    };
                    self.update_overlay(
                        cfg.route,
                        &format!("第 3 步确证: 剩余 {count} 项"),
                        &cfg.hotkey_bar_hint,
                    );
                    self.emit_diff_snapshot(msg);
                }
                Err(e) => {
                    self.audio.play(CueKind::EmptyOrError);
                    self.emit_diff_snapshot(format!("恢复态采样失败: {e}"));
                }
            },
            Err(e) => {
                self.audio.play(CueKind::EmptyOrError);
                self.emit_diff_snapshot(format!("打开进程失败: {e}"));
            }
        }
    }

    fn run_diff_undo(&mut self, cfg: &CaptureRoutingConfig) {
        if self.diff_radar.undo_last_step() {
            self.audio.play(CueKind::UndoOrPause);
            let step = self.diff_radar.current_step();
            let count = self.diff_radar.candidates().len();
            let msg = format!("[已撤销上一步] 已退回第 {step} 步（当前候选 {count} 项）");
            self.update_overlay(cfg.route, &msg, &cfg.hotkey_bar_hint);
            self.emit_diff_snapshot(msg);
        } else {
            self.audio.play(CueKind::EmptyOrError);
            self.emit_diff_snapshot(String::from("当前无可撤销的状态差分步骤"));
        }
    }

    fn run_coord_baseline(&mut self, cfg: &CaptureRoutingConfig) {
        let Some(target) = self.current_target() else {
            self.audio.play(CueKind::EmptyOrError);
            self.emit_coord_snapshot(0, String::from("未连接目标进程"));
            return;
        };
        let _guard = self.set_busy("正在采集坐标静止基准...");
        self.coord_radar = CoordinateRadar::with_precision(cfg.coord_precision);
        match OwnedHandle::open_memory(target.pid, false) {
            Ok(handle) => match self
                .coord_radar
                .capture_baseline_live(&handle, Some(self.capture_cancel.as_ref()))
            {
                Ok(slots) => {
                    self.audio.play(CueKind::CaptureStart);
                    let msg = format!(
                        "[静止基准已就绪] 已快照 {slots} 个槽位（模式: {}）。请在游戏内移动一段距离后按移动采集键。",
                        cfg.coord_precision.short_tag()
                    );
                    self.update_overlay(cfg.route, "坐标静止基准已就绪", &cfg.hotkey_bar_hint);
                    self.emit_coord_snapshot(1, msg);
                }
                Err(e) => {
                    self.audio.play(CueKind::EmptyOrError);
                    self.emit_coord_snapshot(0, format!("坐标基准采集失败: {e}"));
                }
            },
            Err(e) => {
                self.audio.play(CueKind::EmptyOrError);
                self.emit_coord_snapshot(0, format!("打开进程失败: {e}"));
            }
        }
    }

    fn run_coord_active(&mut self, cfg: &CaptureRoutingConfig) {
        let Some(target) = self.current_target() else {
            self.audio.play(CueKind::EmptyOrError);
            self.emit_coord_snapshot(0, String::from("未连接目标进程"));
            return;
        };
        let _guard = self.set_busy("正在比对坐标位移...");
        let pause_note = self.paused_warning_suffix(true);
        match OwnedHandle::open_memory(target.pid, false) {
            Ok(handle) => match self.coord_radar.analyze_movement_live(
                &handle,
                0.5,
                50_000.0,
                Some(self.capture_cancel.as_ref()),
            ) {
                Ok([]) => {
                    self.audio.play(CueKind::EmptyOrError);
                    let msg = format!(
                        "[未检出有效位移] 请确认角色已移动一段距离后再采，或切换 f32/UE5 f64 坐标精度。{pause_note}"
                    );
                    self.update_overlay(cfg.route, "未检出坐标位移", &cfg.hotkey_bar_hint);
                    self.emit_coord_snapshot(1, msg);
                }
                Ok(cands) => {
                    let n = cands.len();
                    let first = cands[0].clone();
                    self.play_count_cue(n, false);
                    let msg = format!(
                        "[发现 {n} 组坐标候选] 首选 0x{:016X} [{}] (位移 {:.1})。建议站定不动再按“未变/静止排噪”剔除镜头与粒子。",
                        first.address,
                        first.precision.short_tag(),
                        first.displacement
                    );
                    self.update_overlay(
                        cfg.route,
                        &format!("发现 {n} 组坐标候选"),
                        &cfg.hotkey_bar_hint,
                    );
                    self.emit_coord_snapshot(2, msg);
                }
                Err(e) => {
                    self.audio.play(CueKind::EmptyOrError);
                    self.emit_coord_snapshot(1, format!("位移分析失败: {e}"));
                }
            },
            Err(e) => {
                self.audio.play(CueKind::EmptyOrError);
                self.emit_coord_snapshot(1, format!("打开进程失败: {e}"));
            }
        }
    }

    fn run_coord_refine(&mut self, expect_moved: bool, cfg: &CaptureRoutingConfig) {
        let Some(target) = self.current_target() else {
            self.audio.play(CueKind::EmptyOrError);
            return;
        };
        let action_desc = if expect_moved {
            "再次移动收敛"
        } else {
            "原地静止排噪"
        };
        let _guard = self.set_busy(&format!("正在执行{action_desc}..."));
        match OwnedHandle::open_memory(target.pid, false) {
            Ok(handle) => {
                match self
                    .coord_radar
                    .refine_candidates_live(&handle, expect_moved, 0.2, 50_000.0)
                {
                    Ok([]) => {
                        self.audio.play(CueKind::EmptyOrError);
                        let msg =
                            format!("[{action_desc}后剩余 0 组] 可按撤销键退回上一轮候选列表。");
                        self.update_overlay(cfg.route, &msg, &cfg.hotkey_bar_hint);
                        self.emit_coord_snapshot(2, msg);
                    }
                    Ok(cands) => {
                        let n = cands.len();
                        let addr = cands[0].address;
                        let tag = cands[0].precision.short_tag();
                        self.play_count_cue(n, false);
                        let msg = format!(
                            "[{action_desc}完成] 剩余 {n} 组坐标候选，当前激活 0x{addr:016X} [{tag}]。"
                        );
                        self.update_overlay(
                            cfg.route,
                            &format!("{action_desc} -> 剩余 {n} 组"),
                            &cfg.hotkey_bar_hint,
                        );
                        self.emit_coord_snapshot(2, msg);
                    }
                    Err(e) => {
                        self.audio.play(CueKind::EmptyOrError);
                        self.emit_coord_snapshot(2, format!("{action_desc}失败: {e}"));
                    }
                }
            }
            Err(e) => {
                self.audio.play(CueKind::EmptyOrError);
                self.emit_coord_snapshot(2, format!("打开进程失败: {e}"));
            }
        }
    }

    fn run_coord_undo(&mut self, cfg: &CaptureRoutingConfig) {
        if self.coord_radar.undo_last_step() {
            self.audio.play(CueKind::UndoOrPause);
            let n = self.coord_radar.candidates.len();
            let step = if n > 0 {
                2
            } else {
                usize::from(self.coord_radar.has_baseline())
            };
            let msg = if n > 0 {
                format!("[已撤销上一轮坐标精筛] 恢复 {n} 组坐标候选")
            } else {
                String::from("[已退回静止基准态] 可在移动角色后重新采集位移")
            };
            self.update_overlay(cfg.route, &msg, &cfg.hotkey_bar_hint);
            self.emit_coord_snapshot(step, msg);
        } else {
            self.audio.play(CueKind::EmptyOrError);
            self.emit_coord_snapshot(0, String::from("当前没有可撤销的坐标筛选记录"));
        }
    }

    fn handle_expert_hotkey(&mut self, action: CaptureAction, cfg: &CaptureRoutingConfig) {
        if self.expert_scan_busy.load(Ordering::Acquire) {
            self.audio.play(CueKind::BusyIgnored);
            return;
        }
        let Some(identity) = cfg.expert_identity.clone() else {
            self.audio.play(CueKind::EmptyOrError);
            return;
        };

        if action == CaptureAction::UndoLastScan {
            if self.expert_backend.undo_scan() {
                self.audio.play(CueKind::UndoOrPause);
                let count = self.expert_backend.result_count();
                let summary = format!("[热键撤销] 已恢复上一轮 {count} 个候选地址");
                self.update_overlay(cfg.route, &summary, &cfg.hotkey_bar_hint);
                let _ = self
                    .ui_sync_tx
                    .send(DaemonUiSync::ExpertScanUpdated { summary });
                self.wake_ui();
            } else {
                self.audio.play(CueKind::EmptyOrError);
            }
            return;
        }

        let _guard = self.set_busy("专家扫描执行中...");
        self.expert_scan_busy.store(true, Ordering::Release);
        self.expert_backend.set_codec(cfg.expert_codec.clone());

        let result_msg = if action == CaptureAction::SnapshotInitial {
            let _ = self.expert_backend.attach(identity.clone());
            let req = ScanRequest {
                session_id: format!("expert-hk-{}", identity.pid),
                identity,
                value_type: cfg.expert_value_type,
                mode: cfg.expert_scan_mode,
                value: if cfg.expert_scan_mode == ScanMode::Exact {
                    Some(cfg.expert_value_input.clone())
                } else {
                    None
                },
                value2: None,
                alignment: Some(cfg.expert_value_type.natural_alignment()),
                mapped_memory: cfg.expert_mapped_memory,
            };
            self.expert_backend
                .first_scan(&req)
                .map(|_| {
                    let count = self.expert_backend.result_count();
                    self.play_count_cue(count, self.expert_backend.is_snapshot_mode());
                    format!("[热键首扫完成] 当前结果: {count} 项")
                })
                .map_err(|e| e.to_string())
        } else {
            let filter = match action {
                CaptureAction::FilterDecreased => NextScanFilter::Decreased,
                CaptureAction::FilterIncreased => NextScanFilter::Increased,
                CaptureAction::FilterUnchanged => NextScanFilter::Unchanged,
                CaptureAction::FilterChanged => NextScanFilter::Changed,
                CaptureAction::FilterReturnedToInitial => NextScanFilter::UnchangedFromFirst,
                _ => cfg.expert_filter,
            };
            let filter_val = if filter == NextScanFilter::Between {
                Some(format!(
                    "{}..{}",
                    cfg.expert_value_input.trim(),
                    cfg.expert_value2_input.trim()
                ))
            } else if filter.requires_value_input() {
                Some(cfg.expert_value_input.clone())
            } else {
                None
            };
            self.expert_backend
                .next_scan(filter, filter_val.as_deref())
                .map(|_| {
                    let count = self.expert_backend.result_count();
                    self.play_count_cue(count, false);
                    format!("[热键次扫 ({}) 完成] 剩余 {count} 项", filter.label())
                })
                .map_err(|e| e.to_string())
        };

        self.expert_scan_busy.store(false, Ordering::Release);
        let summary = match result_msg {
            Ok(msg) => msg,
            Err(err) => {
                self.audio.play(CueKind::EmptyOrError);
                format!("[热键专家扫描失败] {err}")
            }
        };
        self.update_overlay(cfg.route, &summary, &cfg.hotkey_bar_hint);
        let _ = self
            .ui_sync_tx
            .send(DaemonUiSync::ExpertScanUpdated { summary });
        self.wake_ui();
    }
}

//! 游戏内免切屏采集的即时声音提示与可选置顶穿透状态浮条。
//!
//! 设计边界：
//! - 声音提示采用独立后台线程调用 Win32 `Beep`，不阻塞热键采样线程与 GUI 线程；在 `#[cfg(test)]` 下默认静音并记录计数以便断言。
//! - 置顶浮条采用独立消息循环线程上的纯 Win32 GDI 弹出窗口（`WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED | WS_EX_TRANSPARENT`），
//!   不抢占游戏焦点、鼠标完全点击穿透、绝不向目标游戏注入任何图形钩子。仅在用户显式开启时按需创建窗口线程。

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread::{self, JoinHandle};

/// 采集阶段声音提示类型。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CueKind {
    /// 开始首轮快照或拍下静止基准（双短升音）
    CaptureStart,
    /// 完成一轮筛选，仍有较多候选需继续收敛（单声确认音）
    StepFiltered,
    /// 候选已收敛至 <= 10 项，可切回窗口锁定或二分排假（三连升音）
    ConvergedReady,
    /// 结果归零或目标未连接/读取失败（低沉双音，提示可按撤销键回退）
    EmptyOrError,
    /// 撤销上一轮或切换进程暂停状态（中音单声）
    UndoOrPause,
    /// 后台正在执行上一轮扫描，忽略重复按键（短促轻提示）
    BusyIgnored,
}

impl CueKind {
    const fn tones(self) -> &'static [(u32, u32)] {
        match self {
            Self::CaptureStart => &[(580, 40), (780, 50)],
            Self::StepFiltered => &[(880, 45)],
            Self::ConvergedReady => &[(784, 40), (1046, 45), (1318, 65)],
            Self::EmptyOrError => &[(330, 65), (240, 85)],
            Self::UndoOrPause => &[(520, 55)],
            Self::BusyIgnored => &[(440, 25)],
        }
    }
}

pub(crate) struct AudioCuePlayer {
    enabled: Arc<AtomicBool>,
    played_counter: Arc<AtomicUsize>,
    tx: Option<mpsc::Sender<CueKind>>,
    worker: Option<JoinHandle<()>>,
}

impl AudioCuePlayer {
    pub(crate) fn new(initial_enabled: bool) -> Self {
        let enabled = Arc::new(AtomicBool::new(initial_enabled));
        let played_counter = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = mpsc::channel::<CueKind>();

        let worker = thread::Builder::new()
            .name("UniversalTrainer-AudioCue".into())
            .spawn(move || {
                while let Ok(first) = rx.recv() {
                    // 连续快速按键时仅播放最新一条提示音，避免排队滞后
                    let latest = rx.try_iter().fold(first, |_, next| next);
                    #[cfg(not(test))]
                    {
                        for &(freq, dur_ms) in latest.tones() {
                            let _ = unsafe {
                                windows::Win32::System::Diagnostics::Debug::Beep(freq, dur_ms)
                            };
                        }
                    }
                    #[cfg(test)]
                    {
                        let _ = latest.tones();
                    }
                }
            })
            .ok();

        Self {
            enabled,
            played_counter,
            tx: Some(tx),
            worker,
        }
    }

    pub(crate) fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Ordering::Release);
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    pub(crate) fn play(&self, cue: CueKind) {
        if !self.is_enabled() {
            return;
        }
        self.played_counter.fetch_add(1, Ordering::Relaxed);
        if let Some(tx) = &self.tx {
            let _ = tx.send(cue);
        }
    }

    #[cfg(test)]
    pub(crate) fn played_count(&self) -> usize {
        self.played_counter.load(Ordering::Relaxed)
    }
}

impl Drop for AudioCuePlayer {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(not(test))]
const WM_OVERLAY_REFRESH: u32 = windows::Win32::UI::WindowsAndMessaging::WM_USER + 0x41;

static OVERLAY_SHARED_STATE: OnceLock<Mutex<(bool, String)>> = OnceLock::new();

fn overlay_shared() -> &'static Mutex<(bool, String)> {
    OVERLAY_SHARED_STATE
        .get_or_init(|| Mutex::new((false, String::from("[UniversalTrainer] 快捷键采集待命中"))))
}

/// 可选置顶点击穿透状态浮条控制器。
pub(crate) struct OverlayHud {
    enabled: Arc<AtomicBool>,
    last_text: Arc<Mutex<String>>,
    #[cfg(not(test))]
    hwnd_bits: Arc<AtomicUsize>,
    #[cfg(not(test))]
    spawned: AtomicBool,
    #[cfg(not(test))]
    thread_handle: Mutex<Option<JoinHandle<()>>>,
}

impl OverlayHud {
    pub(crate) fn new(initial_enabled: bool) -> Self {
        let hud = Self {
            enabled: Arc::new(AtomicBool::new(initial_enabled)),
            last_text: Arc::new(Mutex::new(String::from(
                "[UniversalTrainer] 快捷键采集待命中",
            ))),
            #[cfg(not(test))]
            hwnd_bits: Arc::new(AtomicUsize::new(0)),
            #[cfg(not(test))]
            spawned: AtomicBool::new(false),
            #[cfg(not(test))]
            thread_handle: Mutex::new(None),
        };
        if initial_enabled {
            hud.set_enabled(true);
        }
        hud
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    pub(crate) fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Ordering::Release);
        let cur_text = self
            .last_text
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        self.push_state(on, cur_text);
    }

    pub(crate) fn set_text(&self, text: impl Into<String>) {
        let text = text.into();
        {
            let mut g = self.last_text.lock().unwrap_or_else(|e| e.into_inner());
            *g = text.clone();
        }
        let vis = self.is_enabled();
        if vis {
            self.push_state(true, text);
        } else {
            let mut shared = overlay_shared().lock().unwrap_or_else(|e| e.into_inner());
            shared.1 = text;
        }
    }

    #[cfg(test)]
    pub(crate) fn current_text(&self) -> String {
        self.last_text
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn push_state(&self, visible: bool, text: String) {
        {
            let mut shared = overlay_shared().lock().unwrap_or_else(|e| e.into_inner());
            shared.0 = visible;
            shared.1 = text;
        }

        #[cfg(not(test))]
        {
            if visible && !self.spawned.swap(true, Ordering::AcqRel) {
                let hwnd_slot = Arc::clone(&self.hwnd_bits);
                let handle = thread::Builder::new()
                    .name("UniversalTrainer-OverlayHud".into())
                    .spawn(move || run_win32_overlay_loop(hwnd_slot))
                    .ok();
                if let Ok(mut slot) = self.thread_handle.lock() {
                    *slot = handle;
                }
                return;
            }

            let raw_hwnd = self.hwnd_bits.load(Ordering::Acquire);
            if raw_hwnd != 0 {
                let hwnd = windows::Win32::Foundation::HWND(raw_hwnd as *mut core::ffi::c_void);
                let _ = unsafe {
                    windows::Win32::UI::WindowsAndMessaging::PostMessageW(
                        Some(hwnd),
                        WM_OVERLAY_REFRESH,
                        windows::Win32::Foundation::WPARAM(0),
                        windows::Win32::Foundation::LPARAM(0),
                    )
                };
            }
        }
    }
}

impl Drop for OverlayHud {
    fn drop(&mut self) {
        #[cfg(not(test))]
        {
            let raw_hwnd = self.hwnd_bits.swap(0, Ordering::AcqRel);
            if raw_hwnd != 0 {
                let hwnd = windows::Win32::Foundation::HWND(raw_hwnd as *mut core::ffi::c_void);
                let _ = unsafe {
                    windows::Win32::UI::WindowsAndMessaging::PostMessageW(
                        Some(hwnd),
                        windows::Win32::UI::WindowsAndMessaging::WM_CLOSE,
                        windows::Win32::Foundation::WPARAM(0),
                        windows::Win32::Foundation::LPARAM(0),
                    )
                };
            }
            if let Ok(mut g) = self.thread_handle.lock()
                && let Some(h) = g.take()
            {
                let _ = h.join();
            }
        }
    }
}

#[cfg(not(test))]
fn run_win32_overlay_loop(hwnd_slot: Arc<AtomicUsize>) {
    use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::{
        CS_HREDRAW, CS_VREDRAW, CreateWindowExW, DispatchMessageW, GetMessageW, GetSystemMetrics,
        LWA_ALPHA, MSG, RegisterClassW, SM_CXSCREEN, SW_HIDE, SW_SHOWNOACTIVATE,
        SetLayeredWindowAttributes, ShowWindow, TranslateMessage, WNDCLASSW, WS_EX_LAYERED,
        WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT, WS_POPUP,
    };
    use windows::core::PCWSTR;

    static CLASS_REGISTERED: OnceLock<()> = OnceLock::new();
    let class_name: Vec<u16> = "UniversalTrainerCaptureHudClass\0".encode_utf16().collect();
    let window_title: Vec<u16> = "UniversalTrainerCaptureHud\0".encode_utf16().collect();

    let hinstance = unsafe { GetModuleHandleW(PCWSTR::null()) }.unwrap_or_default();

    CLASS_REGISTERED.get_or_init(|| {
        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(overlay_wndproc),
            hInstance: hinstance.into(),
            lpszClassName: PCWSTR(class_name.as_ptr()),
            ..Default::default()
        };
        unsafe {
            let _ = RegisterClassW(&wc);
        }
    });

    let screen_w = unsafe { GetSystemMetrics(SM_CXSCREEN) }.max(800);
    let bar_w = 680_i32.min(screen_w - 40);
    let bar_h = 30_i32;
    let pos_x = (screen_w - bar_w) / 2;
    let pos_y = 10_i32;

    let ex_style =
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED | WS_EX_TRANSPARENT;

    let Ok(hwnd) = (unsafe {
        CreateWindowExW(
            ex_style,
            PCWSTR(class_name.as_ptr()),
            PCWSTR(window_title.as_ptr()),
            WS_POPUP,
            pos_x,
            pos_y,
            bar_w,
            bar_h,
            Some(HWND::default()),
            None,
            Some(hinstance.into()),
            None,
        )
    }) else {
        return;
    };

    unsafe {
        let _ = SetLayeredWindowAttributes(hwnd, COLORREF(0), 230, LWA_ALPHA);
    }
    hwnd_slot.store(hwnd.0 as usize, Ordering::Release);

    let initial_vis = overlay_shared().lock().unwrap_or_else(|e| e.into_inner()).0;
    unsafe {
        let _ = ShowWindow(
            hwnd,
            if initial_vis {
                SW_SHOWNOACTIVATE
            } else {
                SW_HIDE
            },
        );
    }

    let mut msg = MSG::default();
    while unsafe { GetMessageW(&mut msg, None, 0, 0) }.into() {
        unsafe {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    hwnd_slot.store(0, Ordering::Release);

    unsafe extern "system" fn overlay_wndproc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        use windows::Win32::Foundation::{COLORREF, RECT};
        use windows::Win32::Graphics::Gdi::{
            BeginPaint, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, CreateFontW, CreateSolidBrush,
            DEFAULT_CHARSET, DEFAULT_PITCH, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER,
            DeleteObject, DrawTextW, EndPaint, FF_DONTCARE, FW_SEMIBOLD, FillRect, FrameRect,
            InvalidateRect, OUT_DEFAULT_PRECIS, PAINTSTRUCT, SelectObject, SetBkMode, SetTextColor,
            TRANSPARENT,
        };
        use windows::Win32::UI::WindowsAndMessaging::{
            DefWindowProcW, DestroyWindow, HWND_TOPMOST, PostQuitMessage, SW_HIDE,
            SW_SHOWNOACTIVATE, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SetWindowPos, ShowWindow,
            WM_CLOSE, WM_DESTROY, WM_PAINT,
        };

        match msg {
            m if m == WM_OVERLAY_REFRESH => {
                let vis = overlay_shared().lock().unwrap_or_else(|e| e.into_inner()).0;
                unsafe {
                    if vis {
                        let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                        let _ = SetWindowPos(
                            hwnd,
                            Some(HWND_TOPMOST),
                            0,
                            0,
                            0,
                            0,
                            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                        );
                        let _ = InvalidateRect(Some(hwnd), None, true);
                    } else {
                        let _ = ShowWindow(hwnd, SW_HIDE);
                    }
                }
                LRESULT(0)
            }
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
                if !hdc.is_invalid() {
                    let text = overlay_shared()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .1
                        .clone();
                    // BGR COLORREF: #131922 -> 0x00221913, #38BDF8 -> 0x00F8BD38, #E6EDF3 -> 0x00F3EDE6
                    let bg_brush = unsafe { CreateSolidBrush(COLORREF(0x0022_1913)) };
                    let border_brush = unsafe { CreateSolidBrush(COLORREF(0x00F8_BD38)) };
                    let rc = ps.rcPaint;
                    unsafe {
                        FillRect(hdc, &rc, bg_brush);
                        FrameRect(hdc, &rc, border_brush);
                        let _ = DeleteObject(bg_brush.into());
                        let _ = DeleteObject(border_brush.into());

                        let face: Vec<u16> = "Microsoft YaHei UI\0".encode_utf16().collect();
                        let font = CreateFontW(
                            -14,
                            0,
                            0,
                            0,
                            FW_SEMIBOLD.0 as i32,
                            0,
                            0,
                            0,
                            DEFAULT_CHARSET,
                            OUT_DEFAULT_PRECIS,
                            CLIP_DEFAULT_PRECIS,
                            CLEARTYPE_QUALITY,
                            (DEFAULT_PITCH.0 | FF_DONTCARE.0) as u32,
                            windows::core::PCWSTR(face.as_ptr()),
                        );
                        let old_font = SelectObject(hdc, font.into());
                        let _ = SetBkMode(hdc, TRANSPARENT);
                        let _ = SetTextColor(hdc, COLORREF(0x00F3_EDE6));

                        let mut text_rc = RECT {
                            left: rc.left + 10,
                            top: rc.top,
                            right: (rc.right - 10).max(rc.left + 10),
                            bottom: rc.bottom,
                        };
                        let mut wide: Vec<u16> = text.encode_utf16().collect();
                        let _ = DrawTextW(
                            hdc,
                            &mut wide,
                            &mut text_rc,
                            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                        );

                        let _ = SelectObject(hdc, old_font);
                        let _ = DeleteObject(font.into());
                    }
                }
                unsafe {
                    let _ = EndPaint(hwnd, &ps);
                }
                LRESULT(0)
            }
            WM_CLOSE => {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                LRESULT(0)
            }
            WM_DESTROY => {
                unsafe {
                    PostQuitMessage(0);
                }
                LRESULT(0)
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }
}

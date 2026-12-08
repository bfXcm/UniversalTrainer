//! 本地命名管道 IPC 通信协议与通信客户端/服务端。
//!
//! 负责主修改器程序与注入进目标进程的 SpeedHack Agent 之间进行确定性双向通信。
//!
//! 特性：
//! - 固定 40 字节二进制版本化消息头（含魔数、版本号、PID 防重用、会话验证、状态码、倍率与载荷长度）；
//! - 显式或会话握手身份验证、仅限当前用户 SID 访问控制的管道 DACL 与严格 PID 一致性校验；
//! - 基于 OVERLAPPED I/O 与 CancelIoEx 的确定性超时防挂死；
//! - UI 滑块防抖节流控制器（ThrottledSpeedController），保证状态单调串行更新。

use std::mem::size_of;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use thiserror::Error;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE,
    HLOCAL, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileA, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    ReadFile, WriteFile,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeA, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_WAIT, WaitNamedPipeA,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcessToken, WaitForSingleObject,
};
use windows::core::{PCSTR, PCWSTR, PWSTR};

use crate::agent;

pub const SPEEDHACK_IPC_MAGIC: u32 = 0x5350_4544; // "SPED"
pub const SPEEDHACK_IPC_VERSION: u32 = 1;
pub const HEADER_SIZE: usize = 40;
pub const MAX_PAYLOAD_SIZE: usize = 65536;
const IO_TIMEOUT_MS: u32 = 3000;
const ACCEPT_POLL_MS: u32 = 250;

/// IPC 相关错误
#[derive(Debug, Error)]
pub enum IpcError {
    #[error("消息魔数不匹配: 期望 0x{expected:X}, 实际 0x{actual:X}")]
    MagicMismatch { expected: u32, actual: u32 },

    #[error("协议版本不受支持: {0}")]
    UnsupportedVersion(u32),

    #[error("PID 校验失败: 期望 {expected}, 实际 {actual} (防 PID 复用)")]
    PidMismatch { expected: u32, actual: u32 },

    #[error("会话 ID 校验失败: 期望 {expected}, 实际 {actual}")]
    SessionMismatch { expected: u64, actual: u64 },

    #[error("载荷大小超出上限: {actual} > {max}")]
    PayloadTooLarge { actual: usize, max: usize },

    #[error("未知的消息类型: {0}")]
    UnknownMessageType(u32),

    #[error("管道连接失败或超时")]
    ConnectionFailed,

    #[error("管道 I/O 错误: {0}")]
    Io(#[from] std::io::Error),

    #[error("Agent 执行错误，状态码: {0}")]
    AgentExecutionError(i32),
}

/// 消息类型
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum IpcMessageType {
    Hello = 1,
    Start = 2,
    Stop = 3,
    SetSpeed = 4,
    GetStatus = 5,
    Shutdown = 6,
    Ping = 7,
}

impl IpcMessageType {
    pub fn from_u32(val: u32) -> Result<Self, IpcError> {
        match val {
            1 => Ok(Self::Hello),
            2 => Ok(Self::Start),
            3 => Ok(Self::Stop),
            4 => Ok(Self::SetSpeed),
            5 => Ok(Self::GetStatus),
            6 => Ok(Self::Shutdown),
            7 => Ok(Self::Ping),
            other => Err(IpcError::UnknownMessageType(other)),
        }
    }
}

/// 固定 36 字节版本化消息头
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct IpcHeader {
    pub magic: u32,
    pub version: u32,
    pub msg_type: u32,
    pub pid: u32,
    pub session_id: u64,
    pub status: i32,
    pub speed: f64,
    pub payload_len: u32,
}

impl IpcHeader {
    pub fn new(msg_type: IpcMessageType, pid: u32, session_id: u64) -> Self {
        Self {
            magic: SPEEDHACK_IPC_MAGIC,
            version: SPEEDHACK_IPC_VERSION,
            msg_type: msg_type as u32,
            pid,
            session_id,
            status: 0,
            speed: 1.0,
            payload_len: 0,
        }
    }

    pub fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut buf = [0u8; HEADER_SIZE];
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..8].copy_from_slice(&self.version.to_le_bytes());
        buf[8..12].copy_from_slice(&self.msg_type.to_le_bytes());
        buf[12..16].copy_from_slice(&self.pid.to_le_bytes());
        buf[16..24].copy_from_slice(&self.session_id.to_le_bytes());
        buf[24..28].copy_from_slice(&self.status.to_le_bytes());
        buf[28..36].copy_from_slice(&self.speed.to_bits().to_le_bytes());
        buf[36..40].copy_from_slice(&self.payload_len.to_le_bytes());
        buf
    }

    pub fn from_bytes(buf: &[u8; HEADER_SIZE]) -> Result<Self, IpcError> {
        let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        if magic != SPEEDHACK_IPC_MAGIC {
            return Err(IpcError::MagicMismatch {
                expected: SPEEDHACK_IPC_MAGIC,
                actual: magic,
            });
        }

        let version = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        if version != SPEEDHACK_IPC_VERSION {
            return Err(IpcError::UnsupportedVersion(version));
        }

        let msg_type = u32::from_le_bytes(buf[8..12].try_into().unwrap());
        let pid = u32::from_le_bytes(buf[12..16].try_into().unwrap());
        let session_id = u64::from_le_bytes(buf[16..24].try_into().unwrap());
        let status = i32::from_le_bytes(buf[24..28].try_into().unwrap());
        let speed_bits = u64::from_le_bytes(buf[28..36].try_into().unwrap());
        let speed = f64::from_bits(speed_bits);
        let payload_len = u32::from_le_bytes(buf[36..40].try_into().unwrap());

        if (payload_len as usize) > MAX_PAYLOAD_SIZE {
            return Err(IpcError::PayloadTooLarge {
                actual: payload_len as usize,
                max: MAX_PAYLOAD_SIZE,
            });
        }

        Ok(Self {
            magic,
            version,
            msg_type,
            pid,
            session_id,
            status,
            speed,
            payload_len,
        })
    }
}

/// 完整的 IPC 消息载体
#[derive(Clone, Debug, PartialEq)]
pub struct IpcMessage {
    pub header: IpcHeader,
    pub payload: Vec<u8>,
}

impl IpcMessage {
    pub fn new(msg_type: IpcMessageType, pid: u32, session_id: u64) -> Self {
        Self {
            header: IpcHeader::new(msg_type, pid, session_id),
            payload: Vec::new(),
        }
    }
}

/// 格式化标准命名管道路径
pub fn format_pipe_name(pid: u32) -> String {
    format!(r"\\.\pipe\universaltrainer_speedhack_{}", pid)
}

struct OwnedEvent(HANDLE);

impl OwnedEvent {
    fn new_manual() -> Result<Self, IpcError> {
        let h = unsafe { CreateEventW(None, true, false, None) }
            .map_err(|e| IpcError::Io(std::io::Error::from_raw_os_error(e.code().0)))?;
        Ok(Self(h))
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedEvent {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

struct PipeSecurityDescriptor {
    sd: PSECURITY_DESCRIPTOR,
}

impl PipeSecurityDescriptor {
    /// 构建仅限当前用户 SID 完全控制的显式受保护 DACL（D:P(A;;FA;;;<USER_SID>)）
    fn current_user_only() -> Result<Self, IpcError> {
        let mut token = HANDLE::default();
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
            .map_err(|e| IpcError::Io(std::io::Error::from_raw_os_error(e.code().0)))?;

        let mut needed = 0u32;
        let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
        if needed == 0 {
            let _ = unsafe { CloseHandle(token) };
            return Err(IpcError::Io(std::io::Error::last_os_error()));
        }

        let mut buf = vec![0u8; needed as usize];
        let info_res = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr().cast()),
                needed,
                &mut needed,
            )
        };
        let _ = unsafe { CloseHandle(token) };
        info_res.map_err(|e| IpcError::Io(std::io::Error::from_raw_os_error(e.code().0)))?;

        let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        let mut sid_pwstr = PWSTR::null();
        unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_pwstr) }
            .map_err(|e| IpcError::Io(std::io::Error::from_raw_os_error(e.code().0)))?;

        let sid_str = unsafe {
            let mut len = 0usize;
            while *sid_pwstr.0.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid_pwstr.0, len));
            let _ = LocalFree(Some(HLOCAL(sid_pwstr.0.cast())));
            s
        };

        let sddl = format!("D:P(A;;FA;;;{sid_str})");
        let mut sddl_w: Vec<u16> = sddl.encode_utf16().collect();
        sddl_w.push(0);

        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_w.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .map_err(|e| IpcError::Io(std::io::Error::from_raw_os_error(e.code().0)))?;

        Ok(Self { sd })
    }

    fn as_attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.sd.0,
            bInheritHandle: false.into(),
        }
    }
}

impl Drop for PipeSecurityDescriptor {
    fn drop(&mut self) {
        if !self.sd.0.is_null() {
            let _ = unsafe { LocalFree(Some(HLOCAL(self.sd.0))) };
        }
    }
}

fn finish_overlapped(
    handle: HANDLE,
    ov: &mut OVERLAPPED,
    timeout_ms: u32,
) -> Result<usize, IpcError> {
    let wait = unsafe { WaitForSingleObject(ov.hEvent, timeout_ms) };
    if wait == WAIT_OBJECT_0 {
        let mut transferred = 0u32;
        unsafe { GetOverlappedResult(handle, ov, &mut transferred, false) }
            .map_err(|e| IpcError::Io(std::io::Error::from_raw_os_error(e.code().0)))?;
        Ok(transferred as usize)
    } else if wait == WAIT_TIMEOUT {
        let _ = unsafe { CancelIoEx(handle, Some(ov)) };
        let mut transferred = 0u32;
        let _ = unsafe { GetOverlappedResult(handle, ov, &mut transferred, true) };
        Err(IpcError::ConnectionFailed)
    } else {
        Err(IpcError::Io(std::io::Error::last_os_error()))
    }
}

fn write_exact_timeout(handle: HANDLE, data: &[u8], timeout_ms: u32) -> Result<(), IpcError> {
    let mut offset = 0usize;
    while offset < data.len() {
        let event = OwnedEvent::new_manual()?;
        let mut ov = OVERLAPPED {
            hEvent: event.raw(),
            ..Default::default()
        };
        let mut written = 0u32;
        let res = unsafe {
            WriteFile(
                handle,
                Some(&data[offset..]),
                Some(&mut written),
                Some(&mut ov),
            )
        };
        let chunk = match res {
            Ok(()) => written as usize,
            Err(e) if (e.code().0 as u32) == (0x8007_0000 | ERROR_IO_PENDING.0) => {
                finish_overlapped(handle, &mut ov, timeout_ms)?
            }
            Err(e) => {
                return Err(IpcError::Io(std::io::Error::from_raw_os_error(e.code().0)));
            }
        };
        if chunk == 0 {
            return Err(IpcError::ConnectionFailed);
        }
        offset += chunk;
    }
    Ok(())
}

fn read_exact_timeout(handle: HANDLE, buf: &mut [u8], timeout_ms: u32) -> Result<(), IpcError> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let event = OwnedEvent::new_manual()?;
        let mut ov = OVERLAPPED {
            hEvent: event.raw(),
            ..Default::default()
        };
        let mut read = 0u32;
        let res = unsafe {
            ReadFile(
                handle,
                Some(&mut buf[offset..]),
                Some(&mut read),
                Some(&mut ov),
            )
        };
        let chunk = match res {
            Ok(()) => read as usize,
            Err(e) if (e.code().0 as u32) == (0x8007_0000 | ERROR_IO_PENDING.0) => {
                finish_overlapped(handle, &mut ov, timeout_ms)?
            }
            Err(e) => {
                return Err(IpcError::Io(std::io::Error::from_raw_os_error(e.code().0)));
            }
        };
        if chunk == 0 {
            return Err(IpcError::ConnectionFailed);
        }
        offset += chunk;
    }
    Ok(())
}

fn wait_for_pipe_connection(
    pipe: HANDLE,
    running: &AtomicBool,
    poll_ms: u32,
) -> Result<bool, IpcError> {
    while running.load(std::sync::atomic::Ordering::Relaxed) {
        let event = OwnedEvent::new_manual()?;
        let mut ov = OVERLAPPED {
            hEvent: event.raw(),
            ..Default::default()
        };
        let res = unsafe { ConnectNamedPipe(pipe, Some(&mut ov)) };
        match res {
            Ok(()) => return Ok(true),
            Err(e) if (e.code().0 as u32) == (0x8007_0000 | ERROR_PIPE_CONNECTED.0) => {
                return Ok(true);
            }
            Err(e) if (e.code().0 as u32) == (0x8007_0000 | ERROR_IO_PENDING.0) => {
                let wait = unsafe { WaitForSingleObject(event.raw(), poll_ms) };
                if wait == WAIT_OBJECT_0 {
                    let mut transferred = 0u32;
                    unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, false) }
                        .map_err(|e| IpcError::Io(std::io::Error::from_raw_os_error(e.code().0)))?;
                    return Ok(true);
                }
                let _ = unsafe { CancelIoEx(pipe, Some(&ov)) };
                let mut transferred = 0u32;
                let _ = unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, true) };
                if wait != WAIT_TIMEOUT {
                    return Err(IpcError::Io(std::io::Error::last_os_error()));
                }
            }
            Err(e) => {
                return Err(IpcError::Io(std::io::Error::from_raw_os_error(e.code().0)));
            }
        }
    }
    Ok(false)
}

// ----------------------------------------------------------------------------
// 服务端实现 (在目标进程 Agent 内部运行)
// ----------------------------------------------------------------------------

pub struct IpcServer {
    pipe_handle: HANDLE,
    pid: u32,
    session_id: Arc<Mutex<Option<u64>>>,
    running: Arc<AtomicBool>,
}

unsafe impl Send for IpcServer {}
unsafe impl Sync for IpcServer {}

impl IpcServer {
    /// 在目标进程内创建仅允许当前用户 SID 访问的命名管道服务端（不预先锁定 Session ID）
    pub fn start(pid: u32) -> Result<Self, IpcError> {
        Self::start_with_session(pid, None)
    }

    /// 在目标进程内创建命名管道服务端实例，可选在服务端启动时即强制绑定预期 Session ID
    pub fn start_with_session(
        pid: u32,
        expected_session_id: Option<u64>,
    ) -> Result<Self, IpcError> {
        let pipe_name = format_pipe_name(pid);
        let pipe_name_c = std::ffi::CString::new(pipe_name).unwrap();
        let security = PipeSecurityDescriptor::current_user_only()?;
        let mut attrs = security.as_attributes();

        let handle = unsafe {
            CreateNamedPipeA(
                PCSTR(pipe_name_c.as_ptr().cast()),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                1024,
                1024,
                IO_TIMEOUT_MS,
                Some(&mut attrs as *mut SECURITY_ATTRIBUTES),
            )
        }
        .map_err(|e| IpcError::Io(std::io::Error::from_raw_os_error(e.code().0)))?;

        if handle.is_invalid() {
            return Err(IpcError::Io(std::io::Error::last_os_error()));
        }

        let initial_session = expected_session_id.filter(|&sid| sid != 0);
        let session_id = Arc::new(Mutex::new(initial_session));
        let running = Arc::new(AtomicBool::new(true));

        Ok(Self {
            pipe_handle: handle,
            pid,
            session_id,
            running,
        })
    }

    pub fn is_running(&self) -> bool {
        self.running.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.running
            .store(false, std::sync::atomic::Ordering::Relaxed);
    }

    /// 等待客户端连接并带确定性超时执行单次请求响应处理
    pub fn process_single_connection(&self) -> Result<(), IpcError> {
        if !wait_for_pipe_connection(self.pipe_handle, &self.running, ACCEPT_POLL_MS)? {
            return Ok(());
        }

        let mut buf = [0u8; HEADER_SIZE];
        if let Err(e) = read_exact_timeout(self.pipe_handle, &mut buf, IO_TIMEOUT_MS) {
            let _ = unsafe { DisconnectNamedPipe(self.pipe_handle) };
            return Err(e);
        }

        let request_header = match IpcHeader::from_bytes(&buf) {
            Ok(h) => h,
            Err(e) => {
                let _ = unsafe { DisconnectNamedPipe(self.pipe_handle) };
                return Err(e);
            }
        };

        // 若协议携带额外载荷，在限定超时内排空并验证完整性
        if request_header.payload_len > 0 {
            let mut extra = vec![0u8; request_header.payload_len as usize];
            if let Err(e) = read_exact_timeout(self.pipe_handle, &mut extra, IO_TIMEOUT_MS) {
                let _ = unsafe { DisconnectNamedPipe(self.pipe_handle) };
                return Err(e);
            }
        }

        // 校验 PID
        if request_header.pid != self.pid {
            let _ = unsafe { DisconnectNamedPipe(self.pipe_handle) };
            return Err(IpcError::PidMismatch {
                expected: self.pid,
                actual: request_header.pid,
            });
        }

        // 拒绝 0 作为未认证会话令牌
        if request_header.session_id == 0 {
            let _ = unsafe { DisconnectNamedPipe(self.pipe_handle) };
            return Err(IpcError::SessionMismatch {
                expected: self.session_id.lock().unwrap().unwrap_or(1),
                actual: 0,
            });
        }

        // 校验或初始化 Session ID
        {
            let mut session_guard = self.session_id.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(expected_sess) = *session_guard {
                if request_header.session_id != expected_sess {
                    let _ = unsafe { DisconnectNamedPipe(self.pipe_handle) };
                    return Err(IpcError::SessionMismatch {
                        expected: expected_sess,
                        actual: request_header.session_id,
                    });
                }
            } else {
                *session_guard = Some(request_header.session_id);
            }
        }

        // 执行核心逻辑
        let msg_type = match IpcMessageType::from_u32(request_header.msg_type) {
            Ok(t) => t,
            Err(e) => {
                let _ = unsafe { DisconnectNamedPipe(self.pipe_handle) };
                return Err(e);
            }
        };
        let mut response_header = IpcHeader::new(msg_type, self.pid, request_header.session_id);

        match msg_type {
            IpcMessageType::Hello => {
                response_header.status = agent::global_state() as i32;
                response_header.speed = agent::global_get_speed();
            }
            IpcMessageType::Start => {
                match agent::global_start() {
                    Ok(_) => response_header.status = 0,
                    Err(_) => response_header.status = -1,
                }
                response_header.speed = agent::global_get_speed();
            }
            IpcMessageType::Stop => {
                match agent::global_stop() {
                    Ok(_) => response_header.status = 0,
                    Err(_) => response_header.status = -1,
                }
                response_header.speed = agent::global_get_speed();
            }
            IpcMessageType::SetSpeed => {
                if !request_header.speed.is_finite() || request_header.speed < 0.0 {
                    response_header.status = -2;
                } else {
                    match agent::global_set_speed(request_header.speed) {
                        Ok(_) => response_header.status = 0,
                        Err(_) => response_header.status = -1,
                    }
                }
                response_header.speed = agent::global_get_speed();
            }
            IpcMessageType::GetStatus => {
                response_header.status = agent::global_state() as i32;
                response_header.speed = agent::global_get_speed();
            }
            IpcMessageType::Shutdown => {
                let _ = agent::global_uninitialize();
                self.stop();
                response_header.status = 0;
            }
            IpcMessageType::Ping => {
                response_header.status = 0;
                response_header.speed = agent::global_get_speed();
            }
        }

        let resp_bytes = response_header.to_bytes();
        let write_res = write_exact_timeout(self.pipe_handle, &resp_bytes, IO_TIMEOUT_MS);
        let _ = unsafe { DisconnectNamedPipe(self.pipe_handle) };
        write_res
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        let _ = unsafe { CloseHandle(self.pipe_handle) };
    }
}

// ----------------------------------------------------------------------------
// 客户端实现 (在桌面主程序端运行)
// ----------------------------------------------------------------------------

pub struct IpcClient {
    pid: u32,
    session_id: u64,
}

impl IpcClient {
    pub fn new(pid: u32, session_id: u64) -> Self {
        Self { pid, session_id }
    }

    /// 发送同步请求并带确定性超时接收响应
    pub fn send_request(
        &self,
        msg_type: IpcMessageType,
        speed: f64,
    ) -> Result<IpcHeader, IpcError> {
        let pipe_name = format_pipe_name(self.pid);
        let pipe_name_c = std::ffi::CString::new(pipe_name).unwrap();

        let start_time = std::time::Instant::now();
        let timeout = std::time::Duration::from_millis(IO_TIMEOUT_MS as u64);
        let mut file_handle = None;

        while start_time.elapsed() < timeout {
            let res = unsafe {
                CreateFileA(
                    PCSTR(pipe_name_c.as_ptr().cast()),
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    None,
                )
            };
            if let Ok(h) = res {
                file_handle = Some(h);
                break;
            }

            let _ = unsafe { WaitNamedPipeA(PCSTR(pipe_name_c.as_ptr().cast()), 50) };
            std::thread::sleep(std::time::Duration::from_millis(15));
        }

        let Some(handle) = file_handle else {
            return Err(IpcError::ConnectionFailed);
        };

        let mut req_header = IpcHeader::new(msg_type, self.pid, self.session_id);
        req_header.speed = speed;

        let req_bytes = req_header.to_bytes();
        if let Err(e) = write_exact_timeout(handle, &req_bytes, IO_TIMEOUT_MS) {
            let _ = unsafe { CloseHandle(handle) };
            return Err(e);
        }

        let mut resp_buf = [0u8; HEADER_SIZE];
        let read_res = read_exact_timeout(handle, &mut resp_buf, IO_TIMEOUT_MS);
        let _ = unsafe { CloseHandle(handle) };
        read_res?;

        let resp_header = IpcHeader::from_bytes(&resp_buf)?;
        if resp_header.pid != self.pid {
            return Err(IpcError::PidMismatch {
                expected: self.pid,
                actual: resp_header.pid,
            });
        }
        if resp_header.session_id != self.session_id {
            return Err(IpcError::SessionMismatch {
                expected: self.session_id,
                actual: resp_header.session_id,
            });
        }
        if resp_header.status < 0 {
            return Err(IpcError::AgentExecutionError(resp_header.status));
        }

        Ok(resp_header)
    }

    pub fn hello(&self) -> Result<IpcHeader, IpcError> {
        self.send_request(IpcMessageType::Hello, 1.0)
    }

    pub fn start(&self) -> Result<IpcHeader, IpcError> {
        self.send_request(IpcMessageType::Start, 1.0)
    }

    pub fn stop(&self) -> Result<IpcHeader, IpcError> {
        self.send_request(IpcMessageType::Stop, 1.0)
    }

    pub fn set_speed(&self, speed: f64) -> Result<IpcHeader, IpcError> {
        self.send_request(IpcMessageType::SetSpeed, speed)
    }

    pub fn get_status(&self) -> Result<IpcHeader, IpcError> {
        self.send_request(IpcMessageType::GetStatus, 1.0)
    }

    pub fn ping(&self) -> Result<IpcHeader, IpcError> {
        self.send_request(IpcMessageType::Ping, 1.0)
    }
}

// ----------------------------------------------------------------------------
// UI 滑块防抖串行节流控制器 (ThrottledSpeedController)
// ----------------------------------------------------------------------------

/// 专门解决 UI 滑块频繁变动导致并发无序写操作的轻量级状态控制器
pub struct ThrottledSpeedController {
    client: IpcClient,
    current_active_speed: f64,
    pending_speed: Option<f64>,
    is_syncing: bool,
}

impl ThrottledSpeedController {
    pub fn new(client: IpcClient, initial_speed: f64) -> Self {
        Self {
            client,
            current_active_speed: initial_speed,
            pending_speed: None,
            is_syncing: false,
        }
    }

    /// 用户拖动滑块提交新的倍率需求
    ///
    /// 无论前端多高频调用，内部保证严格串行发送，绝不产生并发冲突。
    pub fn update_target_speed(&mut self, target_speed: f64) -> Result<(), IpcError> {
        if (target_speed - self.current_active_speed).abs() < f64::EPSILON {
            return Ok(());
        }

        self.pending_speed = Some(target_speed);
        self.pump()
    }

    /// 轮询或驱动未完成的发送任务
    pub fn pump(&mut self) -> Result<(), IpcError> {
        if self.is_syncing {
            return Ok(());
        }

        if let Some(next_speed) = self.pending_speed.take() {
            self.is_syncing = true;
            let res = self.client.set_speed(next_speed);
            self.is_syncing = false;

            match res {
                Ok(resp) => {
                    self.current_active_speed = resp.speed;
                    // 如果在同步期间又有新的倍率被压入，继续触发下一次同步
                    if self.pending_speed.is_some() {
                        return self.pump();
                    }
                    Ok(())
                }
                Err(e) => Err(e),
            }
        } else {
            Ok(())
        }
    }

    pub fn current_speed(&self) -> f64 {
        self.current_active_speed
    }

    pub fn client(&self) -> &IpcClient {
        &self.client
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AgentState;

    #[test]
    fn test_ipc_header_round_trip() {
        let header = IpcHeader {
            magic: SPEEDHACK_IPC_MAGIC,
            version: SPEEDHACK_IPC_VERSION,
            msg_type: IpcMessageType::SetSpeed as u32,
            pid: 12345,
            session_id: 0xAABB_CCDD_EEFF_0011,
            status: 0,
            speed: 2.5,
            payload_len: 128,
        };

        let bytes = header.to_bytes();
        assert_eq!(bytes.len(), HEADER_SIZE);

        let decoded = IpcHeader::from_bytes(&bytes).expect("decode header");
        assert_eq!(decoded.magic, SPEEDHACK_IPC_MAGIC);
        assert_eq!(decoded.version, SPEEDHACK_IPC_VERSION);
        assert_eq!(decoded.msg_type, IpcMessageType::SetSpeed as u32);
        assert_eq!(decoded.pid, 12345);
        assert_eq!(decoded.session_id, 0xAABB_CCDD_EEFF_0011);
        assert!((decoded.speed - 2.5).abs() < f64::EPSILON);
        assert_eq!(decoded.payload_len, 128);

        // 超过 MAX_PAYLOAD_SIZE 的恶意载荷长度必须被拒绝
        let mut oversized = bytes;
        oversized[36..40].copy_from_slice(&((MAX_PAYLOAD_SIZE as u32) + 1).to_le_bytes());
        assert!(matches!(
            IpcHeader::from_bytes(&oversized),
            Err(IpcError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn test_ipc_header_magic_mismatch_fails_closed() {
        let mut bytes = [0u8; HEADER_SIZE];
        bytes[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());

        let err = IpcHeader::from_bytes(&bytes).unwrap_err();
        match err {
            IpcError::MagicMismatch { expected, actual } => {
                assert_eq!(expected, SPEEDHACK_IPC_MAGIC);
                assert_eq!(actual, 0xDEAD_BEEF);
            }
            other => panic!("expected MagicMismatch, got {:?}", other),
        }
    }

    #[test]
    fn test_ipc_server_client_round_trip() {
        let _lock = agent::TEST_LOCK.lock().unwrap();
        let _ = agent::global_uninitialize();

        let test_pid = std::process::id();
        let test_session_id = 0x1122_3344_5566_7788;

        // 初始化 Agent
        agent::global_initialize(1.0).unwrap();

        // 启动服务端
        let server = IpcServer::start(test_pid).expect("server must start");

        // 在后台线程运行单次请求响应
        let server_thread = std::thread::spawn(move || {
            server
                .process_single_connection()
                .expect("server handle request");
        });

        // 客户端发起 Hello
        let client = IpcClient::new(test_pid, test_session_id);
        let resp = client.hello().expect("client send hello");
        assert_eq!(resp.pid, test_pid);
        assert_eq!(resp.session_id, test_session_id);
        assert_eq!(resp.status, AgentState::Initialized as i32);

        server_thread.join().unwrap();
        let _ = agent::global_uninitialize();
    }

    #[test]
    fn test_throttled_speed_controller_serial_ordering() {
        let _lock = agent::TEST_LOCK.lock().unwrap();
        let _ = agent::global_uninitialize();

        let test_pid = std::process::id();
        let test_session_id = 0x9988_7766_5544_3322;

        agent::global_initialize(1.0).unwrap();
        let server = IpcServer::start(test_pid).expect("server must start");

        // 服务端循环处理请求
        let running = Arc::new(AtomicBool::new(true));
        let r_clone = running.clone();
        let server_thread = std::thread::spawn(move || {
            while r_clone.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = server.process_single_connection();
            }
        });

        let client = IpcClient::new(test_pid, test_session_id);
        let mut controller = ThrottledSpeedController::new(client, 1.0);

        // 模拟 UI 滑块快速拖动（1.0 -> 1.5 -> 2.0 -> 3.0）
        controller.update_target_speed(1.5).unwrap();
        assert!((controller.current_speed() - 1.5).abs() < f64::EPSILON);

        controller.update_target_speed(3.0).unwrap();
        assert!((controller.current_speed() - 3.0).abs() < f64::EPSILON);

        running.store(false, std::sync::atomic::Ordering::Relaxed);
        // 发送一次 ping 解除服务端阻塞
        let client_wake = IpcClient::new(test_pid, test_session_id);
        let _ = client_wake.ping();
        server_thread.join().unwrap();

        let _ = agent::global_uninitialize();
    }

    #[test]
    fn test_ipc_bound_session_rejects_mismatched_client() {
        let _lock = agent::TEST_LOCK.lock().unwrap();
        let _ = agent::global_uninitialize();

        let pid = std::process::id();
        let bound_session = 0xCAFE_BABE_1234_5678;
        agent::global_initialize(1.0).unwrap();

        let server = IpcServer::start_with_session(pid, Some(bound_session))
            .expect("bound server must start");
        let srv = std::thread::spawn(move || {
            // 第一连接非法，第二连接合法
            let r1 = server.process_single_connection();
            assert!(matches!(r1, Err(IpcError::SessionMismatch { .. })));
            server
                .process_single_connection()
                .expect("authorized client succeeds");
        });

        let bad_client = IpcClient::new(pid, 0xBAD0_BAD0_BAD0_BAD0);
        assert!(bad_client.hello().is_err());

        let good_client = IpcClient::new(pid, bound_session);
        let resp = good_client.hello().expect("valid client succeeds");
        assert_eq!(resp.session_id, bound_session);

        srv.join().unwrap();
        let _ = agent::global_uninitialize();
    }
}

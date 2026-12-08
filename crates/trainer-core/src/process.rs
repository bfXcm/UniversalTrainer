//! Windows process discovery and identity checks.
//!
//! This module does not read or write target memory. CE remains the scanner
//! core; these APIs only provide a safe process-selection and lifecycle
//! boundary.

use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use thiserror::Error;
use windows::Win32::Foundation::{
    CloseHandle, FILETIME, FreeLibrary, GetLastError, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM,
};
use windows::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, PROCESSENTRY32W,
    Process32FirstW, Process32NextW, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
    TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_GUARD, PAGE_NOACCESS,
    PAGE_READWRITE, VirtualAllocEx, VirtualFreeEx, VirtualQueryEx,
};
use windows::Win32::System::SystemInformation::{
    IMAGE_FILE_MACHINE, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64,
    IMAGE_FILE_MACHINE_I386, IMAGE_FILE_MACHINE_UNKNOWN,
};
use windows::Win32::System::Threading::{
    CreateRemoteThread, GetExitCodeProcess, GetExitCodeThread, GetProcessId, GetProcessTimes,
    IsWow64Process2, OpenProcess, OpenThread, PROCESS_CREATE_THREAD, PROCESS_NAME_WIN32,
    PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
    QueryFullProcessImageNameW, ResumeThread, SuspendThread, THREAD_SUSPEND_RESUME,
    WaitForSingleObject,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible,
};
use windows::core::{BOOL, PWSTR, s, w};

use crate::{Architecture, ModuleInfo, ProcessId, ProcessIdentity, TargetPointerWidth};

const STILL_ACTIVE: u32 = 259;
const MAX_PATH_CHARS: usize = 32_768;
const ERROR_BAD_LENGTH: u32 = 24;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessSummary {
    pub pid: ProcessId,
    pub name: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessDetails {
    pub identity: ProcessIdentity,
    pub pointer_width: TargetPointerWidth,
    pub module_count: usize,
    pub modules: Vec<ModuleInfo>,
    pub committed_region_count: usize,
    pub committed_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryRegionSummary {
    pub base_address: u64,
    pub region_size: u64,
    pub state: u32,
    pub protect: u32,
    pub region_type: u32,
    pub readable: bool,
    pub writable: bool,
}

#[derive(Debug, Error)]
pub enum ProcessError {
    #[error("Windows API {operation} failed with error {code}")]
    Windows { operation: &'static str, code: u32 },
    #[error("invalid process snapshot handle")]
    InvalidSnapshotHandle,
    #[error("invalid process identity data")]
    InvalidIdentity,
    #[error("unsupported target architecture: {0:?}")]
    UnsupportedArchitecture(Architecture),
    #[error("process is no longer active")]
    ProcessExited,
    #[error("virtual memory query returned no progress")]
    MemoryQueryNoProgress,
    #[error("address arithmetic overflow while enumerating memory")]
    AddressOverflow,
    #[error("memory patch operation failed: {0}")]
    PatchFailed(String),
    #[error("failed to read target memory at 0x{address:X}: error code {code}")]
    MemoryRead { address: u64, code: u32 },
    #[error("failed to write target memory at 0x{address:X}: error code {code}")]
    MemoryWrite { address: u64, code: u32 },
    #[error(
        "incomplete memory operation at 0x{address:X}: expected {expected} bytes, got {actual}"
    )]
    IncompleteMemory {
        address: u64,
        expected: usize,
        actual: usize,
    },
}

#[derive(Debug)]
pub struct OwnedHandle(pub(crate) HANDLE);

// SAFETY: Windows process handles are kernel object references and can be safely sent across threads.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    pub fn open(pid: ProcessId) -> Result<Self, ProcessError> {
        Self::open_query(pid)
    }

    pub fn open_query(pid: ProcessId) -> Result<Self, ProcessError> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, false, pid) }
            .map_err(|error| win_error("OpenProcess(Query)", error.code().0 as u32))?;
        Ok(Self(handle))
    }

    pub fn open_memory(pid: ProcessId, write: bool) -> Result<Self, ProcessError> {
        let desired_access = if write {
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION
        } else {
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
        };
        let handle = unsafe { OpenProcess(desired_access, false, pid) }
            .map_err(|error| win_error("OpenProcess(Memory)", error.code().0 as u32))?;
        Ok(Self(handle))
    }

    /// 遵循 Microsoft Learn 对 `CreateRemoteThread` 的权限要求与 ADR-003 最小权限边界，
    /// 仅在 DLL 注入与远程线程启动时显式请求 `PROCESS_CREATE_THREAD`。
    pub fn open_for_injection(pid: ProcessId) -> Result<Self, ProcessError> {
        let desired_access = PROCESS_CREATE_THREAD
            | PROCESS_QUERY_INFORMATION
            | PROCESS_VM_OPERATION
            | PROCESS_VM_WRITE
            | PROCESS_VM_READ;
        let handle = unsafe { OpenProcess(desired_access, false, pid) }
            .map_err(|error| win_error("OpenProcess(Injection)", error.code().0 as u32))?;
        Ok(Self(handle))
    }

    /// 仅查询包含 `address` 的单个虚拟内存区，避免局部读取时全进程遍历 `VirtualQueryEx`。
    pub fn query_region_at(&self, address: u64) -> Option<MemoryRegionSummary> {
        let mut info = MEMORY_BASIC_INFORMATION::default();
        let returned = unsafe {
            VirtualQueryEx(
                self.0,
                Some(address as usize as *const c_void),
                &mut info,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if returned == 0 || info.State != MEM_COMMIT || info.RegionSize == 0 {
            return None;
        }
        let protect = info.Protect.0;
        Some(MemoryRegionSummary {
            base_address: info.BaseAddress as usize as u64,
            region_size: info.RegionSize as u64,
            state: info.State.0,
            protect,
            region_type: info.Type.0,
            readable: is_readable(protect),
            writable: is_writable(protect),
        })
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }

    pub fn pid(&self) -> u32 {
        unsafe { GetProcessId(self.0) }
    }

    pub fn architecture(&self) -> Result<Architecture, ProcessError> {
        read_architecture(self.0)
    }

    pub fn creation_time_100ns(&self) -> Result<u64, ProcessError> {
        process_creation_time(self.0)
    }

    pub fn is_active(&self) -> Result<bool, ProcessError> {
        let mut exit_code = 0_u32;
        unsafe { GetExitCodeProcess(self.0, &mut exit_code) }
            .map_err(|error| win_error("GetExitCodeProcess", error.code().0 as u32))?;
        Ok(exit_code == STILL_ACTIVE)
    }

    /// 按 4 KiB 页合并批量读取离散候选地址，减少重复跨进程系统调用；跨页尾地址自动回退精确单读。
    pub fn read_addresses_batched(
        &self,
        addresses: &[u64],
        value_size: usize,
    ) -> std::collections::HashMap<u64, Vec<u8>> {
        let mut out = std::collections::HashMap::new();
        if addresses.is_empty() || value_size == 0 {
            return out;
        }

        const PAGE_SIZE: u64 = 4096;
        let mut sorted: Vec<u64> = addresses.to_vec();
        sorted.sort_unstable();
        sorted.dedup();

        let mut cached_page_base: Option<u64> = None;
        let mut cached_page_data: Vec<u8> = Vec::new();

        for addr in sorted {
            let page_base = addr & !(PAGE_SIZE - 1);
            let offset_in_page = (addr - page_base) as usize;
            if offset_in_page + value_size <= PAGE_SIZE as usize {
                if cached_page_base != Some(page_base) {
                    cached_page_base = Some(page_base);
                    cached_page_data = self
                        .read_memory(page_base, PAGE_SIZE as usize)
                        .unwrap_or_default();
                }
                if offset_in_page + value_size <= cached_page_data.len() {
                    out.insert(
                        addr,
                        cached_page_data[offset_in_page..offset_in_page + value_size].to_vec(),
                    );
                    continue;
                }
            }

            if let Ok(exact) = self.read_memory(addr, value_size)
                && exact.len() >= value_size
            {
                out.insert(addr, exact);
            }
        }

        out
    }

    /// 枚举并与 `[start, start + size)` 求交集后合并相邻可读已提交内存段，安全跳过未映射/保护空洞。
    pub fn read_readable_ranges_coalesced(
        &self,
        start: u64,
        size: usize,
    ) -> Result<Vec<(u64, Vec<u8>)>, ProcessError> {
        if size == 0 {
            return Ok(Vec::new());
        }
        let range_end = start.saturating_add(size as u64);
        let regions = self.enumerate_memory_regions()?;

        let mut spans: Vec<(u64, u64)> = Vec::new();
        for reg in regions {
            if !reg.readable || reg.region_size == 0 {
                continue;
            }
            let reg_end = reg.base_address.saturating_add(reg.region_size);
            let clip_start = reg.base_address.max(start);
            let clip_end = reg_end.min(range_end);
            if clip_start >= clip_end {
                continue;
            }
            if let Some(last) = spans.last_mut()
                && last.1 == clip_start
            {
                last.1 = clip_end;
            } else {
                spans.push((clip_start, clip_end));
            }
        }

        let mut results = Vec::new();
        const MAX_SEGMENT_READ: usize = 32 * 1024 * 1024;
        for (span_start, span_end) in spans {
            let total = (span_end - span_start) as usize;
            let mut offset = 0usize;
            while offset < total {
                let to_read = (total - offset).min(MAX_SEGMENT_READ);
                let addr = span_start.saturating_add(offset as u64);
                if let Ok(data) = self.read_memory(addr, to_read) {
                    results.push((addr, data));
                }
                offset += to_read;
            }
        }
        Ok(results)
    }

    pub fn read_memory(&self, address: u64, size: usize) -> Result<Vec<u8>, ProcessError> {
        let mut buffer = vec![0_u8; size];
        let mut bytes_read = 0_usize;
        let success = unsafe {
            ReadProcessMemory(
                self.0,
                address as *const c_void,
                buffer.as_mut_ptr() as *mut c_void,
                size,
                Some(&mut bytes_read),
            )
        };
        if let Err(err) = success {
            return Err(ProcessError::MemoryRead {
                address,
                code: err.code().0 as u32,
            });
        }
        if bytes_read != size {
            return Err(ProcessError::IncompleteMemory {
                address,
                expected: size,
                actual: bytes_read,
            });
        }
        Ok(buffer)
    }

    pub fn write_memory(&self, address: u64, data: &[u8]) -> Result<(), ProcessError> {
        let mut bytes_written = 0_usize;
        let success = unsafe {
            WriteProcessMemory(
                self.0,
                address as *mut c_void,
                data.as_ptr() as *const c_void,
                data.len(),
                Some(&mut bytes_written),
            )
        };
        if let Err(err) = success {
            return Err(ProcessError::MemoryWrite {
                address,
                code: err.code().0 as u32,
            });
        }
        if bytes_written != data.len() {
            return Err(ProcessError::IncompleteMemory {
                address,
                expected: data.len(),
                actual: bytes_written,
            });
        }
        Ok(())
    }

    /// 枚举目标进程当前已提交的所有虚拟内存区域
    pub fn enumerate_memory_regions(&self) -> Result<Vec<MemoryRegionSummary>, ProcessError> {
        enumerate_memory(self.0)
    }

    /// 向目标进程远程注入指定的动态链接库 (.dll)
    pub fn inject_dll(&self, dll_path: &Path) -> Result<u64, ProcessError> {
        let arch = self.architecture()?;
        if arch != Architecture::X64 {
            return Err(ProcessError::UnsupportedArchitecture(arch));
        }

        let abs_path = std::fs::canonicalize(dll_path).map_err(|e| ProcessError::Windows {
            operation: "canonicalize(dll_path)",
            code: e.raw_os_error().unwrap_or(0) as u32,
        })?;
        let mut wide_chars: Vec<u16> = abs_path.as_os_str().encode_wide().collect();
        wide_chars.push(0);
        let path_bytes = unsafe {
            std::slice::from_raw_parts(wide_chars.as_ptr() as *const u8, wide_chars.len() * 2)
        };

        // 1. 在目标进程空间中分配存储 DLL 路径的内存
        let remote_buf = unsafe {
            VirtualAllocEx(
                self.0,
                None,
                path_bytes.len(),
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if remote_buf.is_null() {
            return Err(win_error("VirtualAllocEx(remote_dll_path)", unsafe {
                GetLastError().0
            }));
        }
        let remote_addr = remote_buf as u64;

        // 2. 将绝对路径写入目标内存
        if let Err(e) = self.write_memory(remote_addr, path_bytes) {
            let _ = unsafe { VirtualFreeEx(self.0, remote_buf, 0, MEM_RELEASE) };
            return Err(e);
        }

        // 3. 取得 kernel32.dll 的 LoadLibraryW 入口地址
        let kernel32 = unsafe { GetModuleHandleW(w!("kernel32.dll")) }
            .map_err(|e| win_error("GetModuleHandle(kernel32)", e.code().0 as u32))?;
        let load_lib_fn =
            unsafe { GetProcAddress(kernel32, s!("LoadLibraryW")) }.ok_or_else(|| {
                win_error("GetProcAddress(LoadLibraryW)", unsafe { GetLastError().0 })
            })?;

        // 4. 创建远程线程触发 LoadLibraryW
        let thread_handle = unsafe {
            CreateRemoteThread(
                self.0,
                None,
                0,
                Some(std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    unsafe extern "system" fn(*mut std::ffi::c_void) -> u32,
                >(load_lib_fn)),
                Some(remote_buf),
                0,
                None,
            )
        }
        .map_err(|e| win_error("CreateRemoteThread(LoadLibraryW)", e.code().0 as u32))?;

        // 5. 等待远程线程执行完成；若超时绝不释放 remote_buf，防止正在执行的 LoadLibraryW 访问悬空内存
        let wait_res = unsafe { WaitForSingleObject(thread_handle, 10_000) };
        if wait_res.0 != 0 {
            let err_code = if wait_res.0 == 0xFFFF_FFFF {
                unsafe { GetLastError().0 }
            } else {
                wait_res.0
            };
            let _ = unsafe { CloseHandle(thread_handle) };
            return Err(win_error(
                "RemoteLoadLibraryW(timeout_or_wait_failed)",
                err_code,
            ));
        }

        let mut exit_code: u32 = 0;
        let _ = unsafe { GetExitCodeThread(thread_handle, &mut exit_code) };
        let _ = unsafe { CloseHandle(thread_handle) };
        let _ = unsafe { VirtualFreeEx(self.0, remote_buf, 0, MEM_RELEASE) };

        if exit_code == 0 {
            return Err(win_error("RemoteLoadLibraryW(returned_null)", exit_code));
        }

        // 6. 通过模块枚举获取目标进程中完整 64 位模块基地址（严禁回退截断 32 位 exit_code）
        let file_name = abs_path
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or_default();

        let pid = self.pid();
        for _ in 0..10 {
            if let Ok(modules) = ProcessManager::enumerate_modules(pid)
                && let Some(m) = modules
                    .iter()
                    .find(|m| m.name.eq_ignore_ascii_case(file_name))
            {
                return Ok(m.base_address);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        Err(win_error(
            "inject_dll(module_not_visible_after_load)",
            exit_code,
        ))
    }

    /// 在目标进程中显式调用已加载 DLL 的导出函数（支持可选 64 位标量参数）。
    pub fn call_remote_export_with_param(
        &self,
        module_base: u64,
        dll_path: &Path,
        export_name: &str,
        param: u64,
    ) -> Result<u32, ProcessError> {
        let arch = self.architecture()?;
        if arch != Architecture::X64 {
            return Err(ProcessError::UnsupportedArchitecture(arch));
        }

        let abs_path = std::fs::canonicalize(dll_path).map_err(|e| ProcessError::Windows {
            operation: "canonicalize(dll_path)",
            code: e.raw_os_error().unwrap_or(0) as u32,
        })?;
        let mut wide_chars: Vec<u16> = abs_path.as_os_str().encode_wide().collect();
        wide_chars.push(0);

        // 1. 在当前进程加载该 DLL 以获取指定导出函数的相对虚拟地址 (RVA)
        let local_mod = unsafe { LoadLibraryW(windows::core::PCWSTR(wide_chars.as_ptr())) }
            .map_err(|e| win_error("LoadLibraryW(local_dll_for_rva)", e.code().0 as u32))?;

        let export_cstr = std::ffi::CString::new(export_name).map_err(|_| {
            let _ = unsafe { FreeLibrary(local_mod) };
            win_error("CString::new(export_name)", 0)
        })?;
        let local_proc = match unsafe {
            GetProcAddress(
                local_mod,
                windows::core::PCSTR(export_cstr.as_ptr() as *const u8),
            )
        } {
            Some(proc) => proc,
            None => {
                let code = unsafe { GetLastError().0 };
                let _ = unsafe { FreeLibrary(local_mod) };
                return Err(win_error("GetProcAddress(export_name)", code));
            }
        };

        let local_base = local_mod.0 as usize;
        let proc_addr = local_proc as usize;
        let local_modules = ProcessManager::enumerate_modules(std::process::id()).ok();
        let local_size = local_modules
            .as_ref()
            .and_then(|mods| {
                mods.iter()
                    .find(|m| m.base_address == local_base as u64)
                    .map(|m| m.size)
            })
            .unwrap_or(u64::MAX);
        let _ = unsafe { FreeLibrary(local_mod) };

        if proc_addr < local_base {
            return Err(win_error("GetProcAddress(proc_below_module_base)", 0));
        }
        let rva = (proc_addr - local_base) as u64;
        if rva >= local_size {
            return Err(win_error(
                "GetProcAddress(forwarded_or_out_of_bounds_rva)",
                0,
            ));
        }

        // 2. 计算目标进程中该导出函数的真实物理地址并校验归属目标模块区间
        let target_modules = ProcessManager::enumerate_modules(self.pid())?;
        let target_mod = target_modules
            .iter()
            .find(|m| m.base_address == module_base)
            .ok_or_else(|| win_error("call_remote_export(target_module_not_found)", 0))?;
        if rva >= target_mod.size {
            return Err(win_error(
                "call_remote_export(rva_exceeds_target_module)",
                0,
            ));
        }
        let remote_proc_addr = module_base + rva;

        // 3. 在目标进程创建远程线程执行该导出函数
        let thread_handle = unsafe {
            CreateRemoteThread(
                self.0,
                None,
                0,
                Some(std::mem::transmute::<
                    u64,
                    unsafe extern "system" fn(*mut std::ffi::c_void) -> u32,
                >(remote_proc_addr)),
                if param == 0 {
                    None
                } else {
                    Some(param as usize as *mut c_void)
                },
                0,
                None,
            )
        }
        .map_err(|e| win_error("CreateRemoteThread(export_proc)", e.code().0 as u32))?;

        let wait_res = unsafe { WaitForSingleObject(thread_handle, 10_000) };
        if wait_res.0 != 0 {
            let err_code = if wait_res.0 == 0xFFFF_FFFF {
                unsafe { GetLastError().0 }
            } else {
                wait_res.0
            };
            let _ = unsafe { CloseHandle(thread_handle) };
            return Err(win_error(
                "RemoteExportExecution(timeout_or_wait_failed)",
                err_code,
            ));
        }

        let mut exit_code: u32 = 0;
        let _ = unsafe { GetExitCodeThread(thread_handle, &mut exit_code) };
        let _ = unsafe { CloseHandle(thread_handle) };

        Ok(exit_code)
    }

    /// 在目标进程中显式调用已加载 DLL 的导出函数 (通过 CreateRemoteThread 触发，避免在 DllMain Loader Lock 中执行)
    pub fn call_remote_export(
        &self,
        module_base: u64,
        dll_path: &Path,
        export_name: &str,
    ) -> Result<u32, ProcessError> {
        self.call_remote_export_with_param(module_base, dll_path, export_name, 0)
    }

    /// 注入 speedhack_agent.dll 并显式调用 SpeedHack_StartIpcServer 启动 IPC 监听线程（带可选会话绑定令牌）。
    pub fn inject_and_start_speedhack_with_session(
        &self,
        dll_path: &Path,
        session_id: u64,
    ) -> Result<u64, ProcessError> {
        let module_base = self.inject_dll(dll_path)?;
        self.call_remote_export_with_param(
            module_base,
            dll_path,
            "SpeedHack_StartIpcServer",
            session_id,
        )?;
        std::thread::sleep(std::time::Duration::from_millis(50));
        Ok(module_base)
    }

    /// 注入 speedhack_agent.dll 并显式调用 SpeedHack_StartIpcServer 启动 IPC 监听线程，
    /// 严格遵守 DllMain 极简化与 Loader Lock 隔离要求。
    pub fn inject_and_start_speedhack(&self, dll_path: &Path) -> Result<u64, ProcessError> {
        self.inject_and_start_speedhack_with_session(dll_path, 0)
    }

    pub fn read_pointer(
        &self,
        address: u64,
        pointer_width: TargetPointerWidth,
    ) -> Result<u64, ProcessError> {
        let bytes = self.read_memory(address, pointer_width.byte_width())?;
        match pointer_width {
            TargetPointerWidth::Bits32 => {
                let ptr = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                Ok(u64::from(ptr))
            }
            TargetPointerWidth::Bits64 => {
                let ptr = u64::from_le_bytes(bytes[..8].try_into().unwrap());
                Ok(ptr)
            }
        }
    }

    /// Captures committed readable memory regions (all module sections + committed heap blocks)
    /// suitable for multi-level reverse pointer scanning.
    pub fn snapshot_candidate_memory(
        &self,
        modules: &[ModuleInfo],
        max_total_bytes: usize,
    ) -> Result<Vec<crate::pointer_scan::MemoryBlock>, ProcessError> {
        const CHUNK_BYTES: usize = 8 * 1024 * 1024; // 8 MiB，保证 4 KiB 与指针边界对齐
        let regions = enumerate_memory(self.0)?;
        let mut blocks = Vec::new();
        let mut total_bytes = 0usize;

        for region in regions {
            if total_bytes >= max_total_bytes {
                break;
            }
            if !region.readable || region.region_size == 0 {
                continue;
            }

            let is_module_region = modules.iter().any(|m| {
                let mod_end = m.base_address.saturating_add(m.size);
                let reg_end = region.base_address.saturating_add(region.region_size);
                region.base_address < mod_end && reg_end > m.base_address
            });

            // 可写私有堆区（可能超过 32 MiB，按 8 MiB 分块纳入扫描，不再直接丢弃大堆区）
            let is_candidate_heap = region.writable && region.region_type == 0x20000;

            if !(is_module_region || is_candidate_heap) {
                continue;
            }

            let mut offset = 0_u64;
            while offset < region.region_size && total_bytes < max_total_bytes {
                let remaining_budget = max_total_bytes - total_bytes;
                let remaining_region = (region.region_size - offset) as usize;
                let chunk_len = remaining_region.min(CHUNK_BYTES).min(remaining_budget);
                if chunk_len == 0 {
                    break;
                }
                let addr = region.base_address.saturating_add(offset);
                if let Ok(data) = self.read_memory(addr, chunk_len) {
                    total_bytes += data.len();
                    blocks.push(crate::pointer_scan::MemoryBlock {
                        base_address: addr,
                        data,
                    });
                }
                offset += chunk_len as u64;
            }
        }

        Ok(blocks)
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: the handle was returned by OpenProcess and is owned by
            // this wrapper; it is closed exactly once here.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

pub struct ProcessManager;

impl ProcessManager {
    pub fn enumerate() -> Result<Vec<ProcessSummary>, ProcessError> {
        // SAFETY: the snapshot flags are valid and the returned handle is
        // immediately wrapped/closed on every path.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
            .map_err(|error| win_error("CreateToolhelp32Snapshot", error.code().0 as u32))?;
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(ProcessError::InvalidSnapshotHandle);
        }
        let snapshot = OwnedHandle(snapshot);

        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        // SAFETY: entry points to a correctly sized, writable structure and
        // snapshot is a valid process snapshot handle.
        if unsafe { Process32FirstW(snapshot.raw(), &mut entry) }.is_err() {
            return Ok(Vec::new());
        }

        let mut processes = Vec::new();
        loop {
            processes.push(ProcessSummary {
                pid: entry.th32ProcessID,
                name: utf16_cstr(&entry.szExeFile),
            });
            // SAFETY: same valid snapshot and structure remain in scope.
            if unsafe { Process32NextW(snapshot.raw(), &mut entry) }.is_err() {
                break;
            }
        }
        processes.sort_by_key(|process| (process.name.to_ascii_lowercase(), process.pid));
        Ok(processes)
    }

    pub fn inspect(pid: ProcessId) -> Result<ProcessDetails, ProcessError> {
        let handle = OwnedHandle::open(pid)?;
        let identity = read_identity(pid, handle.raw())?;
        if identity.architecture != Architecture::X64 && identity.architecture != Architecture::X86
        {
            return Err(ProcessError::UnsupportedArchitecture(identity.architecture));
        }
        let pointer_width = identity.architecture.pointer_width();
        let modules = Self::enumerate_modules(pid)?;
        let module_count = modules.len();
        let regions = enumerate_memory(handle.raw())?;
        let committed_region_count = regions.len();
        let committed_bytes = regions.iter().map(|region| region.region_size).sum();
        Ok(ProcessDetails {
            identity,
            pointer_width,
            module_count,
            modules,
            committed_region_count,
            committed_bytes,
        })
    }

    pub fn enumerate_modules(pid: ProcessId) -> Result<Vec<ModuleInfo>, ProcessError> {
        // SAFETY: TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32 enables enumerating both 32-bit and 64-bit modules.
        // As per Microsoft documentation, when querying WOW64 targets, retry if ERROR_BAD_LENGTH occurs.
        let mut attempts = 0;
        let snapshot = loop {
            let snap =
                unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
            match snap {
                Ok(handle) if handle != INVALID_HANDLE_VALUE => break OwnedHandle(handle),
                Err(err) if err.code().0 as u32 == ERROR_BAD_LENGTH => {
                    attempts += 1;
                    if attempts >= 5 {
                        return Err(win_error(
                            "CreateToolhelp32Snapshot(module, ERROR_BAD_LENGTH exhausted)",
                            ERROR_BAD_LENGTH,
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                }
                Err(err) => {
                    return Err(win_error(
                        "CreateToolhelp32Snapshot(module)",
                        err.code().0 as u32,
                    ));
                }
                _ => return Ok(Vec::new()),
            }
        };

        let mut entry = MODULEENTRY32W {
            dwSize: size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };
        if unsafe { Module32FirstW(snapshot.raw(), &mut entry) }.is_err() {
            return Ok(Vec::new());
        }
        let mut modules = Vec::new();
        loop {
            modules.push(ModuleInfo {
                name: utf16_cstr(&entry.szModule),
                base_address: entry.modBaseAddr as usize as u64,
                size: u64::from(entry.modBaseSize),
            });
            if unsafe { Module32NextW(snapshot.raw(), &mut entry) }.is_err() {
                break;
            }
        }
        Ok(modules)
    }

    pub fn is_running(pid: ProcessId) -> Result<bool, ProcessError> {
        let handle = OwnedHandle::open(pid)?;
        let mut exit_code = 0_u32;
        // SAFETY: exit_code is a valid writable output and handle is a live
        // query handle.
        unsafe { GetExitCodeProcess(handle.raw(), &mut exit_code) }
            .map_err(|error| win_error("GetExitCodeProcess", error.code().0 as u32))?;
        Ok(exit_code == STILL_ACTIVE)
    }

    /// 枚举当前桌面所有具有可见顶层窗口且标题非空的用户进程（返回 PID -> 主窗口标题），
    /// 用于在进程侧边栏中默认优先展示游戏与桌面应用程序，过滤后台系统服务。
    pub fn enumerate_visible_windows() -> std::collections::HashMap<ProcessId, String> {
        struct EnumCtx {
            self_pid: ProcessId,
            map: std::collections::HashMap<ProcessId, String>,
        }

        unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let ctx = unsafe { &mut *(lparam.0 as *mut EnumCtx) };
            if !unsafe { IsWindowVisible(hwnd) }.as_bool() {
                return BOOL(1);
            }
            let mut pid = 0_u32;
            unsafe {
                let _ = GetWindowThreadProcessId(hwnd, Some(&mut pid));
            }
            if pid == 0 || pid == ctx.self_pid || ctx.map.contains_key(&pid) {
                return BOOL(1);
            }
            let len = unsafe { GetWindowTextLengthW(hwnd) };
            if len <= 0 {
                return BOOL(1);
            }
            let mut buf = vec![0_u16; (len as usize) + 2];
            let copied = unsafe { GetWindowTextW(hwnd, &mut buf) };
            if copied > 0 {
                let title = String::from_utf16_lossy(&buf[..copied as usize])
                    .trim()
                    .to_string();
                if !title.is_empty() {
                    ctx.map.insert(pid, title);
                }
            }
            BOOL(1)
        }

        let mut ctx = EnumCtx {
            self_pid: std::process::id(),
            map: std::collections::HashMap::new(),
        };
        let ptr = (&mut ctx as *mut EnumCtx) as isize;
        let _ = unsafe { EnumWindows(Some(enum_cb), LPARAM(ptr)) };
        ctx.map
    }
}

/// 跨 x86 / x64 通用的目标进程临时暂停守卫 (RAII)。
///
/// 用于玩家在游戏内按下“暂停/恢复采样”快捷键定格跳动数值（如短冷却、瞬时血量），
/// 在 Drop、断开连接或再次按键时自动恢复全部已挂起线程，禁止挂起修改器自身进程。
pub struct ProcessPauseGuard {
    pid: ProcessId,
    suspended_threads: Vec<HANDLE>,
}

// SAFETY: Thread handles owned by ProcessPauseGuard are Win32 kernel handles closed/resumed under single owner or mutex.
unsafe impl Send for ProcessPauseGuard {}

impl ProcessPauseGuard {
    pub fn pause(pid: ProcessId) -> Result<Self, ProcessError> {
        if pid == 0 || pid == std::process::id() {
            return Err(ProcessError::PatchFailed(
                "禁止挂起修改器自身或无效 PID".into(),
            ));
        }
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }
            .map_err(|e| win_error("CreateToolhelp32Snapshot(thread)", e.code().0 as u32))?;
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(ProcessError::InvalidSnapshotHandle);
        }
        let snapshot = OwnedHandle(snapshot);

        let mut entry = THREADENTRY32 {
            dwSize: size_of::<THREADENTRY32>() as u32,
            ..Default::default()
        };
        if unsafe { Thread32First(snapshot.raw(), &mut entry) }.is_err() {
            return Err(ProcessError::ProcessExited);
        }

        let mut suspended_threads = Vec::new();
        loop {
            if entry.th32OwnerProcessID == pid
                && let Ok(th) =
                    unsafe { OpenThread(THREAD_SUSPEND_RESUME, false, entry.th32ThreadID) }
                && !th.is_invalid()
            {
                let res = unsafe { SuspendThread(th) };
                if res != u32::MAX {
                    suspended_threads.push(th);
                } else {
                    let _ = unsafe { CloseHandle(th) };
                }
            }
            if unsafe { Thread32Next(snapshot.raw(), &mut entry) }.is_err() {
                break;
            }
        }

        if suspended_threads.is_empty() {
            return Err(ProcessError::PatchFailed(
                "未能挂起目标进程任何线程（可能已退出或权限不足）".into(),
            ));
        }

        Ok(Self {
            pid,
            suspended_threads,
        })
    }

    pub const fn pid(&self) -> ProcessId {
        self.pid
    }

    pub fn thread_count(&self) -> usize {
        self.suspended_threads.len()
    }
}

impl Drop for ProcessPauseGuard {
    fn drop(&mut self) {
        for th in self.suspended_threads.drain(..) {
            unsafe {
                let _ = ResumeThread(th);
                let _ = CloseHandle(th);
            }
        }
    }
}

fn read_identity(pid: ProcessId, handle: HANDLE) -> Result<ProcessIdentity, ProcessError> {
    let architecture = read_architecture(handle)?;
    let exe_path = query_image_path(handle)?;
    let creation_time = process_creation_time(handle)?;
    if exe_path.is_empty() || creation_time == 0 {
        return Err(ProcessError::InvalidIdentity);
    }
    Ok(ProcessIdentity {
        pid,
        creation_time_100ns: creation_time,
        exe_path,
        architecture,
    })
}

fn read_architecture(handle: HANDLE) -> Result<Architecture, ProcessError> {
    let mut process_machine: IMAGE_FILE_MACHINE = IMAGE_FILE_MACHINE_UNKNOWN;
    let mut native_machine: IMAGE_FILE_MACHINE = IMAGE_FILE_MACHINE_UNKNOWN;
    // SAFETY: both machine outputs are valid writable USHORT values and the
    // handle has PROCESS_QUERY_INFORMATION.
    unsafe {
        IsWow64Process2(
            handle,
            &mut process_machine,
            Some(&mut native_machine as *mut IMAGE_FILE_MACHINE),
        )
    }
    .map_err(|error| win_error("IsWow64Process2", error.code().0 as u32))?;

    if process_machine == IMAGE_FILE_MACHINE_UNKNOWN {
        Ok(machine_to_architecture(native_machine.0))
    } else {
        Ok(machine_to_architecture(process_machine.0))
    }
}

fn machine_to_architecture(machine: u16) -> Architecture {
    if machine == IMAGE_FILE_MACHINE_AMD64.0 {
        Architecture::X64
    } else if machine == IMAGE_FILE_MACHINE_I386.0 {
        Architecture::X86
    } else if machine == IMAGE_FILE_MACHINE_ARM64.0 {
        Architecture::Arm64
    } else {
        Architecture::Unknown
    }
}

fn query_image_path(handle: HANDLE) -> Result<String, ProcessError> {
    let mut buffer = vec![0_u16; MAX_PATH_CHARS];
    let mut length = buffer.len() as u32;
    // SAFETY: buffer is writable and length describes its capacity in UTF-16
    // code units; handle has query access.
    unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut length,
        )
    }
    .map_err(|error| win_error("QueryFullProcessImageNameW", error.code().0 as u32))?;
    buffer.truncate(length as usize);
    Ok(String::from_utf16_lossy(&buffer))
}

fn process_creation_time(handle: HANDLE) -> Result<u64, ProcessError> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: all FILETIME values are valid writable outputs.
    unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) }
        .map_err(|error| win_error("GetProcessTimes", error.code().0 as u32))?;
    Ok((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}

fn enumerate_memory(handle: HANDLE) -> Result<Vec<MemoryRegionSummary>, ProcessError> {
    let mut address = 0_usize;
    let mut regions = Vec::new();
    loop {
        let mut info = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: info is a valid output buffer, and address is advanced only
        // by the RegionSize returned by Windows.
        let returned = unsafe {
            VirtualQueryEx(
                handle,
                Some(address as *const c_void),
                &mut info,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if returned == 0 {
            break;
        }
        let base = info.BaseAddress as usize;
        let region_size = info.RegionSize;
        if region_size == 0 {
            return Err(ProcessError::MemoryQueryNoProgress);
        }
        if info.State == MEM_COMMIT {
            let protect = info.Protect.0;
            regions.push(MemoryRegionSummary {
                base_address: base as u64,
                region_size: region_size as u64,
                state: info.State.0,
                protect,
                region_type: info.Type.0,
                readable: is_readable(protect),
                writable: is_writable(protect),
            });
        }
        address = base
            .checked_add(region_size)
            .ok_or(ProcessError::AddressOverflow)?;
        if address <= base {
            return Err(ProcessError::AddressOverflow);
        }
    }
    Ok(regions)
}

fn is_readable(protect: u32) -> bool {
    if protect & PAGE_GUARD.0 != 0 {
        return false;
    }
    let base = protect & 0xff;
    base != PAGE_NOACCESS.0 && matches!(base, 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x40 | 0x80)
}

fn is_writable(protect: u32) -> bool {
    if protect & PAGE_GUARD.0 != 0 {
        return false;
    }
    let base = protect & 0xff;
    matches!(base, 0x04 | 0x08 | 0x40 | 0x80)
}

fn utf16_cstr(value: &[u16]) -> String {
    let end = value
        .iter()
        .position(|character| *character == 0)
        .unwrap_or(value.len());
    String::from_utf16_lossy(&value[..end])
}

fn win_error(operation: &'static str, code: u32) -> ProcessError {
    ProcessError::Windows { operation, code }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Memory::{
        PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_GUARD, PAGE_READONLY, PAGE_READWRITE,
    };

    #[test]
    fn protection_mapping_matches_phase0_defaults() {
        assert!(is_readable(PAGE_READONLY.0));
        assert!(is_readable(PAGE_EXECUTE_READ.0));
        assert!(is_writable(PAGE_READWRITE.0));
        assert!(is_writable(PAGE_EXECUTE_READWRITE.0));
        assert!(!is_readable(PAGE_NOACCESS.0));
        assert!(!is_readable(PAGE_READWRITE.0 | PAGE_GUARD.0));
    }

    #[test]
    fn machine_mapping_rejects_non_x64_targets() {
        assert_eq!(machine_to_architecture(0x8664), Architecture::X64);
        assert_eq!(machine_to_architecture(0x014c), Architecture::X86);
        assert_eq!(machine_to_architecture(0xaa64), Architecture::Arm64);
        assert_eq!(machine_to_architecture(0), Architecture::Unknown);
    }
}

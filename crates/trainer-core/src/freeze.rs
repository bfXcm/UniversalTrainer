//! High-frequency background daemon for freezing memory values.
//!
//! Repeatedly writes desired target values to static or dynamic pointer addresses
//! in a dedicated background thread (e.g. at 50ms intervals) to resist game
//! recalculations, matching professional trainer freeze loops.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::codec::{NumericValue, ValueCodec};
use crate::process::{OwnedHandle, ProcessError};
use crate::{
    Address, AddressTarget, ModuleInfo, ProcessId, TargetPointerWidth, ValueType, WatchEntry,
};

/// A compiled memory freeze instruction ready for physical writing.
#[derive(Clone, Debug, PartialEq)]
pub struct FreezeTarget {
    pub id: u64,
    pub description: String,
    pub target: AddressTarget,
    pub value_type: ValueType,
    pub codec: Option<ValueCodec>,
    pub freeze_bytes: Vec<u8>,
}

impl FreezeTarget {
    /// Compiles a WatchEntry into a physical FreezeTarget with raw byte payload.
    pub fn from_watch_entry(entry: &WatchEntry) -> Option<Self> {
        if !entry.frozen {
            return None;
        }
        let val_str = entry.freeze_value.as_ref()?;
        let raw_bytes = encode_freeze_value(val_str, entry.value_type, entry.codec.as_ref())?;

        Some(Self {
            id: entry.id,
            description: entry.description.clone(),
            target: entry.target.clone(),
            value_type: entry.value_type,
            codec: entry.codec.clone(),
            freeze_bytes: raw_bytes,
        })
    }
}

/// Encode a textual freeze value to target memory bytes based on ValueType and Codec.
pub fn encode_freeze_value(
    val_str: &str,
    value_type: ValueType,
    codec: Option<&ValueCodec>,
) -> Option<Vec<u8>> {
    let trimmed = val_str.trim();

    if let Some(codec) = codec {
        let numeric = match codec.storage {
            crate::codec::StorageType::I8
            | crate::codec::StorageType::I16
            | crate::codec::StorageType::I32
            | crate::codec::StorageType::I64 => {
                let parsed: i64 = trimmed.parse().ok()?;
                NumericValue::Integer(parsed)
            }
            crate::codec::StorageType::U8
            | crate::codec::StorageType::U16
            | crate::codec::StorageType::U32
            | crate::codec::StorageType::U64 => {
                let parsed: u64 = trimmed.parse().ok()?;
                NumericValue::Unsigned(parsed)
            }
            crate::codec::StorageType::F32 | crate::codec::StorageType::F64 => {
                let parsed: f64 = trimmed.parse().ok()?;
                NumericValue::Float(parsed)
            }
        };
        return codec.encode(&numeric).ok();
    }

    match value_type {
        ValueType::Int8 => {
            let v: i8 = trimmed.parse().ok()?;
            Some(vec![v as u8])
        }
        ValueType::UInt8 => {
            let v: u8 = trimmed.parse().ok()?;
            Some(vec![v])
        }
        ValueType::Int16 => {
            let v: i16 = trimmed.parse().ok()?;
            Some(v.to_le_bytes().to_vec())
        }
        ValueType::UInt16 => {
            let v: u16 = trimmed.parse().ok()?;
            Some(v.to_le_bytes().to_vec())
        }
        ValueType::Int32 => {
            let v: i32 = trimmed.parse().ok()?;
            Some(v.to_le_bytes().to_vec())
        }
        ValueType::Int64 => {
            let v: i64 = trimmed.parse().ok()?;
            Some(v.to_le_bytes().to_vec())
        }
        ValueType::Float32 => {
            let v: f32 = trimmed.parse().ok()?;
            v.is_finite().then(|| v.to_le_bytes().to_vec())
        }
        ValueType::Float64 => {
            let v: f64 = trimmed.parse().ok()?;
            v.is_finite().then(|| v.to_le_bytes().to_vec())
        }
    }
}

/// Runtime telemetry for the freeze loop.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FreezeStats {
    pub total_cycles: u64,
    pub successful_writes: u64,
    pub failed_writes: u64,
    pub active_targets: usize,
    pub address_conflicts: u64,
}

struct SharedState {
    targets: Vec<FreezeTarget>,
    modules: Vec<ModuleInfo>,
}

/// Controller handle for managing the background freeze worker thread.
pub struct FreezeController {
    stop_signal: Arc<AtomicBool>,
    state: Arc<Mutex<SharedState>>,
    total_cycles: Arc<AtomicU64>,
    successful_writes: Arc<AtomicU64>,
    failed_writes: Arc<AtomicU64>,
    address_conflicts: Arc<AtomicU64>,
    thread_handle: Option<JoinHandle<()>>,
}

impl FreezeController {
    /// Launches a background freeze worker thread targeting the specified process.
    pub fn spawn(
        pid: ProcessId,
        pointer_width: TargetPointerWidth,
        modules: Vec<ModuleInfo>,
        initial_targets: Vec<FreezeTarget>,
        interval: Duration,
    ) -> Result<Self, ProcessError> {
        let handle = OwnedHandle::open_memory(pid, true)?;
        if !matches!(handle.is_active(), Ok(true)) {
            return Err(ProcessError::ProcessExited);
        }
        let _spawn_pid = pid;

        let stop_signal = Arc::new(AtomicBool::new(false));
        let total_cycles = Arc::new(AtomicU64::new(0));
        let successful_writes = Arc::new(AtomicU64::new(0));
        let failed_writes = Arc::new(AtomicU64::new(0));
        let address_conflicts = Arc::new(AtomicU64::new(0));

        let state = Arc::new(Mutex::new(SharedState {
            targets: initial_targets,
            modules,
        }));

        let stop_clone = Arc::clone(&stop_signal);
        let state_clone = Arc::clone(&state);
        let cycles_clone = Arc::clone(&total_cycles);
        let success_clone = Arc::clone(&successful_writes);
        let failed_clone = Arc::clone(&failed_writes);
        let conflicts_clone = Arc::clone(&address_conflicts);

        let thread_handle = thread::Builder::new()
            .name("UniversalTrainer-FreezeDaemon".into())
            .spawn(move || {
                let mut consecutive_failures = 0u32;

                while !stop_clone.load(Ordering::Relaxed) {
                    let (targets_snapshot, modules_snapshot) = {
                        let guard = state_clone.lock().unwrap_or_else(|e| e.into_inner());
                        (guard.targets.clone(), guard.modules.clone())
                    };

                    let mut resolved_addresses: std::collections::HashMap<Address, Vec<u8>> =
                        std::collections::HashMap::new();

                    for target in &targets_snapshot {
                        let read_fn = |addr: Address, pw: TargetPointerWidth| {
                            handle
                                .read_pointer(addr, pw)
                                .map_err(|_| crate::CoreError::InvalidAddress(addr))
                        };

                        let resolved_addr =
                            target
                                .target
                                .resolve(&modules_snapshot, pointer_width, read_fn);

                        match resolved_addr {
                            Ok(addr) => {
                                // 检查地址冲突：若相同物理地址被赋予了不同的字节序列，跳过并记录冲突
                                if let Some(existing_bytes) = resolved_addresses.get(&addr)
                                    && existing_bytes != &target.freeze_bytes
                                {
                                    conflicts_clone.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                                resolved_addresses.insert(addr, target.freeze_bytes.clone());

                                match handle.write_memory(addr, &target.freeze_bytes) {
                                    Ok(()) => {
                                        consecutive_failures = 0;
                                        success_clone.fetch_add(1, Ordering::Relaxed);
                                    }
                                    Err(_) => {
                                        consecutive_failures += 1;
                                        failed_clone.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                            Err(_) => {
                                consecutive_failures += 1;
                                failed_clone.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }

                    // 通过已打开句柄直接检测原始进程对象状态，杜绝 PID 复用误判导致的僵尸线程与错写风险
                    if consecutive_failures >= 5 && !handle.is_active().unwrap_or(false) {
                        stop_clone.store(true, Ordering::Relaxed);
                        break;
                    }

                    cycles_clone.fetch_add(1, Ordering::Relaxed);
                    thread::sleep(interval);
                }
            })
            .map_err(|_| ProcessError::Windows {
                operation: "spawn_thread",
                code: 0,
            })?;

        Ok(Self {
            stop_signal,
            state,
            total_cycles,
            successful_writes,
            failed_writes,
            address_conflicts,
            thread_handle: Some(thread_handle),
        })
    }

    /// Atomically updates the list of freeze targets.
    pub fn update_targets(&self, targets: Vec<FreezeTarget>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.targets = targets;
        }
    }

    /// Updates loaded module information (e.g. after scene reload).
    pub fn update_modules(&self, modules: Vec<ModuleInfo>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.modules = modules;
        }
    }

    /// Fetches live write statistics.
    pub fn stats(&self) -> FreezeStats {
        let active_targets = self.state.lock().map(|g| g.targets.len()).unwrap_or(0);
        FreezeStats {
            total_cycles: self.total_cycles.load(Ordering::Relaxed),
            successful_writes: self.successful_writes.load(Ordering::Relaxed),
            failed_writes: self.failed_writes.load(Ordering::Relaxed),
            active_targets,
            address_conflicts: self.address_conflicts.load(Ordering::Relaxed),
        }
    }

    /// Signals the freeze daemon to terminate and joins the background thread.
    pub fn stop(&mut self) {
        self.stop_signal.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for FreezeController {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PointerPath;
    use crate::codec::{CodecRule, StorageType};

    #[test]
    fn encode_freeze_value_basic_types() {
        let i32_bytes =
            encode_freeze_value("999999", ValueType::Int32, None).expect("should encode i32");
        assert_eq!(i32_bytes, 999999_i32.to_le_bytes());

        let f32_bytes =
            encode_freeze_value("15.5", ValueType::Float32, None).expect("should encode f32");
        assert_eq!(f32_bytes, 15.5_f32.to_le_bytes());
    }

    #[test]
    fn encode_freeze_value_with_xor_codec() {
        let codec = ValueCodec::new(StorageType::I32, CodecRule::Xor32 { mask: 0x5A5A5A5A });
        let bytes = encode_freeze_value("1000", ValueType::Int32, Some(&codec))
            .expect("should encode with xor");
        assert_eq!(bytes, (1000_i32 ^ 0x5A5A5A5A_u32 as i32).to_le_bytes());
    }

    #[test]
    fn watch_entry_to_freeze_target_conversion() {
        let entry = WatchEntry {
            id: 1,
            description: "无限血量".into(),
            target: AddressTarget::Dynamic(PointerPath::new("game.exe", 0x1000, vec![0x18])),
            value_type: ValueType::Int32,
            codec: None,
            current_value: Some("100".into()),
            frozen: true,
            freeze_value: Some("999999".into()),
            hotkey: None,
        };

        let target = FreezeTarget::from_watch_entry(&entry).expect("should compile target");
        assert_eq!(target.id, 1);
        assert_eq!(target.freeze_bytes, 999999_i32.to_le_bytes());

        let mut unfrozen = entry.clone();
        unfrozen.frozen = false;
        assert!(FreezeTarget::from_watch_entry(&unfrozen).is_none());
    }
}

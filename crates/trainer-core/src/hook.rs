//! Trampoline and Code Cave injection engine for x86_64 targets.
//!
//! Provides near-memory allocation within +/- 2GB range, relative 32-bit jump
//! generation, stolen bytes relocation, code cave assembly, and clean rollback.

use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use thiserror::Error;
use windows::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_FREE, MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION,
    PAGE_EXECUTE_READWRITE, VirtualAllocEx, VirtualFreeEx, VirtualQueryEx,
};

use crate::Address;
use crate::detour::{
    DecodeError, DetourPatcher, InstructionDecoder, InstructionRelocator, PatchError,
    RelocatedBlock, RelocationError, TrampolineError, TrampolineManager,
};
use crate::process::{OwnedHandle, ProcessError};

/// Default search radius for near-memory allocation (1.75 GB, safe margin within signed 32-bit limit).
pub const DEFAULT_NEAR_SEARCH_RADIUS: u64 = 0x7000_0000;
/// Standard allocation page alignment in Windows (64 KiB).
pub const ALLOCATION_GRANULARITY: u64 = 0x10000;

#[derive(Debug, Error)]
pub enum HookError {
    #[error("stolen bytes length {actual} is smaller than required 5 bytes for jmp rel32")]
    StolenBytesTooShort { minimum: usize, actual: usize },

    #[error("jump displacement overflow: from 0x{from:X} to 0x{to:X}, delta={delta}")]
    DisplacementOverflow { from: u64, to: u64, delta: i64 },

    #[error(
        "failed to allocate near memory within 2GB of 0x{target:X} (search radius 0x{radius:X})"
    )]
    NearAllocationFailed { target: u64, radius: u64 },

    #[error("VirtualAllocEx failed with code {0}")]
    VirtualAllocFailed(u32),

    #[error("VirtualFreeEx failed with code {0}")]
    VirtualFreeFailed(u32),

    #[error("VirtualProtectEx failed with code {0}")]
    VirtualProtectFailed(u32),

    #[error("process memory operation failed: {0}")]
    Process(#[from] ProcessError),

    #[error("instruction decode error: {0}")]
    Decode(#[from] DecodeError),

    #[error("instruction relocation error: {0}")]
    Relocation(#[from] RelocationError),

    #[error("detour patch error: {0}")]
    Patch(#[from] PatchError),

    #[error("trampoline error: {0}")]
    Trampoline(#[from] TrampolineError),

    #[error("hook is already applied")]
    AlreadyApplied,

    #[error("hook is not currently applied")]
    NotApplied,

    #[error("invalid hook configuration: {0}")]
    InvalidConfiguration(String),
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum StolenBytesPlacement {
    /// Injected payload executes first, followed by original stolen bytes, then returns.
    AfterPayload,
    /// Original stolen bytes execute first, followed by injected payload, then returns.
    BeforePayload,
    /// Stolen bytes are omitted in the code cave (completely overridden by payload).
    Omit,
}

/// Calculates a 5-byte x86_64 relative jump instruction (`0xE9 <disp32>`).
///
/// `src` is the address of the jump instruction itself.
/// `dest` is the jump target address.
pub fn calculate_rel32_jump(src: Address, dest: Address) -> Result<[u8; 5], HookError> {
    let src_next = src.checked_add(5).ok_or(HookError::DisplacementOverflow {
        from: src,
        to: dest,
        delta: 0,
    })?;
    let delta = (dest as i64) - (src_next as i64);
    if delta < i32::MIN as i64 || delta > i32::MAX as i64 {
        return Err(HookError::DisplacementOverflow {
            from: src,
            to: dest,
            delta,
        });
    }

    let disp32 = delta as i32;
    let mut jmp = [0u8; 5];
    jmp[0] = 0xE9;
    jmp[1..5].copy_from_slice(&disp32.to_le_bytes());
    Ok(jmp)
}

/// Allocates an executable memory page in the target process within +/- 2GB of `target_addr`.
///
/// This ensures 5-byte relative jumps (`0xE9 rel32`) can reach the Code Cave from target code,
/// eliminating the need for 14-byte absolute jumps that overwrite excess surrounding instructions.
pub fn allocate_near_code_cave(
    handle: &OwnedHandle,
    target_addr: Address,
    size: usize,
) -> Result<Address, HookError> {
    let size = size.max(64);
    let radius = DEFAULT_NEAR_SEARCH_RADIUS;

    let min_addr = target_addr.saturating_sub(radius).max(0x10000);
    let max_addr = target_addr.saturating_add(radius).min(0x7FFF_FFFF_0000);

    // 1. Search forwards starting from near the target address
    let mut cur =
        (target_addr.saturating_add(ALLOCATION_GRANULARITY)) & !(ALLOCATION_GRANULARITY - 1);
    while cur < max_addr {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        let res = unsafe {
            VirtualQueryEx(
                handle.raw(),
                Some(cur as *const c_void),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if res == 0 {
            break;
        }

        let region_size = mbi.RegionSize as u64;
        let base = mbi.BaseAddress as u64;

        if mbi.State == MEM_FREE && region_size >= size as u64 {
            let candidate = cur;
            let alloc_res = unsafe {
                VirtualAllocEx(
                    handle.raw(),
                    Some(candidate as *const c_void),
                    size,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_EXECUTE_READWRITE,
                )
            };
            if !alloc_res.is_null() {
                let allocated = alloc_res as u64;
                if calculate_rel32_jump(target_addr, allocated).is_ok() {
                    return Ok(allocated);
                }
                // If out of range, free and continue
                let _ = unsafe { VirtualFreeEx(handle.raw(), alloc_res, 0, MEM_RELEASE) };
            }
        }

        let Some(next_raw) = base.checked_add(region_size) else {
            break;
        };
        let Some(aligned_next) = next_raw
            .checked_add(ALLOCATION_GRANULARITY - 1)
            .map(|v| v & !(ALLOCATION_GRANULARITY - 1))
        else {
            break;
        };
        cur = if aligned_next > cur {
            aligned_next
        } else {
            match cur.checked_add(ALLOCATION_GRANULARITY) {
                Some(v) => v,
                None => break,
            }
        };
    }

    // 2. Search backwards starting from near the target address
    let mut cur =
        target_addr.saturating_sub(ALLOCATION_GRANULARITY) & !(ALLOCATION_GRANULARITY - 1);
    while cur >= min_addr {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        let res = unsafe {
            VirtualQueryEx(
                handle.raw(),
                Some(cur as *const c_void),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if res == 0 {
            if cur < min_addr + ALLOCATION_GRANULARITY {
                break;
            }
            cur -= ALLOCATION_GRANULARITY;
            continue;
        }

        let base = mbi.BaseAddress as u64;
        let region_size = mbi.RegionSize as u64;

        if mbi.State == MEM_FREE && region_size >= size as u64 {
            let region_end = base.saturating_add(region_size);
            let max_start = region_end.saturating_sub(size as u64);
            let candidate = cur.min(max_start) & !(ALLOCATION_GRANULARITY - 1);
            if candidate >= base && candidate >= min_addr {
                let alloc_res = unsafe {
                    VirtualAllocEx(
                        handle.raw(),
                        Some(candidate as *const c_void),
                        size,
                        MEM_COMMIT | MEM_RESERVE,
                        PAGE_EXECUTE_READWRITE,
                    )
                };
                if !alloc_res.is_null() {
                    let allocated = alloc_res as u64;
                    if calculate_rel32_jump(target_addr, allocated).is_ok() {
                        return Ok(allocated);
                    }
                    let _ = unsafe { VirtualFreeEx(handle.raw(), alloc_res, 0, MEM_RELEASE) };
                }
            }
            if cur > base && cur >= min_addr + ALLOCATION_GRANULARITY {
                cur -= ALLOCATION_GRANULARITY;
                continue;
            }
        }

        if base >= min_addr + ALLOCATION_GRANULARITY {
            cur = base.saturating_sub(ALLOCATION_GRANULARITY) & !(ALLOCATION_GRANULARITY - 1);
        } else {
            break;
        }
    }

    Err(HookError::NearAllocationFailed {
        target: target_addr,
        radius,
    })
}

/// Frees an allocated Code Cave page in the target process.
pub fn free_code_cave(handle: &OwnedHandle, address: Address) -> Result<(), HookError> {
    let res = unsafe { VirtualFreeEx(handle.raw(), address as *mut c_void, 0, MEM_RELEASE) };
    if let Err(e) = res {
        return Err(HookError::VirtualFreeFailed(e.code().0 as u32));
    }
    Ok(())
}

/// A reversible Trampoline Hook with an associated Code Cave.
#[derive(Clone, Debug, PartialEq)]
pub struct CodeCaveHook {
    /// Target hook location in the process memory space.
    pub target_address: Address,
    /// Original instructions at the target address being replaced (at least 5 bytes).
    pub stolen_bytes: Vec<u8>,
    /// Custom machine code payload to execute inside the cave.
    pub payload: Vec<u8>,
    /// Execution order of payload vs stolen instructions.
    pub placement: StolenBytesPlacement,
    /// Physical address of the allocated Code Cave, if currently applied.
    pub cave_address: Option<Address>,
    /// Allocated size of the Code Cave.
    pub cave_size: usize,
    /// Whether the hook is currently active in target memory.
    pub is_applied: bool,
    /// Relocated instruction block metadata, if currently applied.
    pub relocated_block: Option<RelocatedBlock>,
}

impl CodeCaveHook {
    /// Creates a new hook description.
    ///
    /// `stolen_bytes` must be at least 5 bytes to accommodate the 5-byte relative jump `0xE9 rel32`.
    pub fn new(
        target_address: Address,
        stolen_bytes: Vec<u8>,
        payload: Vec<u8>,
    ) -> Result<Self, HookError> {
        if stolen_bytes.len() < 5 {
            return Err(HookError::StolenBytesTooShort {
                minimum: 5,
                actual: stolen_bytes.len(),
            });
        }
        Ok(Self {
            target_address,
            stolen_bytes,
            payload,
            placement: StolenBytesPlacement::AfterPayload,
            cave_address: None,
            cave_size: 0,
            is_applied: false,
            relocated_block: None,
        })
    }

    /// Automatically decodes complete instruction preamble from target process memory
    /// and constructs a CodeCaveHook without requiring manually chopped stolen bytes.
    pub fn auto(
        handle: &OwnedHandle,
        target_address: Address,
        payload: Vec<u8>,
    ) -> Result<Self, HookError> {
        let peek_bytes = handle.read_memory(target_address, 32)?;
        let preamble = InstructionDecoder::decode_preamble(&peek_bytes, target_address, 5)?;
        let hook = Self::new(target_address, preamble.original_bytes, payload)?;
        Ok(hook)
    }

    /// Sets the placement of stolen bytes relative to the injected payload.
    pub fn with_placement(mut self, placement: StolenBytesPlacement) -> Self {
        self.placement = placement;
        self
    }

    /// Computes the exact byte stream to be written inside the Code Cave.
    pub fn assemble_cave(&self, cave_address: Address) -> Result<Vec<u8>, HookError> {
        let return_address = self.target_address + self.stolen_bytes.len() as u64;

        let mut body = Vec::new();
        match self.placement {
            StolenBytesPlacement::AfterPayload => {
                body.extend_from_slice(&self.payload);
                body.extend_from_slice(&self.stolen_bytes);
            }
            StolenBytesPlacement::BeforePayload => {
                body.extend_from_slice(&self.stolen_bytes);
                body.extend_from_slice(&self.payload);
            }
            StolenBytesPlacement::Omit => {
                body.extend_from_slice(&self.payload);
            }
        }

        let jump_back_src = cave_address + body.len() as u64;
        let jump_back = calculate_rel32_jump(jump_back_src, return_address)?;
        body.extend_from_slice(&jump_back);

        Ok(body)
    }

    /// Computes the trampoline byte sequence to write at `target_address`.
    ///
    /// Consists of `0xE9 <rel32>` (5 bytes) followed by NOP (`0x90`) padding
    /// if `stolen_bytes.len() > 5`.
    pub fn assemble_trampoline(&self, cave_address: Address) -> Result<Vec<u8>, HookError> {
        let jmp = calculate_rel32_jump(self.target_address, cave_address)?;
        let mut trampoline = Vec::with_capacity(self.stolen_bytes.len());
        trampoline.extend_from_slice(&jmp);

        let extra_nops = self.stolen_bytes.len().saturating_sub(5);
        trampoline.resize(5 + extra_nops, 0x90);

        Ok(trampoline)
    }

    /// Installs the hook into the target process with instruction boundary recognition,
    /// safe RIP-relative displacement relocation, near-memory trampoline deployment,
    /// and atomic thread-safe patching.
    pub fn apply(&mut self, handle: &OwnedHandle) -> Result<(), HookError> {
        if self.is_applied {
            return Err(HookError::AlreadyApplied);
        }

        // 1. Ensure complete instruction preamble (at least 5 bytes for jmp rel32)
        if self.stolen_bytes.is_empty() {
            let peek_bytes = handle.read_memory(self.target_address, 32)?;
            let preamble =
                InstructionDecoder::decode_preamble(&peek_bytes, self.target_address, 5)?;
            self.stolen_bytes = preamble.original_bytes;
        }

        let preamble =
            InstructionDecoder::decode_exact_block(&self.stolen_bytes, self.target_address, 5)?;
        let total_stolen_len = preamble.total_len;

        // 2. Allocate trampoline page near target (+/- 2GB)
        let cave_payload_size =
            TrampolineManager::calculate_required_size(self.payload.len(), total_stolen_len);
        let cave_addr = allocate_near_code_cave(handle, self.target_address, cave_payload_size)?;

        // 3. Relocate stolen instructions according to placement
        let (relocated_block, cave_bytes) = match self.placement {
            StolenBytesPlacement::Omit => {
                let dummy_block = RelocatedBlock {
                    original_ip: self.target_address,
                    original_len: total_stolen_len,
                    return_address: self.target_address + total_stolen_len as u64,
                    trampoline_ip: cave_addr,
                    relocated_len: 0,
                    relocated_bytes: Vec::new(),
                    mappings: Vec::new(),
                    reports: Vec::new(),
                };
                let body = match TrampolineManager::assemble_trampoline_body(
                    cave_addr,
                    &dummy_block,
                    &self.payload,
                    self.placement,
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = free_code_cave(handle, cave_addr);
                        return Err(HookError::Trampoline(e));
                    }
                };
                (dummy_block, body)
            }
            StolenBytesPlacement::AfterPayload => {
                let relocated_ip = cave_addr + self.payload.len() as u64;
                let relocated =
                    match InstructionRelocator::relocate_preamble(&preamble, relocated_ip) {
                        Ok(b) => b,
                        Err(e) => {
                            let _ = free_code_cave(handle, cave_addr);
                            return Err(HookError::Relocation(e));
                        }
                    };
                let body = match TrampolineManager::assemble_trampoline_body(
                    cave_addr,
                    &relocated,
                    &self.payload,
                    self.placement,
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = free_code_cave(handle, cave_addr);
                        return Err(HookError::Trampoline(e));
                    }
                };
                (relocated, body)
            }
            StolenBytesPlacement::BeforePayload => {
                let relocated_ip = cave_addr;
                let relocated =
                    match InstructionRelocator::relocate_preamble(&preamble, relocated_ip) {
                        Ok(b) => b,
                        Err(e) => {
                            let _ = free_code_cave(handle, cave_addr);
                            return Err(HookError::Relocation(e));
                        }
                    };
                let body = match TrampolineManager::assemble_trampoline_body(
                    cave_addr,
                    &relocated,
                    &self.payload,
                    self.placement,
                ) {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = free_code_cave(handle, cave_addr);
                        return Err(HookError::Trampoline(e));
                    }
                };
                (relocated, body)
            }
        };

        // 4. Write trampoline body into allocated near memory
        if let Err(e) = handle.write_memory(cave_addr, &cave_bytes) {
            let _ = free_code_cave(handle, cave_addr);
            return Err(HookError::Process(e));
        }

        // 5. Explicitly flush CPU instruction cache for trampoline memory
        unsafe {
            let _ = FlushInstructionCache(
                handle.raw(),
                Some(cave_addr as *const c_void),
                cave_bytes.len(),
            );
        }

        // 6. Assemble trampoline jump (0xE9 rel32 + NOPs)
        let trampoline = match DetourPatcher::assemble_trampoline_jump(
            self.target_address,
            cave_addr,
            total_stolen_len,
        ) {
            Ok(t) => t,
            Err(e) => {
                let _ = free_code_cave(handle, cave_addr);
                return Err(HookError::Patch(e));
            }
        };

        // 7. Atomically write trampoline jump at hook site under thread suspension
        let pid = handle.pid();
        if let Err(e) =
            DetourPatcher::apply_patch_safe(handle, pid, self.target_address, &trampoline)
        {
            let _ = free_code_cave(handle, cave_addr);
            return Err(HookError::Patch(e));
        }

        self.cave_address = Some(cave_addr);
        self.cave_size = cave_payload_size;
        self.relocated_block = Some(relocated_block);
        self.is_applied = true;
        Ok(())
    }

    /// Reverts the hook, restoring original instructions under thread suspension and releasing the Code Cave memory.
    pub fn revert(&mut self, handle: &OwnedHandle) -> Result<(), HookError> {
        if !self.is_applied {
            return Err(HookError::NotApplied);
        }

        let pid = handle.pid();
        DetourPatcher::revert_patch_safe(handle, pid, self.target_address, &self.stolen_bytes)
            .map_err(HookError::Patch)?;

        if let Some(cave_addr) = self.cave_address.take() {
            free_code_cave(handle, cave_addr)?;
        }

        self.relocated_block = None;
        self.is_applied = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_calculate_rel32_jump_forward() {
        let src = 0x140001000;
        let dest = 0x140002000;
        let jmp = calculate_rel32_jump(src, dest).expect("forward jump should fit");
        assert_eq!(jmp[0], 0xE9);
        let delta = i32::from_le_bytes(jmp[1..5].try_into().unwrap());
        // delta = 0x140002000 - (0x140001000 + 5) = 0xFFB (4091)
        assert_eq!(delta, 4091);
    }

    #[test]
    fn test_calculate_rel32_jump_backward() {
        let src = 0x140002000;
        let dest = 0x140001000;
        let jmp = calculate_rel32_jump(src, dest).expect("backward jump should fit");
        assert_eq!(jmp[0], 0xE9);
        let delta = i32::from_le_bytes(jmp[1..5].try_into().unwrap());
        // delta = 0x140001000 - (0x140002000 + 5) = -4101
        assert_eq!(delta, -4101);
    }

    #[test]
    fn test_calculate_rel32_jump_overflow() {
        let src = 0x140000000;
        let dest = 0x140000000 + 0x9000_0000; // > 2GB
        let err = calculate_rel32_jump(src, dest).unwrap_err();
        match err {
            HookError::DisplacementOverflow { delta, .. } => {
                assert!(delta > i32::MAX as i64);
            }
            _ => panic!("expected DisplacementOverflow"),
        }
    }

    #[test]
    fn test_assemble_trampoline_padding() {
        let stolen_bytes = vec![0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74]; // 8 bytes
        let hook = CodeCaveHook::new(0x140001000, stolen_bytes, vec![0x90]).unwrap();
        let trampoline = hook.assemble_trampoline(0x140002000).unwrap();
        assert_eq!(trampoline.len(), 8);
        assert_eq!(trampoline[0], 0xE9);
        assert_eq!(&trampoline[5..8], &[0x90, 0x90, 0x90]);
    }

    #[test]
    fn test_assemble_cave_layout() {
        let target = 0x140001000;
        let stolen = vec![0x48, 0x89, 0x5C, 0x24, 0x08]; // 5 bytes
        let payload = vec![0xB8, 0x01, 0x00, 0x00, 0x00]; // mov eax, 1 (5 bytes)
        let hook = CodeCaveHook::new(target, stolen.clone(), payload.clone()).unwrap();

        let cave_addr = 0x140002000;
        let cave_bytes = hook.assemble_cave(cave_addr).unwrap();
        // Cave layout: payload (5) + stolen (5) + jmp back (5) = 15 bytes
        assert_eq!(cave_bytes.len(), 15);
        assert_eq!(&cave_bytes[0..5], &payload[..]);
        assert_eq!(&cave_bytes[5..10], &stolen[..]);
        assert_eq!(cave_bytes[10], 0xE9);

        // Jump back destination should be target + 5 = 0x140001005
        let jump_back_delta = i32::from_le_bytes(cave_bytes[11..15].try_into().unwrap());
        let jump_back_src = cave_addr + 10;
        let expected_delta = (target + 5) as i64 - (jump_back_src + 5) as i64;
        assert_eq!(jump_back_delta, expected_delta as i32);
    }

    #[test]
    fn test_live_in_process_code_cave_execution() {
        // Live integration test:
        // Allocate an executable buffer, place a dummy function, hook it with a CodeCaveHook,
        // execute it, verify modified behavior, then revert and verify restored behavior!
        let current_pid = std::process::id();
        let handle =
            OwnedHandle::open_memory(current_pid, true).expect("should open current process");

        // Simple x86_64 function returning 42:
        // mov eax, 42 (B8 2A 00 00 00) -> 5 bytes
        // ret         (C3)             -> 1 byte
        let original_fn_bytes: [u8; 6] = [0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3];

        // Allocate memory for our test function
        let fn_page = unsafe {
            VirtualAllocEx(
                handle.raw(),
                None,
                4096,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        };
        assert!(!fn_page.is_null());
        let fn_addr = fn_page as u64;

        handle
            .write_memory(fn_addr, &original_fn_bytes)
            .expect("write original fn");

        let test_fn: extern "C" fn() -> i32 = unsafe { std::mem::transmute(fn_page) };
        assert_eq!(test_fn(), 42, "unhooked function must return 42");

        // Payload: mov eax, 1337 (B8 39 05 00 00)
        let payload = vec![0xB8, 0x39, 0x05, 0x00, 0x00];
        // Stolen bytes: B8 2A 00 00 00 (5 bytes)
        let stolen = original_fn_bytes[0..5].to_vec();

        let mut hook = CodeCaveHook::new(fn_addr, stolen, payload)
            .unwrap()
            .with_placement(StolenBytesPlacement::Omit); // Omit original `mov eax, 42` so 1337 remains in eax

        // Apply hook
        hook.apply(&handle).expect("apply hook should succeed");
        assert!(hook.is_applied);
        assert!(hook.cave_address.is_some());

        // Call the function again! Should execute trampoline -> code cave -> 1337 -> return to fn_addr + 5 (ret)
        assert_eq!(
            test_fn(),
            1337,
            "hooked function must return 1337 from code cave!"
        );

        // Revert hook
        hook.revert(&handle).expect("revert hook should succeed");
        assert!(!hook.is_applied);
        assert!(hook.cave_address.is_none());

        // Function must now return 42 again!
        assert_eq!(test_fn(), 42, "reverted function must return 42 again!");

        // Cleanup
        let _ = unsafe { VirtualFreeEx(handle.raw(), fn_page, 0, MEM_RELEASE) };
    }

    #[test]
    fn test_live_rip_relative_relocation_execution_and_auto_boundary() {
        let current_pid = std::process::id();
        let handle =
            OwnedHandle::open_memory(current_pid, true).expect("should open current process");

        // Allocate executable page for test function
        let fn_page = unsafe {
            VirtualAllocEx(
                handle.raw(),
                None,
                4096,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        };
        assert!(!fn_page.is_null());
        let fn_addr = fn_page as u64;

        // Assembly of test function:
        // Offset 0: 8B 05 3A 00 00 00 -> mov eax, [rip + 0x3A] (6 bytes)
        // Offset 6: C3                -> ret (1 byte)
        // The data is located at fn_addr + 6 + 0x3A = fn_addr + 0x40 (64 bytes from base)
        let mut fn_code = vec![0x90; 128];
        fn_code[0..6].copy_from_slice(&[0x8B, 0x05, 0x3A, 0x00, 0x00, 0x00]);
        fn_code[6] = 0xC3;

        let expected_data: u32 = 0x11223344;
        fn_code[0x40..0x44].copy_from_slice(&expected_data.to_le_bytes());

        handle
            .write_memory(fn_addr, &fn_code)
            .expect("write fn code");

        let test_fn: extern "C" fn() -> u32 = unsafe { std::mem::transmute(fn_page) };
        assert_eq!(
            test_fn(),
            expected_data,
            "unhooked function must read static memory and return 0x11223344"
        );

        // Test CodeCaveHook::auto: automatically detects the complete 6-byte instruction boundary!
        // Payload: NOP padding
        let payload = vec![0x90, 0x90];
        let mut hook = CodeCaveHook::auto(&handle, fn_addr, payload)
            .expect("auto detection must recognize 6-byte instruction");

        assert_eq!(
            hook.stolen_bytes.len(),
            6,
            "InstructionDecoder must recognize exact 6-byte boundary, not chopping at 5 bytes"
        );

        // Placement: AfterPayload (so relocated `mov eax, [rip + new_disp32]` executes in trampoline)
        hook = hook.with_placement(StolenBytesPlacement::AfterPayload);

        // Apply hook with RIP-relative relocation
        hook.apply(&handle)
            .expect("apply hook should succeed with relocation");
        assert!(hook.is_applied);
        assert!(hook.relocated_block.is_some());

        let relocated = hook.relocated_block.as_ref().unwrap();
        assert_eq!(relocated.original_len, 6);
        assert_eq!(relocated.return_address, fn_addr + 6);

        // Call hooked function: executes trampoline -> relocated RIP read -> returns back to fn_addr + 6 (ret)
        assert_eq!(
            test_fn(),
            expected_data,
            "hooked function executing relocated RIP-relative read must correctly resolve target address"
        );

        // Revert hook
        hook.revert(&handle).expect("revert hook should succeed");
        assert!(!hook.is_applied);
        assert_eq!(
            test_fn(),
            expected_data,
            "reverted function must still return original data"
        );

        // Cleanup
        let _ = unsafe { VirtualFreeEx(handle.raw(), fn_page, 0, MEM_RELEASE) };
    }

    #[test]
    fn test_chopped_incomplete_instruction_fails_safe() {
        let current_pid = std::process::id();
        let handle =
            OwnedHandle::open_memory(current_pid, true).expect("should open current process");

        // Attempting to apply a hook with an incomplete instruction (e.g. 5 bytes of a 6-byte mov)
        let incomplete_stolen = vec![0x8B, 0x05, 0x3A, 0x00, 0x00];
        let mut hook = CodeCaveHook::new(0x140001000, incomplete_stolen, vec![0x90]).unwrap();

        let err = hook.apply(&handle).unwrap_err();
        match err {
            HookError::Decode(DecodeError::InsufficientBytes { .. })
            | HookError::Decode(DecodeError::InvalidInstruction { .. }) => {
                // Expected: fail-closed safety check prevents corrupting target code
            }
            other => panic!("expected Decode error, got {:?}", other),
        }
    }

    #[test]
    fn test_apply_preserves_caller_supplied_multi_instruction_stolen_bytes() {
        let current_pid = std::process::id();
        let handle =
            OwnedHandle::open_memory(current_pid, true).expect("should open current process");

        let fn_page = unsafe {
            VirtualAllocEx(
                handle.raw(),
                None,
                4096,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        };
        assert!(!fn_page.is_null());
        let fn_addr = fn_page as u64;

        // 2B + 3B + 1B = 6 bytes: mov eax, 1 (B8 01 00 00 00 -> 5B)? Wait: use 3 instructions totaling 7 bytes before final ret:
        // nop (90); mov ecx, eax (89 C1); sub edx, ecx (29 CA); nop (90); ret (C3) -> 1 + 2 + 2 + 1 = 6 bytes stolen
        let fn_code: [u8; 7] = [0x90, 0x89, 0xC1, 0x29, 0xCA, 0x90, 0xC3];
        handle.write_memory(fn_addr, &fn_code).expect("write fn");

        // Explicitly supply all 6 bytes (>= 5, ends on instruction boundary at offset 6)
        let stolen = fn_code[..6].to_vec();
        let mut hook = CodeCaveHook::new(fn_addr, stolen.clone(), vec![0x90]).unwrap();
        hook.apply(&handle)
            .expect("apply hook should keep all 6 caller bytes");

        assert_eq!(hook.stolen_bytes, stolen);
        assert_eq!(hook.relocated_block.as_ref().unwrap().original_len, 6);
        assert_eq!(
            hook.relocated_block.as_ref().unwrap().return_address,
            fn_addr + 6
        );

        hook.revert(&handle).expect("revert hook");
        let _ = unsafe { VirtualFreeEx(handle.raw(), fn_page, 0, MEM_RELEASE) };
    }
}

//! Array of Bytes (AOB) pattern scanning and code patching engine.
//!
//! Provides signature scanning with wildcards (e.g. `48 8B 05 ?? ?? ?? ?? 89 44 24`)
//! to locate stable code anchors across game versions and runtime relocations.

use thiserror::Error;

use crate::process::{OwnedHandle, ProcessError};
use crate::{Address, ModuleInfo};

#[derive(Debug, Error)]
pub enum PatternError {
    #[error("无效的特征码十六进制格式: {0}")]
    InvalidHexToken(String),
    #[error("特征码不能为空")]
    EmptyPattern,
    #[error("内存保护属性修改失败: 错误码 {0}")]
    VirtualProtectFailed(u32),
}

/// A single byte condition in an AOB pattern.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PatternByte {
    Exact(u8),
    Wildcard,
}

/// A compiled byte signature used for memory scanning.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pattern {
    bytes: Vec<PatternByte>,
}

impl Pattern {
    /// Parses a pattern string containing hex pairs and wildcards (e.g. "48 89 5C 24 ?? 57 ? 83").
    pub fn parse(pattern_str: &str) -> Result<Self, PatternError> {
        let tokens = pattern_str.split_whitespace();
        let mut bytes = Vec::new();

        for token in tokens {
            let t = token.trim();
            if t.is_empty() {
                continue;
            }
            if t == "?" || t == "??" {
                bytes.push(PatternByte::Wildcard);
            } else {
                let byte = u8::from_str_radix(t, 16)
                    .map_err(|_| PatternError::InvalidHexToken(t.to_string()))?;
                bytes.push(PatternByte::Exact(byte));
            }
        }

        if bytes.is_empty() {
            return Err(PatternError::EmptyPattern);
        }

        Ok(Self { bytes })
    }

    /// Length of the pattern in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Checks if this pattern matches the given byte slice at the current offset.
    #[inline]
    pub fn matches(&self, slice: &[u8]) -> bool {
        if slice.len() < self.bytes.len() {
            return false;
        }

        for (pattern_byte, &actual) in self.bytes.iter().zip(slice.iter()) {
            match pattern_byte {
                PatternByte::Exact(expected) => {
                    if *expected != actual {
                        return false;
                    }
                }
                PatternByte::Wildcard => {}
            }
        }

        true
    }
}

/// Scans a contiguous byte slice for all occurrences matching the given pattern.
///
/// 使用首个精确字节作为锚点快速跳过不匹配位置，降低大模块（如百兆级 GameAssembly.dll）的扫描开销。
pub fn scan_slice(haystack: &[u8], base_address: Address, pattern: &Pattern) -> Vec<Address> {
    let pat_len = pattern.len();
    if haystack.len() < pat_len || pat_len == 0 {
        return Vec::new();
    }

    let mut matches = Vec::new();
    let max_idx = haystack.len() - pat_len;

    // 选取首个非通配符字节作为快速跳转锚点
    let anchor = pattern
        .bytes
        .iter()
        .enumerate()
        .find_map(|(idx, b)| match b {
            PatternByte::Exact(val) => Some((idx, *val)),
            PatternByte::Wildcard => None,
        });

    let Some((anchor_offset, anchor_byte)) = anchor else {
        for i in 0..=max_idx {
            matches.push(base_address + i as u64);
        }
        return matches;
    };

    let mut i = 0usize;
    while i <= max_idx {
        let search_slice = &haystack[i + anchor_offset..=max_idx + anchor_offset];
        let Some(rel) = search_slice.iter().position(|&b| b == anchor_byte) else {
            break;
        };
        let cand_idx = i + rel;
        if pattern.matches(&haystack[cand_idx..]) {
            matches.push(base_address + cand_idx as u64);
        }
        i = cand_idx + 1;
    }

    matches
}

/// Scans all committed readable segments of a loaded module image, skipping unmapped/protected holes
/// while preserving overlap across 32 MiB internal read boundaries so patterns spanning chunks are not missed.
pub fn scan_module(
    handle: &OwnedHandle,
    module: &ModuleInfo,
    pattern: &Pattern,
) -> Result<Vec<Address>, ProcessError> {
    let segments =
        handle.read_readable_ranges_coalesced(module.base_address, module.size as usize)?;
    let mut matches = Vec::new();
    let overlap = pattern.len().saturating_sub(1);
    let mut prev_tail: Option<(u64, Vec<u8>)> = None;

    for (seg_addr, data) in segments {
        if overlap > 0
            && let Some((prev_end, tail)) = prev_tail.take()
            && prev_end == seg_addr
            && !tail.is_empty()
            && !data.is_empty()
        {
            let head_len = overlap.min(data.len());
            let mut bridge = Vec::with_capacity(tail.len() + head_len);
            bridge.extend_from_slice(&tail);
            bridge.extend_from_slice(&data[..head_len]);
            let bridge_base = prev_end - tail.len() as u64;
            matches.extend(scan_slice(&bridge, bridge_base, pattern));
        }

        matches.extend(scan_slice(&data, seg_addr, pattern));

        if overlap > 0 && !data.is_empty() {
            let take_len = overlap.min(data.len());
            let seg_end = seg_addr.saturating_add(data.len() as u64);
            prev_tail = Some((seg_end, data[data.len() - take_len..].to_vec()));
        } else {
            prev_tail = None;
        }
    }
    matches.sort_unstable();
    matches.dedup();
    Ok(matches)
}

/// A reversible code patch instruction (e.g. NOP out a subtraction opcode).
#[derive(Clone, Debug, PartialEq)]
pub struct CodePatch {
    pub address: Address,
    pub original_bytes: Vec<u8>,
    pub patched_bytes: Vec<u8>,
    pub is_applied: bool,
}

impl CodePatch {
    /// Creates a new NOP patch of the given length.
    pub fn new_nop(address: Address, original_bytes: Vec<u8>) -> Self {
        let length = original_bytes.len();
        Self {
            address,
            original_bytes,
            patched_bytes: vec![0x90; length], // 0x90 is x86/x64 NOP
            is_applied: false,
        }
    }

    /// Applies the patch with memory protection override.
    pub fn apply(&mut self, handle: &OwnedHandle) -> Result<(), ProcessError> {
        self.write_protected(handle, &self.patched_bytes)?;
        self.is_applied = true;
        Ok(())
    }

    /// Reverts the patch back to original code.
    pub fn revert(&mut self, handle: &OwnedHandle) -> Result<(), ProcessError> {
        self.write_protected(handle, &self.original_bytes)?;
        self.is_applied = false;
        Ok(())
    }

    fn write_protected(&self, handle: &OwnedHandle, data: &[u8]) -> Result<(), ProcessError> {
        crate::detour::DetourPatcher::apply_patch_safe(handle, handle.pid(), self.address, data)
            .map_err(|err| match err {
                crate::detour::PatchError::MemoryWriteFailed(p) => p,
                crate::detour::PatchError::VirtualProtectFailed(code) => ProcessError::Windows {
                    operation: "VirtualProtectEx(CodePatch)",
                    code,
                },
                crate::detour::PatchError::UnsupportedTargetArchitecture => {
                    ProcessError::UnsupportedArchitecture(crate::Architecture::Unknown)
                }
                other => ProcessError::PatchFailed(other.to_string()),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pattern_parse_and_wildcard_matching() {
        let pattern = Pattern::parse("48 89 5C 24 ?? 57 ? 83 EC 20").expect("should parse");
        assert_eq!(pattern.len(), 10);

        let data = [
            0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x90,
        ];
        assert!(pattern.matches(&data));

        let mismatch = [0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xAA, 0x20];
        assert!(!pattern.matches(&mismatch));
    }

    #[test]
    fn scan_slice_finds_all_occurrences() {
        let pattern = Pattern::parse("E8 ?? ?? ?? ?? 85 C0").expect("should parse");
        let buffer = vec![
            0x90, 0x90, 0xE8, 0x12, 0x34, 0x56, 0x78, 0x85, 0xC0, 0x90, 0xE8, 0xAA, 0xBB, 0xCC,
            0xDD, 0x85, 0xC0, 0xC3,
        ];

        let matches = scan_slice(&buffer, 0x140000000, &pattern);
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0], 0x140000000 + 2);
        assert_eq!(matches[1], 0x140000000 + 10);
    }

    #[test]
    fn nop_patch_creation() {
        let original = vec![0x29, 0x47, 0x18]; // sub [rdi+18], eax
        let patch = CodePatch::new_nop(0x140010000, original);
        assert_eq!(patch.patched_bytes, vec![0x90, 0x90, 0x90]);
        assert_eq!(patch.original_bytes, vec![0x29, 0x47, 0x18]);
        assert!(!patch.is_applied);
    }
}

//! Multi-level pointer scanning engine.
//!
//! Searches for stable pointer paths (Module + RVA + Offsets) leading to a dynamic target address.
//! Designed with bounded search depth, offset limits, modular root filtering,
//! cancellation tokens, and progress reporting.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::{Address, CoreError, ModuleInfo, PointerPath, TargetPointerWidth};

pub const POINTER_SESSION_SCHEMA_VERSION: u32 = 1;

/// 可持久化的多会话指针扫描结果集（`.utp` 文件），用于游戏重启后跨会话交叉过滤，
/// 从大量瞬态候选链中筛选出真正跨重启稳定的模块根指针链。
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct PointerScanSession {
    pub schema_version: u32,
    pub target_process_name: String,
    pub pointer_width: TargetPointerWidth,
    pub scan_rounds: u32,
    pub last_target_address: Address,
    pub max_depth: usize,
    pub max_offset: u32,
    pub paths: Vec<PointerPath>,
}

impl PointerScanSession {
    pub fn new(
        target_process_name: impl Into<String>,
        pointer_width: TargetPointerWidth,
        target_address: Address,
        max_depth: usize,
        max_offset: u32,
        paths: Vec<PointerPath>,
    ) -> Self {
        Self {
            schema_version: POINTER_SESSION_SCHEMA_VERSION,
            target_process_name: target_process_name.into(),
            pointer_width,
            scan_rounds: 1,
            last_target_address: target_address,
            max_depth,
            max_offset,
            paths,
        }
    }

    pub fn save_to_file(&self, path: impl AsRef<Path>) -> Result<(), CoreError> {
        let path_ref = path.as_ref();
        if let Some(parent) = path_ref.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| CoreError::Backend(format!("创建指针会话目录失败: {e}")))?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| CoreError::Backend(format!("序列化指针扫描会话失败: {e}")))?;
        std::fs::write(path_ref, json)
            .map_err(|e| CoreError::Backend(format!("写入指针扫描会话文件失败: {e}")))
    }

    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let json = std::fs::read_to_string(path)
            .map_err(|e| CoreError::Backend(format!("读取指针扫描会话文件失败: {e}")))?;
        let session: Self = serde_json::from_str(&json)
            .map_err(|e| CoreError::Backend(format!("解析指针扫描会话 JSON 失败: {e}")))?;
        if session.schema_version != POINTER_SESSION_SCHEMA_VERSION {
            return Err(CoreError::Backend(format!(
                "不支持的指针会话版本: {} (期望 {})",
                session.schema_version, POINTER_SESSION_SCHEMA_VERSION
            )));
        }
        Ok(session)
    }
}

/// 自动指针扫描资源预算限制
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PointerScanBudget {
    /// 每一层允许探索的最大中间候选目标数（防止广度搜索状态爆炸）
    pub max_candidates_per_level: usize,
    /// 扫描处理的最大内存字节数预算 (默认 4GB)
    pub max_memory_bytes: u64,
    /// 扫描最长允许耗时 (毫秒，默认 60000ms = 60s)
    pub max_duration_ms: u64,
}

impl Default for PointerScanBudget {
    fn default() -> Self {
        Self {
            max_candidates_per_level: 50_000,
            max_memory_bytes: 4 * 1024 * 1024 * 1024,
            max_duration_ms: 60_000,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PointerScanConfig {
    /// Maximum pointer dereference depth (recommended 1..=5, default 3).
    pub max_depth: usize,
    /// Maximum offset distance from pointed base to target address (e.g. 0x1000 = 4096 bytes).
    pub max_offset: u32,
    /// Maximum number of discovered paths before stopping.
    pub max_results: usize,
    /// Only paths rooted in these modules will be accepted (case-insensitive). None means all modules.
    pub allowed_modules: Option<Vec<String>>,
    /// Alignment step for pointer discovery in memory (e.g. 4 for 32-bit, 8 for 64-bit).
    pub pointer_alignment: usize,
    /// 资源预算限制 (时间、内存与候选节点上限)
    #[serde(default)]
    pub budget: PointerScanBudget,
}

impl Default for PointerScanConfig {
    fn default() -> Self {
        Self {
            max_depth: 3,
            max_offset: 0x1000,
            max_results: 10_000,
            allowed_modules: None,
            pointer_alignment: 8,
            budget: PointerScanBudget::default(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanProgress {
    pub current_depth: usize,
    pub paths_found: usize,
    pub targets_in_depth: usize,
}

/// A scanned memory snapshot region representing committed readable memory.
#[derive(Clone, Debug)]
pub struct MemoryBlock {
    pub base_address: Address,
    pub data: Vec<u8>,
}

pub struct PointerScanner;

impl PointerScanner {
    /// Executes a reverse pointer search from `target_address` using the provided memory blocks.
    pub fn scan<F>(
        target_address: Address,
        modules: &[ModuleInfo],
        pointer_width: TargetPointerWidth,
        memory_blocks: &[MemoryBlock],
        config: &PointerScanConfig,
        cancel_token: Option<&Arc<AtomicBool>>,
        progress_callback: F,
    ) -> Result<Vec<PointerPath>, CoreError>
    where
        F: FnMut(&ScanProgress),
    {
        Self::scan_with_valid_ranges(
            target_address,
            modules,
            pointer_width,
            memory_blocks,
            None,
            config,
            cancel_token,
            progress_callback,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_with_valid_ranges<F>(
        target_address: Address,
        modules: &[ModuleInfo],
        pointer_width: TargetPointerWidth,
        memory_blocks: &[MemoryBlock],
        valid_ranges: Option<&[(Address, Address)]>,
        config: &PointerScanConfig,
        cancel_token: Option<&Arc<AtomicBool>>,
        mut progress_callback: F,
    ) -> Result<Vec<PointerPath>, CoreError>
    where
        F: FnMut(&ScanProgress),
    {
        if target_address == 0 || !pointer_width.is_valid_address(target_address) {
            return Err(CoreError::InvalidAddress(target_address));
        }

        let start_time = std::time::Instant::now();

        // 检查内存块总预算上限
        let total_bytes: u64 = memory_blocks.iter().map(|b| b.data.len() as u64).sum();
        if total_bytes > config.budget.max_memory_bytes {
            return Ok(Vec::new());
        }

        let mut discovered_paths = Vec::new();
        let step = if config.pointer_alignment > 0 {
            config.pointer_alignment
        } else {
            pointer_width.byte_width()
        };
        let ptr_size = pointer_width.byte_width();

        // 预先构建按指针值排序的全局倒排索引 (pointed_value, slot_address)，
        // 剔除 < 0x10000 的非指针小整数，并在实机模式下仅保留指向真实已提交可读区间的指针，大幅降低噪声与排序开销。
        let mut pointer_index: Vec<(Address, Address)> = Vec::new();
        for block in memory_blocks {
            if block.data.len() < ptr_size {
                continue;
            }
            let mut offset_idx = 0usize;
            while offset_idx + ptr_size <= block.data.len() {
                let ptr_val = match pointer_width {
                    TargetPointerWidth::Bits32 => u32::from_le_bytes(
                        block.data[offset_idx..offset_idx + 4].try_into().unwrap(),
                    ) as u64,
                    TargetPointerWidth::Bits64 => u64::from_le_bytes(
                        block.data[offset_idx..offset_idx + 8].try_into().unwrap(),
                    ),
                };
                let ptr_plausible = ptr_val >= 0x10000
                    && pointer_width.is_valid_address(ptr_val)
                    && valid_ranges.is_none_or(|ranges| addr_in_ranges(ptr_val, ranges));
                if ptr_plausible {
                    pointer_index.push((ptr_val, block.base_address + offset_idx as u64));
                }
                offset_idx += step;
            }
        }
        pointer_index.sort_unstable();

        // Depth 0: Direct static module address check (RVA with zero offsets)
        if let Some(mod_info) = find_module(target_address, modules)
            && is_module_allowed(&mod_info.name, config.allowed_modules.as_ref())
        {
            let base_rva = target_address - mod_info.base_address;
            discovered_paths.push(PointerPath::new(
                mod_info.name.clone(),
                base_rva,
                Vec::new(),
            ));
        }

        // Intermediate search state: (target_node_address, partial_offsets_to_original_target)
        let mut current_level_targets: Vec<(Address, Vec<i64>)> =
            vec![(target_address, Vec::new())];

        for depth in 1..=config.max_depth {
            if cancel_token.is_some_and(|token| token.load(Ordering::Relaxed)) {
                break;
            }

            if start_time.elapsed().as_millis() as u64 >= config.budget.max_duration_ms {
                break;
            }

            if discovered_paths.len() >= config.max_results || current_level_targets.is_empty() {
                break;
            }

            progress_callback(&ScanProgress {
                current_depth: depth,
                paths_found: discovered_paths.len(),
                targets_in_depth: current_level_targets.len(),
            });

            let mut next_level_targets = Vec::new();
            let mut seen_slots = std::collections::HashSet::new();

            for (target_idx, (curr_target, trailing_offsets)) in
                current_level_targets.iter().enumerate()
            {
                if target_idx & 0xFF == 0
                    && (cancel_token.is_some_and(|t| t.load(Ordering::Relaxed))
                        || start_time.elapsed().as_millis() as u64 >= config.budget.max_duration_ms)
                {
                    break;
                }
                if discovered_paths.len() >= config.max_results {
                    break;
                }

                let min_ptr = curr_target.saturating_sub(u64::from(config.max_offset));
                let start_pos = pointer_index.partition_point(|&(p, _)| p < min_ptr);

                for &(ptr_val, slot_addr) in &pointer_index[start_pos..] {
                    if ptr_val > *curr_target {
                        break;
                    }

                    let delta_offset = (*curr_target - ptr_val) as i64;
                    let mut full_offsets = Vec::with_capacity(1 + trailing_offsets.len());
                    full_offsets.push(delta_offset);
                    full_offsets.extend_from_slice(trailing_offsets);

                    if let Some(mod_info) = find_module(slot_addr, modules) {
                        if is_module_allowed(&mod_info.name, config.allowed_modules.as_ref()) {
                            let base_rva = slot_addr - mod_info.base_address;
                            let path =
                                PointerPath::new(mod_info.name.clone(), base_rva, full_offsets);
                            discovered_paths.push(path);
                            if discovered_paths.len() >= config.max_results {
                                break;
                            }
                        }
                    } else if depth < config.max_depth
                        && next_level_targets.len() < config.budget.max_candidates_per_level
                        && seen_slots.insert(slot_addr)
                    {
                        next_level_targets.push((slot_addr, full_offsets));
                    }
                }
            }

            current_level_targets = next_level_targets;
        }

        // 按路径深度与偏移总和优先排序，更浅更紧凑的候选链置顶
        discovered_paths.sort_by_key(|p| {
            let offset_sum: u64 = p.offsets.iter().map(|o| o.unsigned_abs()).sum();
            (p.offsets.len(), offset_sum, p.base_rva)
        });

        Ok(discovered_paths)
    }

    /// Re-evaluates a set of previously discovered pointer paths against current memory to filter out invalid paths.
    pub fn filter_paths<F>(
        paths: &[PointerPath],
        expected_target: Address,
        modules: &[ModuleInfo],
        pointer_width: TargetPointerWidth,
        mut read_pointer: F,
    ) -> Vec<PointerPath>
    where
        F: FnMut(Address, TargetPointerWidth) -> Result<Address, CoreError>,
    {
        paths
            .iter()
            .filter(
                |path| match path.resolve(modules, pointer_width, &mut read_pointer) {
                    Ok(resolved_addr) => resolved_addr == expected_target,
                    Err(_) => false,
                },
            )
            .cloned()
            .collect()
    }

    /// Executes a live pointer search against a real running Windows process.
    ///
    /// 优先快照模块数据段与距离 `target_address` 最近的堆区，并用真实已提交可读区间过滤指针索引。
    pub fn scan_live<F>(
        pid: crate::ProcessId,
        target_address: Address,
        modules: &[ModuleInfo],
        pointer_width: TargetPointerWidth,
        config: &PointerScanConfig,
        cancel_token: Option<&Arc<AtomicBool>>,
        progress_callback: F,
    ) -> Result<Vec<PointerPath>, CoreError>
    where
        F: FnMut(&ScanProgress),
    {
        let handle = crate::process::OwnedHandle::open_memory(pid, false)
            .map_err(|e| CoreError::ProcessAttachmentFailed(e.to_string()))?;
        let regions = handle
            .enumerate_memory_regions()
            .map_err(|e| CoreError::MemoryReadFailed(format!("枚举进程内存区域失败: {e}")))?;

        let mut valid_ranges: Vec<(Address, Address)> = regions
            .iter()
            .filter(|r| r.readable && r.region_size > 0)
            .map(|r| (r.base_address, r.base_address.saturating_add(r.region_size)))
            .collect();
        valid_ranges.sort_unstable_by_key(|&(start, _)| start);

        // 按优先级收集快照区域：模块可写数据段优先，其次按与 target_address 的距离由近到远排序的私有堆区
        let max_snap_bytes = (config.budget.max_memory_bytes as usize).min(512 * 1024 * 1024);
        let mut prioritized: Vec<(u8, u64, &crate::process::MemoryRegionSummary)> = Vec::new();
        for reg in &regions {
            if !reg.readable || reg.region_size == 0 {
                continue;
            }
            let is_mod = modules.iter().any(|m| {
                let mod_end = m.base_address.saturating_add(m.size);
                let reg_end = reg.base_address.saturating_add(reg.region_size);
                reg.base_address < mod_end && reg_end > m.base_address
            });
            let is_heap = reg.writable && reg.region_type == 0x20000;
            if is_mod {
                // 模块可写段（.data/.bss）最先纳入，其次只读段
                let prio = if reg.writable { 0 } else { 2 };
                prioritized.push((prio, 0, reg));
            } else if is_heap {
                let reg_end = reg.base_address.saturating_add(reg.region_size);
                let dist = if target_address >= reg.base_address && target_address < reg_end {
                    0
                } else if target_address < reg.base_address {
                    reg.base_address - target_address
                } else {
                    target_address - reg_end
                };
                prioritized.push((1, dist, reg));
            }
        }
        prioritized.sort_unstable_by_key(|&(prio, dist, _)| (prio, dist));

        const CHUNK_BYTES: usize = 8 * 1024 * 1024;
        let mut blocks = Vec::new();
        let mut total_bytes = 0usize;
        for (_, _, region) in prioritized {
            if total_bytes >= max_snap_bytes
                || cancel_token.is_some_and(|t| t.load(Ordering::Relaxed))
            {
                break;
            }
            let mut offset = 0u64;
            while offset < region.region_size && total_bytes < max_snap_bytes {
                let remaining_budget = max_snap_bytes - total_bytes;
                let remaining_region = (region.region_size - offset) as usize;
                let chunk_len = remaining_region.min(CHUNK_BYTES).min(remaining_budget);
                if chunk_len == 0 {
                    break;
                }
                let addr = region.base_address.saturating_add(offset);
                if let Ok(data) = handle.read_memory(addr, chunk_len) {
                    total_bytes += data.len();
                    blocks.push(MemoryBlock {
                        base_address: addr,
                        data,
                    });
                }
                offset += chunk_len as u64;
            }
        }

        Self::scan_with_valid_ranges(
            target_address,
            modules,
            pointer_width,
            &blocks,
            Some(&valid_ranges),
            config,
            cancel_token,
            progress_callback,
        )
    }

    /// 跨会话/重启后实机指针链交叉过滤：在新进程中逐条重演候选 `PointerPath`，
    /// 对重复访问的中间指针槽位做内存缓存，仅保留解析结果仍精确指向 `expected_target` 的路径。
    pub fn rescan_live(
        pid: crate::ProcessId,
        expected_target: Address,
        modules: &[ModuleInfo],
        pointer_width: TargetPointerWidth,
        paths: &[PointerPath],
        cancel_token: Option<&Arc<AtomicBool>>,
    ) -> Result<Vec<PointerPath>, CoreError> {
        if expected_target == 0 || !pointer_width.is_valid_address(expected_target) {
            return Err(CoreError::InvalidAddress(expected_target));
        }
        let handle = crate::process::OwnedHandle::open_memory(pid, false)
            .map_err(|e| CoreError::ProcessAttachmentFailed(e.to_string()))?;

        let mut ptr_cache: HashMap<Address, Option<Address>> = HashMap::new();
        let mut survived = Vec::new();

        for (idx, path) in paths.iter().enumerate() {
            if idx & 0xFF == 0 && cancel_token.is_some_and(|t| t.load(Ordering::Relaxed)) {
                break;
            }
            let mut read_cached = |addr: Address,
                                   pw: TargetPointerWidth|
             -> Result<Address, CoreError> {
                if let Some(cached) = ptr_cache.get(&addr) {
                    return cached.ok_or(CoreError::MemoryReadFailed("cached read failure".into()));
                }
                match handle.read_pointer(addr, pw) {
                    Ok(val) => {
                        ptr_cache.insert(addr, Some(val));
                        Ok(val)
                    }
                    Err(e) => {
                        ptr_cache.insert(addr, None);
                        Err(CoreError::MemoryReadFailed(e.to_string()))
                    }
                }
            };

            if let Ok(resolved) = path.resolve(modules, pointer_width, &mut read_cached)
                && resolved == expected_target
            {
                survived.push(path.clone());
            }
        }

        survived.sort_by_key(|p| {
            let offset_sum: u64 = p.offsets.iter().map(|o| o.unsigned_abs()).sum();
            (p.offsets.len(), offset_sum, p.base_rva)
        });
        survived.dedup();
        Ok(survived)
    }
}

fn addr_in_ranges(addr: Address, ranges: &[(Address, Address)]) -> bool {
    let idx = ranges.partition_point(|&(start, _)| start <= addr);
    idx > 0 && addr < ranges[idx - 1].1
}

fn find_module(addr: Address, modules: &[ModuleInfo]) -> Option<&ModuleInfo> {
    modules
        .iter()
        .find(|m| addr >= m.base_address && addr < (m.base_address.saturating_add(m.size)))
}

fn is_module_allowed(module_name: &str, allowed: Option<&Vec<String>>) -> bool {
    let Some(allowed_list) = allowed else {
        return true;
    };
    allowed_list
        .iter()
        .any(|allowed_name| allowed_name.eq_ignore_ascii_case(module_name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_level_pointer_scan() {
        let modules = vec![ModuleInfo {
            name: "Game.exe".into(),
            base_address: 0x140000000,
            size: 0x10000,
        }];

        // In Game.exe + 0x200, there is a pointer pointing to 0x20000000.
        // Target address is 0x20000050 (offset = 0x50).
        let mut module_data = vec![0_u8; 0x1000];
        let ptr_val = 0x20000000_u64;
        module_data[0x200..0x208].copy_from_slice(&ptr_val.to_le_bytes());

        let blocks = vec![MemoryBlock {
            base_address: 0x140000000,
            data: module_data,
        }];

        let config = PointerScanConfig {
            max_depth: 2,
            max_offset: 0x100,
            max_results: 10,
            allowed_modules: None,
            pointer_alignment: 8,
            budget: Default::default(),
        };

        let paths = PointerScanner::scan(
            0x20000050,
            &modules,
            TargetPointerWidth::Bits64,
            &blocks,
            &config,
            None,
            |_| {},
        )
        .unwrap();

        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].module_name, "Game.exe");
        assert_eq!(paths[0].base_rva, 0x200);
        assert_eq!(paths[0].offsets, vec![0x50]);

        // 验证重新过滤验证
        let mock_read = |addr: Address, _width: TargetPointerWidth| -> Result<Address, CoreError> {
            if addr == 0x140000200 {
                Ok(0x20000000)
            } else {
                Err(CoreError::NullPointer)
            }
        };

        let verified = PointerScanner::filter_paths(
            &paths,
            0x20000050,
            &modules,
            TargetPointerWidth::Bits64,
            mock_read,
        );
        assert_eq!(verified.len(), 1);
    }

    #[test]
    fn two_level_pointer_scan_and_cancellation() {
        let modules = vec![ModuleInfo {
            name: "GameAssembly.dll".into(),
            base_address: 0x180000000,
            size: 0x10000,
        }];

        // 模块数据：GameAssembly.dll + 0x100 存放指针指向堆节点 0x30000000
        let mut mod_data = vec![0_u8; 0x1000];
        mod_data[0x100..0x108].copy_from_slice(&0x30000000_u64.to_le_bytes());

        // 堆数据：位于 0x30000020 处存放指针指向 0x40000000
        let mut heap_data = vec![0_u8; 0x100];
        heap_data[0x20..0x28].copy_from_slice(&0x40000000_u64.to_le_bytes());

        let blocks = vec![
            MemoryBlock {
                base_address: 0x180000000,
                data: mod_data,
            },
            MemoryBlock {
                base_address: 0x30000000,
                data: heap_data,
            },
        ];

        // 目标地址 0x40000010 (offset = 0x10)
        let config = PointerScanConfig {
            max_depth: 3,
            max_offset: 0x100,
            max_results: 10,
            allowed_modules: None,
            pointer_alignment: 8,
            budget: Default::default(),
        };

        let paths = PointerScanner::scan(
            0x40000010,
            &modules,
            TargetPointerWidth::Bits64,
            &blocks,
            &config,
            None,
            |_| {},
        )
        .unwrap();

        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].module_name, "GameAssembly.dll");
        assert_eq!(paths[0].base_rva, 0x100);
        assert_eq!(paths[0].offsets, vec![0x20, 0x10]);

        // 测试取消令牌
        let cancel = Arc::new(AtomicBool::new(true));
        let cancelled_paths = PointerScanner::scan(
            0x40000010,
            &modules,
            TargetPointerWidth::Bits64,
            &blocks,
            &config,
            Some(&cancel),
            |_| {},
        )
        .unwrap();
        assert!(cancelled_paths.is_empty());
    }

    #[test]
    fn pointer_scan_session_round_trip_and_version_guard() {
        let mut temp = std::env::temp_dir();
        temp.push(format!("ut_ptr_session_test_{}.utp", std::process::id()));

        let session = PointerScanSession::new(
            "helper-target.exe",
            TargetPointerWidth::Bits64,
            0x1400_1234,
            3,
            0x1000,
            vec![
                PointerPath::new("helper-target.exe", 0x5000, vec![0x1C]),
                PointerPath::new("helper-target.exe", 0x6000, vec![0x10, 0x28]),
            ],
        );
        session.save_to_file(&temp).expect("save .utp");
        let loaded = PointerScanSession::load_from_file(&temp).expect("load .utp");
        assert_eq!(loaded, session);

        // 破坏 schema_version 必须被 fail-closed 拦截
        let mut bad = loaded;
        bad.schema_version = 999;
        bad.save_to_file(&temp).expect("save bad version");
        assert!(PointerScanSession::load_from_file(&temp).is_err());

        let _ = std::fs::remove_file(&temp);
    }
}

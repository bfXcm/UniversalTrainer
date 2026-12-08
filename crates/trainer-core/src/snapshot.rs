//! 面向大内存进程的全量内存块快照存储（混合 RAM + 磁盘临时文件溢出）与浮点显示容差辅助。
//!
//! 解决传统内存扫描器将数千万候选直接展开为 `(Address, Value)` 导致 OOM，
//! 或因设置过小上限（如 32K / 2M）而截断跳过目标进程绝大部分堆内存的问题。

use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::process::{MemoryRegionSummary, OwnedHandle, ProcessError};

/// 单次全量内存快照驻留 RAM 的最大字节数（256 MiB），超出后自动溢出至临时文件顺序读写。
pub const DEFAULT_RAM_SNAPSHOT_BUDGET: usize = 256 * 1024 * 1024;
/// 读取目标进程内存的分块尺寸（4 MiB，减少 ReadProcessMemory 系统调用次数）。
pub const SNAPSHOT_READ_CHUNK_BYTES: usize = 4 * 1024 * 1024;

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug)]
struct RamChunk {
    base_address: u64,
    data: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
struct DiskChunkMeta {
    base_address: u64,
    file_offset: u64,
    len: usize,
}

/// 目标进程可写内存块的原始字节快照（支持 RAM 与磁盘溢出透明切换，Drop 时自动清理临时文件）。
#[derive(Debug)]
pub struct RawMemorySnapshot {
    ram_chunks: Vec<RamChunk>,
    disk_chunks: Vec<DiskChunkMeta>,
    disk_path: Option<PathBuf>,
    total_bytes: u64,
}

impl RawMemorySnapshot {
    /// 捕获指定内存区域列表的原始字节快照。
    ///
    /// - 内存总量不超过 `ram_budget_bytes` 时驻留内存；
    /// - 超出部分顺序写入系统临时目录中的独立临时文件，避免大游戏（4~16 GiB）扫描时 OOM。
    pub fn capture(
        handle: &OwnedHandle,
        regions: &[MemoryRegionSummary],
        ram_budget_bytes: usize,
        cancel_flag: Option<&AtomicBool>,
        progress_scanned: Option<&AtomicU64>,
    ) -> Result<Self, ProcessError> {
        let mut ram_chunks = Vec::new();
        let mut disk_chunks = Vec::new();
        let mut disk_path: Option<PathBuf> = None;
        let mut disk_writer: Option<BufWriter<File>> = None;
        let mut disk_offset: u64 = 0;
        let mut ram_used: usize = 0;
        let mut total_bytes: u64 = 0;

        for region in regions {
            if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
                break;
            }
            if !region.readable || region.region_size == 0 {
                continue;
            }

            let mut offset = 0_u64;
            while offset < region.region_size {
                if cancel_flag.is_some_and(|c| c.load(Ordering::Acquire)) {
                    break;
                }
                let remaining = (region.region_size - offset) as usize;
                let to_read = remaining.min(SNAPSHOT_READ_CHUNK_BYTES);
                let addr = region.base_address.saturating_add(offset);

                match handle.read_memory(addr, to_read) {
                    Ok(buf) if !buf.is_empty() => {
                        let len = buf.len();
                        total_bytes = total_bytes.saturating_add(len as u64);
                        if let Some(counter) = progress_scanned {
                            counter.fetch_add(len as u64, Ordering::Relaxed);
                        }

                        if ram_used.saturating_add(len) <= ram_budget_bytes && disk_writer.is_none()
                        {
                            ram_used += len;
                            ram_chunks.push(RamChunk {
                                base_address: addr,
                                data: buf,
                            });
                        } else {
                            if disk_writer.is_none() {
                                let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
                                let path = std::env::temp_dir().join(format!(
                                    "ut_memsnap_{}_{}.tmp",
                                    std::process::id(),
                                    seq
                                ));
                                let file = OpenOptions::new()
                                    .create(true)
                                    .truncate(true)
                                    .read(true)
                                    .write(true)
                                    .open(&path)
                                    .map_err(|_| ProcessError::Windows {
                                        operation: "CreateSnapshotTempFile",
                                        code: 0,
                                    })?;
                                disk_path = Some(path);
                                disk_writer = Some(BufWriter::with_capacity(1024 * 1024, file));
                            }

                            if let Some(writer) = disk_writer.as_mut() {
                                writer.write_all(&buf).map_err(|_| ProcessError::Windows {
                                    operation: "WriteSnapshotTempFile",
                                    code: 0,
                                })?;
                                disk_chunks.push(DiskChunkMeta {
                                    base_address: addr,
                                    file_offset: disk_offset,
                                    len,
                                });
                                disk_offset = disk_offset.saturating_add(len as u64);
                            }
                        }
                    }
                    _ => {
                        // 单块因页面属性变化或瞬时释放读取失败时跳过本块，不中断整段区域其余有效页
                    }
                }

                offset = offset.saturating_add(to_read as u64);
            }
        }

        if let Some(mut writer) = disk_writer {
            let _ = writer.flush();
        }

        Ok(Self {
            ram_chunks,
            disk_chunks,
            disk_path,
            total_bytes,
        })
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub fn chunk_count(&self) -> usize {
        self.ram_chunks.len() + self.disk_chunks.len()
    }

    pub fn is_disk_backed(&self) -> bool {
        !self.disk_chunks.is_empty()
    }

    /// 顺序遍历所有快照块（先 RAM 块，后磁盘流式块）。回调返回 `false` 可提前中止。
    pub fn for_each_chunk<F>(&self, mut visitor: F) -> Result<(), ProcessError>
    where
        F: FnMut(u64, &[u8]) -> bool,
    {
        for chunk in &self.ram_chunks {
            if !visitor(chunk.base_address, &chunk.data) {
                return Ok(());
            }
        }

        if !self.disk_chunks.is_empty()
            && let Some(path) = &self.disk_path
        {
            let file = File::open(path).map_err(|_| ProcessError::Windows {
                operation: "OpenSnapshotTempFile",
                code: 0,
            })?;
            let mut reader = BufReader::with_capacity(1024 * 1024, file);
            let mut buf = Vec::new();
            for meta in &self.disk_chunks {
                if buf.len() != meta.len {
                    buf.resize(meta.len, 0);
                }
                reader
                    .seek(SeekFrom::Start(meta.file_offset))
                    .map_err(|_| ProcessError::Windows {
                        operation: "SeekSnapshotTempFile",
                        code: 0,
                    })?;
                reader
                    .read_exact(&mut buf)
                    .map_err(|_| ProcessError::Windows {
                        operation: "ReadSnapshotTempFile",
                        code: 0,
                    })?;
                if !visitor(meta.base_address, &buf) {
                    return Ok(());
                }
            }
        }

        Ok(())
    }
}

impl Drop for RawMemorySnapshot {
    fn drop(&mut self) {
        if let Some(path) = self.disk_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// 按 Cheat Engine 的默认取整/截断显示规则，根据用户输入文本精度推导浮点匹配区间 `[min, max]`。
///
/// 实际游戏中 HUD 显示 `100`，内存浮点常为 `99.6`（四舍五入显示）或 `100.7`（向下取整显示）。
/// - 无小数点（如 `"100"`）：非负数匹配 `[v - 0.5, v + 1.0)`，负数匹配 `(v - 1.0, v + 0.5]`；
/// - 有 `d` 位小数（如 `"87.5"` -> `d=1`）：匹配 `[v - 0.5 * 10^-d, v + 0.5 * 10^-d]`（下限容差 `1e-4`）。
pub fn float_display_range(raw_str: &str) -> Option<(f64, f64)> {
    let trimmed = raw_str.trim();
    let val: f64 = trimmed.parse().ok()?;
    if !val.is_finite() {
        return None;
    }

    // 科学计数法（含 e/E）按高精度容差处理
    if trimmed.contains(['e', 'E']) {
        let eps = (val.abs() * 1e-4).max(1e-4);
        return Some((val - eps, val + eps));
    }

    if let Some((_, frac)) = trimmed.split_once('.') {
        let decimals = frac.bytes().take_while(|b| b.is_ascii_digit()).count();
        if decimals == 0 {
            return Some(integer_like_float_range(val));
        }
        let half_ulp = (0.5 * 10_f64.powi(-(decimals as i32))).max(1e-4);
        Some((val - half_ulp, val + half_ulp))
    } else {
        Some(integer_like_float_range(val))
    }
}

/// 针对直接传入 `f64`（如向导模式精确输入）推导浮点显示匹配区间。
pub fn float_display_range_from_f64(val: f64) -> Option<(f64, f64)> {
    if !val.is_finite() {
        return None;
    }
    if val.fract().abs() < 1e-6 {
        Some(integer_like_float_range(val.round()))
    } else {
        // 含小数时按 0.05 容差覆盖 1 位小数显示四舍五入
        Some((val - 0.05, val + 0.05))
    }
}

#[inline]
fn integer_like_float_range(val: f64) -> (f64, f64) {
    if val >= 0.0 {
        (val - 0.5, val + 0.9999)
    } else {
        (val - 0.9999, val + 0.5)
    }
}

/// 判断浮点数值是否属于有效非噪点值（拦截 NaN/Inf 以及小整数位模式被误读为次正规浮点如 1e-42）。
#[inline]
pub fn is_non_noise_f32(v: f32) -> bool {
    v.is_finite() && (v == 0.0 || v.abs() >= 1e-4)
}

#[inline]
pub fn is_non_noise_f64(v: f64) -> bool {
    v.is_finite() && (v == 0.0 || v.abs() >= 1e-4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn float_display_range_matches_rounded_and_truncated_hud() {
        let (lo, hi) = float_display_range("100").unwrap();
        assert!(99.6 >= lo && 99.6 <= hi, "rounded 99.6 should match 100");
        assert!(100.0 >= lo && 100.0 <= hi, "exact 100.0 should match 100");
        assert!(
            100.8 >= lo && 100.8 <= hi,
            "truncated 100.8 should match 100"
        );
        assert!(99.4 < lo && 101.0 > hi);

        let (lo1, hi1) = float_display_range("87.5").unwrap();
        assert!(87.48 >= lo1 && 87.48 <= hi1);
        assert!(87.54 >= lo1 && 87.54 <= hi1);
        assert!(87.6 > hi1);

        let (lo2, hi2) = float_display_range("12.34").unwrap();
        assert!(12.344 >= lo2 && 12.344 <= hi2);
        assert!(12.35 > hi2);
    }

    #[test]
    fn raw_memory_snapshot_spills_to_disk_and_cleans_up_on_drop() {
        let pid = std::process::id();
        let handle = OwnedHandle::open_memory(pid, false).expect("open self");
        let regions: Vec<MemoryRegionSummary> = handle
            .enumerate_memory_regions()
            .expect("regions")
            .into_iter()
            .filter(|r| r.readable && r.writable && r.region_type == 0x20000)
            .take(4)
            .collect();
        assert!(!regions.is_empty());

        // 设置极小的 RAM 预算（4 KiB），强制触发磁盘溢出路径并验证读取一致性与 Drop 清理
        let snap = RawMemorySnapshot::capture(&handle, &regions, 4096, None, None)
            .expect("capture snapshot");
        assert!(snap.total_bytes() > 4096);
        assert!(
            snap.is_disk_backed(),
            "must spill to temp file beyond RAM budget"
        );
        let temp_path = snap.disk_path.clone().expect("disk path must exist");
        assert!(temp_path.exists());

        let mut iterated_bytes = 0u64;
        snap.for_each_chunk(|_addr, bytes| {
            iterated_bytes += bytes.len() as u64;
            true
        })
        .expect("iterate chunks");
        assert_eq!(iterated_bytes, snap.total_bytes());

        drop(snap);
        assert!(
            !temp_path.exists(),
            "temp snapshot file must be deleted on Drop"
        );
    }
}

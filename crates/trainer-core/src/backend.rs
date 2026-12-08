//! 内存与扫描后端统一抽象接口 (MemoryBackend)
//!
//! 明确隔离 Native 原生后端（自研内存读写与扫描算法）与
//! CE 后端（受控外部扫描 Worker）的职责边界，保证核心修改逻辑不强制依赖特定后端。

use crate::{Address, CoreError, NextScanFilter, ScanRequest};

/// 内存读写与扫描统一后端特征
pub trait MemoryBackend: Send + Sync {
    /// 读取指定物理地址的内存字节
    fn read_memory(&self, address: Address, size: usize) -> Result<Vec<u8>, CoreError>;

    /// 向指定物理地址写入机器码或数值字节
    fn write_memory(&self, address: Address, data: &[u8]) -> Result<(), CoreError>;

    /// 发起首次内存扫描
    fn first_scan(&self, request: &ScanRequest) -> Result<(), CoreError>;

    /// 发起后续条件收敛扫描
    fn next_scan(&self, filter: NextScanFilter, value: Option<&str>) -> Result<(), CoreError>;

    /// 取消正在执行的扫描任务
    fn cancel_scan(&self) -> Result<(), CoreError>;
}

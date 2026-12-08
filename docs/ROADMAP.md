# UniversalTrainer 研发演变路线图 (Roadmap)

> 规划周期：2026 年度  
> 指导原则：可靠性高于功能扩张，验证闭环高于理论设计，安全边界绝对收敛。

---

## 阶段演进概览

```
[Stage 1: 核心可靠性加固与安全边界确立] (已达成 100%)
                   │
                   ▼
[Stage 2: 引擎深度集成与动态布局探测] (下一阶段，进行中)
                   │
                   ▼
[Stage 3: 真实商业单机游戏实机兼容长跑] (待启动)
                   │
                   ▼
[Stage 4: 发布工程化、代码签名与合规审计] (收尾阶段)
```

---

## Stage 1: 核心可靠性加固与安全边界确立 (已完成)

**阶段目标**：解决架构隐患，建立不可破坏的安全底线与资源防护机制，完成代码库技术审计整改。

- [x] **不可变更约束固化**：
  - [x] 嵌入 MSVC UAC 清单 `/MANIFESTUAC:level='requireAdministrator'`，禁止任何形式的降级运行。
  - [x] 确立纯用户态边界（不引入内核驱动、BYOVD、反作弊对抗）。
  - [x] 确立目标进程指针宽度（32/64位）独立体系。
- [x] **P0 核心可靠性重构**：
  - [x] SpeedHack 移除 `DllMain` 线程创建，导出 `SpeedHack_StartIpcServer`，由宿主显式触发远程线程启动。
  - [x] SpeedHack 建立 `ClockDomain`，划分高精度单调时钟、系统运行时间与墙上时钟，保证虚假时间单调性。
  - [x] Detour 引入 `ScopedThreadSuspender` 与 `GetThreadContext` 检查线程 RIP 碰撞冲突，支持回退重试。
  - [x] 指令重定位器输出 `RelocationReport`，放宽 1:1 指令对应假定以支持分支展开（1:N 重定位）。
  - [x] IL2CPP 结构偏移改为 `Il2CppLayoutProfile` 版本化配置，解耦硬编码静态偏移。
- [x] **P1 健壮性与边界防护**：
  - [x] `ValueCodec` 增加 `NaN`、`Infinity`、无符号下溢与数值溢出拦截。
  - [x] `PointerScanner` 增加三维资源预算守卫（候选上限 50k、内存 4GB、超时 60s）。
  - [x] `FreezeController` 增加同一物理地址不同写入冲突检测，以及目标进程存活检测。
  - [x] 抽象统一的 `MemoryBackend` Trait，隔离 Native 与 CE 双后端。
- [x] **工程门禁**：
  - [x] 125 个单元测试与实机集成测试全部通过。
  - [x] `cargo clippy --workspace --all-targets --all-features -- -D warnings` 零警告通过。
  - [x] `cargo fmt --all -- --check` 代码格式化对齐。
  - [x] `NativeBackend` 接入桌面前端，完成基于 `helper-target.exe` 的实时扫描、指针挖掘、差分雷达、伴随探测与坐标雷达闭环。

---

## Stage 2: 引擎深度集成与动态布局探测 (下一阶段)

**阶段目标**：将抽象的数据结构与协议，推进为针对特定主流游戏引擎的动态分析与自动化解析能力。

1. **Unity Mono 引擎支持完善**：
   - 解析目标进程中 `mono.dll` / `mono-2.0-bdwgc.dll` 的标准导出函数（如 `mono_domain_get`、`mono_thread_attach`、`mono_assembly_get_image`）。
   - 实现结构化只读遍历根域与程序集元数据，自动定位类（Class）和静态字段（Static Field）偏移。
2. **IL2CPP 运行时元数据嗅探**：
   - 支持解析 `global-metadata.dat` 或内存中动态解密映射的字符串与类型索引。
   - 依据目标游戏实际 Unity 版本动态选择或微调 `Il2CppLayoutProfile`，消除手动配置依赖。
3. **PointerScanner 真实进程集成**：
   - 将现有反向 BFS 算法直接连接至 `MemoryBackend` 提供的物理内存页快照（`query_memory_regions`），完成百兆级虚拟地址空间的真实基址指针挖掘。
4. **自研 Detour 独立实机测试 (L3 准出)**：
   - 编写专门测试用例，通过自研 `DetourPatcher` 拦截 `helper-target.exe` 内的多参数函数，验证原始调用返回、参数修改与安全卸载闭环。

---

## Stage 3: 真实商业单机游戏实机兼容长跑 (计划中)

**阶段目标**：走出合成测试环境，在真实单机游戏上积累工程稳定性指标与崩溃恢复能力。

1. **三主流引擎单机代表作兼容性验证 (L4 达成)**：
   - **Unity IL2CPP 架构游戏**（如无加密单机 Indie 游戏）：验证基址解析、静态字段修改、变速平滑度。
   - **Unreal Engine 4/5 架构游戏**：验证 `GWorld` / `GNames` 偏移检索与代码段补丁。
   - **传统 C++ 原生引擎游戏**：验证高并发多线程下数值并发冻结的稳定性。
2. **长跑压力与异常恢复**：
   - 连续执行 10 小时以上多项数值锁定，监控冻结控制器内存占用与句柄泄漏情况。
   - 接入 MiniDump 异常捕获机制，当目标进程因外部原因崩溃或注入发生异常时，输出诊断日志而非静默假死。
3. **时钟平滑与音画同步优化**：
   - 评估 DirectSound、XAudio2 在极端时间倍率（如 0.2x 或 5.0x）下的音频缓冲表现，避免因时钟缩放引发爆音或音视频严重撕裂。

---

## Stage 4: 发布工程化、代码签名与合规审计 (收尾阶段)

**阶段目标**：达到对外发布所需的交付物标准与合规审计要求。

1. **构建与签名流水线**：
   - 配置 GitHub Actions / 本地 MSVC 自动化发布脚本，生成 Release 二进制。
   - 验证构建产物的 UAC 清单完整性（使用 `sigcheck` 或 `mt.exe` 校验）。
   - 代码签名证书集成（可选软硬件凭据配置）。
2. **依赖项与合规性审计**：
   - 运行 `cargo-deny` 审查全工作区第三方 crate 的开源许可证（重点检查 GPL/LGPL 传染性风险与 CE IPC 通信边界）。
   - 确保外部依赖项无已知高危 CVE 漏洞。
3. **文档与使用指引**：
   - 编写最终用户操作手册、排错诊断 FAQ。
   - 完善工程表（TrainerTable）编写规范与版本迁移指导文档。

# UniversalTrainer 模块成熟度与工程验证矩阵

> 审计基准日期：2026-12-07  
> 运行环境：Windows 10 / Windows 11 x64, MSVC 工具链, Rust 1.96.0  
> 事实基线：工作区共 133 个自动化单元测试与原生进程集成测试全部通过。  
> 评级准则：杜绝夸大宣传，严格基于实际执行过的测试分级。

---

## 1. 成熟度等级 (L0 - L5) 定义

| 等级 | 名称 | 定义与准出条件 |
|---|---|---|
| **L0** | 概念验证 (PoC) | 存在理论可行性与接口雏形，无完整单元测试，未闭环。 |
| **L1** | 接口定义与基本实现 | 模块定义清晰，提供基本数据结构与方法，具备少量功能验证。 |
| **L2** | 完备单元测试与模拟测试 | 覆盖正常与边界输入，包含错误注入与溢出检查，在内存或 Mock 环境下全部通过。 |
| **L3** | 真实进程集成测试 | 在受控的真实辅助目标进程（如 `helper-target.exe`）中完成端到端读写、注入或拦截验证。 |
| **L4** | 商用游戏实机兼容测试 | 在 3 款以上未加密、无反作弊的真实商用单机游戏中完成多场景长跑验证（累计无崩溃运行 10 小时以上）。 |
| **L5** | 生产级全场景验证 | 跨 Windows 10/11 多版本、多 CPU 微架构长期实跑，具备完善的崩溃转储报告与遥测统计。 |

---

## 2. 核心模块成熟度评估与实测现状

下表列出当前 UniversalTrainer 核心技术模块的实际评级，未达到阶段明确标记为 **NOT VERIFIED**：

| 模块名称 | 源码位置 | 当前达成等级 | L2 测试证据 | L3 集成测试证据 | L4/L5 状态与差距 |
|---|---|:---:|---|---|---|
| **ValueCodec** | `trainer-core/src/codec.rs` | **L2** | 覆盖整数、浮点数、线性变换、XOR 混淆；拦截 NaN/Inf、负数截断、溢出校验。 | 不涉及远程进程通信，纯数据编解码。 | N/A (纯内存计算模块) |
| **NativeBackend / Snapshot** | `trainer-core/src/{native_backend,snapshot}.rs` | **L3** | 覆盖 8 种数值类型（`Int8/UInt8/Int16/UInt16/Int32/Int64/Float32/Float64`）、10 种二次过滤条件、HUD 浮点取整区间、XOR 编解码、`RawMemorySnapshot` 磁盘溢出与自动清理、24 MiB 噪声堆后未知初值收敛与撤销栈。 | 在 `helper-target.exe` 中完成首次精确扫描、`UInt16` 弹药区间/固定差值筛选与分页读取验证。 | **L4 NOT VERIFIED**：未在数 GB 级商业单机游戏上做实机耗时与磁盘 I/O 压测。 |
| **ProcessManager / PauseGuard** | `trainer-core/src/process.rs` | **L3** | 句柄权限请求（含 `open_for_injection`）、可见顶层窗口进程过滤（`enumerate_visible_windows`）、架构筛选、WOW64 判定逻辑。 | 在 `helper-target.exe` 中完成内存读写、模块基址解析、`ProcessPauseGuard` 线程临时挂起与自动恢复、远程线程会话参数注入验证。 | **L4 NOT VERIFIED**：未在受反调试保护的商业游戏上测试。 |
| **PointerPath** | `trainer-core/src/lib.rs` | **L3** | 结构化指针链深度、Bits32 高位截断与边界检查。 | 结合 `NativeBackend`、`table.rs` 与 `PointerScanner` 在本进程及 `helper-target.exe` 验证通过。 | **L4 NOT VERIFIED**：未在大规模 ASLR 与频繁堆重组游戏中测试。 |
| **InstructionRelocator** | `trainer-core/src/detour/relocator.rs` | **L2** | 覆盖线性指令、RIP 相对读写、近/短条件跳转及 `loop` 1:N 扩展重定位；输出 `RelocationReport`。 | 间接地由 `SpeedHackAgent` 注入挂钩以及本进程 JIT Code Cave 单测覆盖执行正确性（仅支持 x64）。 | **L4 NOT VERIFIED**：未独立在第三方商业游戏函数上验证；不支持 x86。 |
| **DetourPatcher** | `trainer-core/src/detour/patch.rs` | **L3** | 覆盖 `ScopedThreadSuspender`、x64 架构校验、RIP 碰撞检测、权限拒绝快速失败、回读校验。 | 在本进程与 `helper-target.exe` 代码洞完成跨进程写入校验与原字节恢复测试（仅支持 x64）。 | **L4 NOT VERIFIED**：未在高并发多媒体商业游戏热路径做压力测试；不支持 x86。 |
| **SpeedHackAgent** | `speedhack-agent/src/` | **L3** | 四通道时间隔离、`Wrap32Tracker` 回绕、40B IPC 头、SID 受控管道 DACL、会话绑定与阻塞拦截单测。 | 通过 `open_for_injection` 注入 `helper-target.exe`，实测 `KernelBase`+`kernel32` 双挂钩下 QPC/GetTickCount64 的 0.5x/1.0x/2.0x 缩放与错会话拒绝（仅支持 x64）。 | **L4 NOT VERIFIED**：未在 DX11/DX12/Vulkan 多线程商业游戏中验证；不支持 x86。 |
| **PointerScanner / .utp** | `trainer-core/src/pointer_scan.rs` | **L3** | 倒排二分索引反向 BFS、可读区间过滤、`.utp` `PointerScanSession` 落盘与版本校验单测。 | 在 `helper-target.exe` 实测单会话 `scan_live` 及**跨进程重启双会话 `.utp` 导出 -> 重启 -> `rescan_live` 过滤伪路径**端到端通过。 | **L4 NOT VERIFIED**：未在数百 MB 以上商业游戏堆快照中实测重启存活率。 |
| **ActionScan / Differential / Companion / Coordinate** | `trainer-core/src/{action_scan,differential,companion,coordinate}.rs` | **L3** | 覆盖多类型精确/模糊扫描、客观证据（静态段/相邻上限/自发跳动）、`BisectionSession` 二分试改与原字节还原、三步差分冷却计时器/移速/倍率、三维向量邻域识别及 `Float32x3`/`Float64x3`（UE5 大世界坐标）探测。 | 均在 `helper-target.exe` 中通过实机指令（`sprint`/`walk`/`move`/`move64`/`shoot`/`cast`/`cd_tick`/`sync_ui`）端到端验证通过，包括二分试改隔离 UI 镜像血量副本。 | **L4 NOT VERIFIED**：未在真实复杂商业游戏实体上验证。 |
| **FreezeController / BackgroundRuntime** | `trainer-core/src/freeze.rs`, `trainer-app/src/runtime_daemon.rs` | **L3** | 覆盖冲刺/下蹲附加修饰键容忍与特异度消歧、采集键位预设与持久化、零 GUI 帧下 `GodModeGuardian` 回填与 `FreezeController` 锁定、x86 门禁及 920x620 最小窗口零溢出测试。 | 在零 GUI 帧条件下对外部 `helper-target.exe` 子进程实测后台热键首采、跨进程暂停/恢复采样、多轮动作过滤收敛、撤销及提示音/浮条文本更新。 | **L4 NOT VERIFIED**：需补齐商业游戏长跑与高频场景切换测试。 |
| **CodePatch** | `trainer-core/src/pattern.rs` | **L3** | AOB 解析匹配与 NOP 构造单测；委托 `DetourPatcher::apply_patch_safe` 执行安全写入。 | 在 `trainer-app` 单测及 `DetourPatcher` 对 `helper-target.exe` 测试中完成保护切换、写入与恢复验证。 | **L4 NOT VERIFIED**：未在开启代码校验的商业游戏中测试。 |
| **TrainerTable** | `trainer-core/src/table.rs` | **L2** | JSON 导入导出、版本校验、`validate_for_target` 进程/架构门禁、`demo.utt` 验证、hook 唯一匹配验证。 | 本进程自测 `resolve_hook` 挂钩/恢复与工程表解析。 | N/A (数据序列化与配置校验模块) |
| **GodModeGuardian / TargetSentinel** | `trainer-core/src/{guardian,sentinel}.rs` | **L2** | RAX 别名保护、`RFLAGS` JIT 保活、>127B 分支、配置解析报错、防误伤拦截单测全部通过。 | 仅在本进程 JIT 内存与 Mock 读写环境通过；尚未构建 `helper-target.exe` 目标守护回归测试。 | **L3/L4 NOT VERIFIED**：需与目标进程联动闭环验证。 |

---

## 3. 当前工程事实与验证边界

### 3.1 已经实证的事实

1. **测试用例通过率**：
   - 运行命令：`cargo test --workspace`
   - 测试总数：**133 passed; 0 failed; 0 ignored**（`ce-backend` 13、`speedhack-agent` 13+1、`trainer-app` 15、`trainer-core` 85+6）
   - 覆盖范围：核心算法单元测试、大堆噪声扫描回归测试、游戏内附加修饰键容忍与热键消歧测试、零 GUI 帧跨进程后台热键采集与线程暂停恢复测试、二分试改隔离 UI 镜像副本测试、x86 门禁测试，以及基于 `crates/helper-target` 的真实子进程 `NativeBackend`（8 类型 / 10 过滤条件）、特征码、双会话重启指针扫描、冷却/移速差分雷达、邻域结构观察、3×f32 与 UE5 3×f64 坐标雷达、SpeedHack DLL 注入端到端测试。
2. **代码规范与门禁**：
   - `cargo clippy --workspace --all-targets --all-features -- -D warnings`：0 警告。
   - `cargo fmt --all -- --check`：格式统一。
3. **安全与打包边界落地**：
   - 主程序 `trainer-app.exe` 与打包产物 `UniversalTrainer.exe` 均经 PE 解析确认内嵌 GUID/清单资源 `.rsrc`，包含 `level='requireAdministrator' uiAccess='false'` 与 GUI 子系统标识。
   - 命名管道服务端限制仅当前用户 SID 访问，SpeedHack 注入使用 `open_for_injection`（`PROCESS_CREATE_THREAD` + VM 权限）并传递随机会话令牌，在卸载时先摘钩再排空回调后释放代码洞页。

### 3.2 明确声明未验证的事实 (Unverified Scope)

- **尚未进行真实商业单机游戏长跑测试**：所有端到端集成测试均在精简设计的控制测试程序 `helper-target.exe` 或合成大噪声堆上执行。不能推断其在具有复杂多线程、自定义内存分配器或外部反作弊包装的商业游戏中完全免崩。
- **x86 (32 位 WOW64) 能力边界**：32 位进程仅支持内存读写、扫描、冻结、指针链与只读 AOB 扫描；指令反编译边界识别、NOP 补丁、Code Cave Hook 与 SpeedHack 代理 DLL 当前仅支持 x64，且已在前端与后端对非 x64 目标做 fail-closed 拦截。
- **未对 ARM64 Windows 做适配验证**：当前所有汇编解码与 Detour 重定位仅针对 x86_64 架构。
- **未支持内核级受保护进程**：对于使用 EasyAntiCheat、BattlEye、Vanguard 等驱动级保护的游戏，UniversalTrainer 明确不予支持（Fail-Closed）。

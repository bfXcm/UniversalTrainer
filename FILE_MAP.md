# UniversalTrainer 项目文件与模块映射 (FILE_MAP)

本文档提供 UniversalTrainer 代码仓库中全部有效源文件、配置文件与辅助脚本的目录结构与职责说明。

---

## 一、 根目录文件

| 文件路径 | 职责说明 |
|---|---|
| [`Cargo.toml`](Cargo.toml) | Workspace 根配置文件，声明了成员 crate、公共依赖版本（`eframe`, `windows`, `serde`, `thiserror` 等）及 `resolver = "3"`、`edition = "2024"`。 |
| [`Cargo.lock`](Cargo.lock) | 依赖版本锁定文件，保证所有构建环境使用完全一致的依赖树。 |
| [`rust-toolchain.toml`](rust-toolchain.toml) | 工具链锁定文件，固定使用 `1.96.0` (`x86_64-pc-windows-msvc`)，声明 `rustfmt` 与 `clippy` 组件。 |
| [`README.md`](README.md) | 项目概述、核心能力、构建指令与安全合规边界说明。 |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | 系统整体架构、分层模型、寻址规则、编解码原理与引擎探测机制的深度设计文档。 |
| [`FILE_MAP.md`](FILE_MAP.md) | （本文档）代码仓库完整的文件与模块映射速查表。 |
| [`agent.md`](agent.md) | 面向后续 AI 协作者与工程团队的接手指导与维护守则。 |
| [`.gitignore`](.gitignore) | Git 版本控制忽略规则，忽略 target、临时测试产物及日志。 |

---

## 二、 `crates/trainer-core`（核心领域契约与算法层）

`trainer-core` 是整个修改器的核心逻辑中枢，**不包含任何 UI 代码**，主要负责进程抽象、指针模型、数值编解码、自动指针搜索及游戏引擎特征识别。

| 文件路径 | 职责说明 |
|---|---|
| [`crates/trainer-core/Cargo.toml`](crates/trainer-core/Cargo.toml) | `trainer-core` 包定义，引入 `windows` (Win32 API)、`serde`、`thiserror`。 |
| [`crates/trainer-core/src/lib.rs`](crates/trainer-core/src/lib.rs) | 领域核心契约与公共模块导出入口：<br/>- 声明子模块 `backend`, `native_backend`, `process`, `codec`, `pointer_scan`, `engine`, `action_scan`, `companion`, `coordinate`, `differential` 等；<br/>- 导出统一 `MemoryBackend` 抽象特征与 `NativeBackend`；<br/>- 定义 `TargetArchitecture` 与 `TargetPointerWidth`（`Bits32` 4字节截断，`Bits64` 8字节）；<br/>- 定义 `PointerPath`、`ModuleOffset`（带算术溢出与负偏移检验）、`AddressTarget` 与 `WatchEntry`；<br/>- 导出 Detour 与 Hook 事务状态机（`HookState`、`RelocationReport` 等）。 |
| [`crates/trainer-core/src/backend.rs`](crates/trainer-core/src/backend.rs) | 统一内存读写与扫描抽象特征（`MemoryBackend`）：解耦原生后端 `NativeBackend` 与 CE 受控 Worker 桥接层。 |
| [`crates/trainer-core/src/native_backend.rs`](crates/trainer-core/src/native_backend.rs) | 原生 Windows 内存扫描与读写实现（`NativeBackend`）：实现 `MemoryBackend`，支持 8 种数值类型（`Int8/UInt8/Int16/UInt16/Int32/Int64/Float32/Float64`）、10 种二次过滤条件、`ValueCodec` 编解码与分页读取。 |
| [`crates/trainer-core/src/process.rs`](crates/trainer-core/src/process.rs) | Windows 进程与内存系统访问层：<br/>- `ProcessManager::enumerate` / `enumerate_visible_windows` / `inspect` / `enumerate_modules`（含 `ERROR_BAD_LENGTH` 退避重试与 `architecture()` 查询）；<br/>- `ProcessPauseGuard`：基于线程快照枚举与 `SuspendThread`/`ResumeThread` 的 RAII 采样暂停守卫，Drop 时自动恢复目标线程；<br/>- `OwnedHandle`：提供批量按页合并读取（`read_addresses_batched`）、可读连续分段读取（`read_readable_ranges_coalesced`）、分块内存快照（`snapshot_candidate_memory`）；<br/>- `inject_dll`、`call_remote_export_with_param` 与 `inject_and_start_speedhack_with_session`：校验原生 x64、导出 RVA 边界、超时不提前释放参数缓冲区及完整 64 位基址查询。 |
| [`crates/trainer-core/src/action_scan.rs`](crates/trainer-core/src/action_scan.rs) | 多类型迭代收敛扫描与二分试改模块（`ActionScanEngine`、`CandidateEvidence`、`WriteBackupStack`、`BisectionSession`）：支持已知值并发多类型初扫与未知初值快照收敛，提供静态模块段/相邻上限/自发跳动证据标注及安全二分试改还原。 |
| [`crates/trainer-core/src/companion.rs`](crates/trainer-core/src/companion.rs) | 邻域结构体字段观察扫描器（`CompanionStructScanner`）：支持页面边界安全裁剪读取、相邻上限字段（`AdjacentCap`）与连续 `3×f32` 三维向量（`CoordinateXYZ`）识别。 |
| [`crates/trainer-core/src/coordinate.rs`](crates/trainer-core/src/coordinate.rs) | 玩家空间坐标采集与传送模块（`CoordinateRadar`、`CoordPrecision`、`Waypoint`、`read_coordinate_f64`、`write_coordinate_f64`）：支持 `Float32x3`、UE5 大世界 `Float64x3`、`Float32x2` 与 `Auto3D` 自动探测及单步撤销。 |
| [`crates/trainer-core/src/differential.rs`](crates/trainer-core/src/differential.rs) | 状态往返三步差分扫描器（`DifferentialRadar`）：覆盖移动速度、冷却剩余计时器（`CooldownTimer`）与动作/属性倍率，支持第 3 步恢复校验与单步撤销。 |
| [`crates/trainer-core/src/codec.rs`](crates/trainer-core/src/codec.rs) | 数值编解码解耦层：<br/>- `StorageType`：底层内存存储类型（`I8/I16/I32/I64`, `U8/U16/U32/U64`, `F32/F64`）；<br/>- `CodecRule`：编码规则（`Identity` 原生, `Xor32` 32位掩码, `Xor64` 64位掩码, `Linear` 线性变换 $y = ax + b$）；<br/>- `ValueCodec`：提供 `decode(&raw_bytes)` 与 `encode(&display_val)`，具备非有限数 (`NaN`/`Infinity`)、无符号负数与溢出拦截；<br/>- 包含针对 XOR 整数、浮点线性变换与边界错误单元测试。 |
| [`crates/trainer-core/src/snapshot.rs`](crates/trainer-core/src/snapshot.rs) | 大内存混合快照与浮点 HUD 匹配工具：`RawMemorySnapshot`（256 MiB 内驻留内存，超出自动流式溢出 `%TEMP%` 并在 `Drop` 自动清理）、`float_display_range` 与次正规浮点噪点过滤。 |
| [`crates/trainer-core/src/pointer_scan.rs`](crates/trainer-core/src/pointer_scan.rs) | 有界多级指针扫描与双会话交叉过滤模块：<br/>- `PointerScanBudget` / `PointerScanConfig`：控制深度、偏移、时间与内存上限；<br/>- `PointerScanner::scan` / `scan_live`：带可读区间过滤的反向 BFS 指针搜索；<br/>- `PointerScanSession`（`.utp` 落盘持久化）与 `PointerScanner::rescan_live`（带缓存的跨重启交叉过滤）。 |
| [`crates/trainer-core/src/smart_scan.rs`](crates/trainer-core/src/smart_scan.rs) | 属性模板与安全试改建议模块：<br/>- `AttributePreset`：区分生命/魔力、耐力/精力、移动速度、冷却剩余计时器（`CooldownTimer`）、攻速/动作倍率（`ActionSpeedMultiplier`）与货币/弹药等属性模板；<br/>- `PlayerAction`：支持减少、增加、未变、变动、回到初始值、精确值、区间范围（`Between`）及固定增减差值（`IncreasedBy`/`DecreasedBy`）；<br/>- `SafeEditSuggestion`：根据属性类别与当前读数生成保守的相对试改建议值。 |
| [`crates/trainer-core/src/engine.rs`](crates/trainer-core/src/engine.rs) | 游戏引擎特征探测与运行时定位器：<br/>- `EngineDetector::detect_with_exe_path`：结合加载模块与可执行文件名识别 `UnityMono`, `UnityIl2Cpp`, `UnrealEngine`（含 `*-Win64-Shipping.exe` 单体打包）, `Godot`, `GameMaker`, `RpgMakerNwjs`, `SourceEngine`, `NativeWin32`，并提供推荐扫描类型与坐标精度提示；<br/>- `Il2CppLayoutProfile` 与 `Il2CppClassLocator`：版本化元数据结构布局与单例指针路径构建。 |
| [`crates/trainer-core/src/table.rs`](crates/trainer-core/src/table.rs) | 游戏修改工程表（Cheat Table / Profile）持久化层：<br/>- `TrainerTable`：存储工程格式版本、最低支持应用版本（`min_app_version`）、可执行文件特征哈希（`target_executable_hash`）、标题、目标进程名、架构与引擎要求、备注与条目列表；<br/>- `TableEntry`：封装条目 ID、描述、寻址方式、类型、编解码规则、锁定数值、自动冻结与绑定热键；<br/>- `export_json` / `import_json` / `save_to_file` / `load_from_file` / `resolve_all`。 |
| [`crates/trainer-core/src/freeze.rs`](crates/trainer-core/src/freeze.rs) | 后台数值循环写入模块：<br/>- `FreezeController`：后台独立工作线程（50ms 周期），内置物理地址冲突检测（`address_conflicts`）与目标进程存活检测（自动退出释放句柄）；<br/>- `FreezeTarget`：支持静态地址与动态 `PointerPath` 多级指针链周期性重解析写入；<br/>- `FreezeStats`：统计总周期数、成功写入数、写入失败数、活跃项目与冲突次数。 |
| [`crates/trainer-core/src/pattern.rs`](crates/trainer-core/src/pattern.rs) | 特征码扫描与代码补丁模块：<br/>- `Pattern`：支持解析带 `??` 通配符的十六进制 AOB 特征码并匹配；<br/>- `scan_slice` / `scan_module`：跳过未映射空洞遍历模块可读区扫描特征；<br/>- `CodePatch`：复用 `DetourPatcher::apply_patch_safe` 进行线程挂起、保护切换、`FlushInstructionCache` 与字节回读校验。 |
| [`crates/trainer-core/src/hotkey.rs`](crates/trainer-core/src/hotkey.rs) | 全局热键调度、边沿检测与采集键位配置模块：<br/>- `Hotkey`：支持小键盘、数字键、功能键、字母键及 `Ctrl/Alt/Shift` 组合，提供 `poll_record_live` 按键录制读取；<br/>- `HotkeyTracker`：上升沿触发检测状态机，容忍游戏内附加按住的修饰键（如冲刺 `Shift`/下蹲 `Ctrl`），并按修饰键特异度消歧；<br/>- `CaptureAction` / `CaptureHotkeyProfile`：定义游戏内采集动作、预设方案（`Alt+1~6` / 小键盘）与 JSON 持久化；<br/>- `HotkeyDispatcher`：基于 Windows `GetAsyncKeyState` 的后台轮询线程（30ms 周期），支持录制期间临时挂起。 |
| [`crates/trainer-core/src/guardian.rs`](crates/trainer-core/src/guardian.rs) | 生命值自动回填与受击保护模块：<br/>- `GodModeGuardian`：双轨动态最大生命值联动、防单帧伤害的阈值回填、受击状态位持续写入；<br/>- `check_and_protect_live`：Windows 物理句柄免借用生命周期封装；<br/>- 包含 2 个保底与满血跳过单元测试。 |
| [`crates/trainer-core/src/sentinel.rs`](crates/trainer-core/src/sentinel.rs) | 单体目标追踪与数值修改模块：<br/>- `TargetSentinel`：当前锁定/准星目标多级指针追踪；<br/>- 防自身伤害保护：解引用时比对玩家自身基地址，相等时拦截写入；<br/>- `execute_kill_live`：将目标生命值写入为 0，支持自动检查并写入；<br/>- 包含 2 个浮点数值写入与防自身伤害拦截单元测试。 |
| [`crates/trainer-core/src/hook.rs`](crates/trainer-core/src/hook.rs) | Trampoline 跳板挂钩与代码洞（Code Cave）注入模块：<br/>- `CodeCaveHook`：支持自动探测前导指令边界、指令重定位跳板组装、多线程挂起安全挂钩与还原；<br/>- `allocate_near_code_cave`：在目标函数邻近 $\pm 1.75\text{ GB}$ 搜索并分配可执行页面；<br/>- 包含 8 个计算、组装、真实进程挂钩与 RIP 重定位执行单元测试。 |
| [`crates/trainer-core/src/detour/mod.rs`](crates/trainer-core/src/detour/mod.rs) | x86_64 Detour 与指令重定位模块入口。 |
| [`crates/trainer-core/src/detour/decoder.rs`](crates/trainer-core/src/detour/decoder.rs) | 基于 iced-x86 的完整指令边界探测器（`InstructionDecoder`）：按真实 IP 解码，严禁切碎指令。 |
| [`crates/trainer-core/src/detour/relocator.rs`](crates/trainer-core/src/detour/relocator.rs) | 基于 iced-x86 的 RIP 相对寻址与分支重定位器（`InstructionRelocator`）：输出指令级审计报告（`RelocationReport`），支持 1:N 扩展分支映射与反向解码验证。 |
| [`crates/trainer-core/src/detour/patch.rs`](crates/trainer-core/src/detour/patch.rs) | 跳转补丁原子写入器（`DetourPatcher`）与目标线程 RAII 挂起守卫（`ScopedThreadSuspender`）：引入 `HookState` 事务生命周期与严格线程 `Rip` 碰撞检测及退避重试。 |
| [`crates/trainer-core/src/detour/trampoline.rs`](crates/trainer-core/src/detour/trampoline.rs) | 邻近跳板生命周期编排器（`TrampolineManager`）：编排执行序列（Payload + 重定位指令 + 回跳），写入并刷新指令缓存。 |

---

## 三、 `crates/speedhack-agent`（进程内时间倍率拦截代理）

作为独立的原生动态链接库（`cdylib` / `rlib`）运行于授权单机目标进程空间，通过自研 Detour 引擎拦截高精度时钟 API 实现平滑倍率控制。

| 文件路径 | 职责说明 |
|---|---|
| [`crates/speedhack-agent/Cargo.toml`](crates/speedhack-agent/Cargo.toml) | `speedhack-agent` 包定义，声明 `crate-type = ["cdylib", "rlib"]`，依赖 `trainer-core` 与 `windows`。 |
| [`crates/speedhack-agent/src/lib.rs`](crates/speedhack-agent/src/lib.rs) | 导出 C ABI 生命周期与远程启动接口（`SpeedHack_StartIpcServer`, `SpeedHack_Initialize`, `SpeedHack_Start`, `SpeedHack_SetSpeed`, `SpeedHack_GetSpeed`, `SpeedHack_Stop`, `SpeedHack_Uninitialize`），实现严格最小化的 `DllMain`，杜绝 Loader Lock 死锁风险。 |
| [`crates/speedhack-agent/src/time_scaler.rs`](crates/speedhack-agent/src/time_scaler.rs) | 连续时间映射与四通道时钟缩放器：<br/>- `ClockDomain`：分类高精度单调、系统 Uptime、多媒体、中断时间与真实墙上时钟域；<br/>- `ClockChannel` / `Wrap32Tracker`：以独立通道隔离 QPC、`GetTickCount64`、`GetTickCount`（32 位回绕展开）与 `timeGetTime`，保证基准可为 0 且单调递增。 |
| [`crates/speedhack-agent/src/clock_hooks.rs`](crates/speedhack-agent/src/clock_hooks.rs) | 系统时钟 API 拦截编排器：<br/>- 拦截 `QueryPerformanceCounter`, `GetTickCount64`, `GetTickCount`, `timeGetTime`；<br/>- 通过 `RwLock<Option<Arc<TimeScaler>>>` 与 `IN_FLIGHT_DETOURS` + `has_thread_rip_in_ranges` 安全卸载释放跳板页，通过 Trampoline 采集真实物理时间。 |
| [`crates/speedhack-agent/src/agent.rs`](crates/speedhack-agent/src/agent.rs) | 核心状态机管理器：维护 `Uninitialized` -> `Initialized` -> `Active` -> `Stopped` 状态迁移，并在重初始化前清理旧激活实例。 |
| [`crates/speedhack-agent/src/ipc.rs`](crates/speedhack-agent/src/ipc.rs) | 本地命名管道 IPC 通信与滑块节流器：<br/>- 固定 40 字节二进制版本化消息头（含 `payload_len` 与 `MAX_PAYLOAD_SIZE` 校验）；<br/>- `IpcServer`（仅当前用户 SID DACL、可选启动预绑定会话令牌、OVERLAPPED 超时 I/O）与 `IpcClient`（PID/Session 双向校验）；<br/>- `ThrottledSpeedController` 严格串行节流控制器。 |
| [`crates/speedhack-agent/tests/speedhack_integration.rs`](crates/speedhack-agent/tests/speedhack_integration.rs) | 端到端集成测试：注入 DLL、建立 IPC 握手，实测 0.5x, 1.0x, 2.0x 时间倍率缩放与时钟单调性。 |

---

## 四、 `crates/ce-backend`（受控运行时后端适配层）

负责与 Cheat Engine 底层扫描核心通信。采用受控二进制协议，杜绝在外部传递任意 Lua 代码。

| 文件路径 | 职责说明 |
|---|---|
| [`crates/ce-backend/Cargo.toml`](crates/ce-backend/Cargo.toml) | `ce-backend` 包定义，依赖 `trainer-core`, `serde`, `windows`。 |
| [`crates/ce-backend/src/lib.rs`](crates/ce-backend/src/lib.rs) | `CeBackend` 门禁外观，强校验 CE 运行时版本（`7.5`）与 SHA-256 来源 Provenance；定义白名单命令 `CeCommand` 与响应 `CeResponse`。 |
| [`crates/ce-backend/src/bridge.rs`](crates/ce-backend/src/bridge.rs) | UTB7 受控二进制帧协议：<br/>- 固定魔数 `UTB7`，20 字节二进制头部；<br/>- 包含命令白名单（`Hello`, `Attach`, `FirstScan`, `NextScan`, `GetProgress`, `GetResults`, `Read`, `Write`, `CancelScan`, `NewScan`, `Shutdown`）；<br/>- 包含 4 个协议编解码单元测试。 |
| [`crates/ce-backend/src/typed.rs`](crates/ce-backend/src/typed.rs) | `TypedBridgeClient` 客户端实现：<br/>- Windows 命名管道连接与运行时 SDDL 检查，验证 Protected DACL，拦截 `WD` (Everyone) 与 `AN` (Anonymous)；<br/>- 执行 Hello 握手、Request ID 校验与 typed RPC 调用；<br/>- 包含 5 个授权与通信单元测试。 |
| [`crates/ce-backend/src/protocol.rs`](crates/ce-backend/src/protocol.rs) | 历史 legacy CE Lua 命名管道适配器（仅保留用于研究对照，生产环境禁止作为主 IPC）。 |

---

## 五、 `crates/trainer-app`（桌面修改器前端应用）

基于 `eframe` / `egui` 构建的独立原生 Windows 桌面 GUI 应用程序。

| 文件路径 | 职责说明 |
|---|---|
| [`crates/trainer-app/Cargo.toml`](crates/trainer-app/Cargo.toml) | `trainer-app` 包定义，分离 `[lib] trainer_app`（支持非提权执行单元测试）与 `[[bin]] trainer-app`（已移除未使用的 `ce-backend` 依赖）。 |
| [`crates/trainer-app/build.rs`](crates/trainer-app/build.rs) | 构建脚本，通过 `rustc-link-arg-bin=trainer-app=/MANIFEST:EMBED` 与 `/MANIFESTUAC:level='requireAdministrator' uiAccess='false'` 仅对主程序 `trainer-app.exe` 嵌入管理员 UAC 清单。 |
| [`crates/trainer-app/src/main.rs`](crates/trainer-app/src/main.rs) | Windows GUI 子系统薄入口（调用 `trainer_app::run()`）。 |
| [`crates/trainer-app/src/lib.rs`](crates/trainer-app/src/lib.rs) | 桌面应用核心状态与后台异步任务调度（向导/专家扫描、双会话 `.utp` 指针扫描、x86 架构门禁、工程表验证应用、SpeedHack IPC 与 UI 单元测试）。 |
| [`crates/trainer-app/src/runtime_daemon.rs`](crates/trainer-app/src/runtime_daemon.rs) | 与 GUI 渲染帧解耦的后台守护与快捷键采集引擎（`BackgroundRuntime`）：内置常驻辅助线程与独立采集工作线程（`UniversalTrainer-CaptureWorker`），窗口最小化或被全屏游戏遮挡时直接后台执行内存首采、多轮动作过滤、状态差分、坐标采样、专家热键次扫、采样暂停及 `FreezeController` / `GodModeGuardian` / `TargetSentinel`。 |
| [`crates/trainer-app/src/feedback.rs`](crates/trainer-app/src/feedback.rs) | 游戏内后台采集反馈模块：提供非阻塞异步提示音播放器（`AudioCuePlayer`）与可选的 Win32 置顶不抢焦点点击穿透状态浮条（`OverlayHud`）。 |
| [`crates/trainer-app/src/file_dialog.rs`](crates/trainer-app/src/file_dialog.rs) | 原生 Windows 文件打开/保存对话框封装（`GetOpenFileNameW` / `GetSaveFileNameW`，启用 `OFN_NOCHANGEDIR`），用于 `.utt` 工程表与 `.utp` 指针扫描会话文件选择。 |
| [`crates/trainer-app/src/ui_shell.rs`](crates/trainer-app/src/ui_shell.rs) | 主窗口外壳、可见窗口进程过滤侧边栏、顶部导航与 `UiActions` 统一派发。 |
| [`crates/trainer-app/src/ui_wizard.rs`](crates/trainer-app/src/ui_wizard.rs) | 采集优先向导界面（顶部快捷键状态/自定义键位录制条、已知数值多类型/编码采集、未知数值游戏内快捷键采集、三维/双精度坐标与瞬移、二分法真值试改及多步撤销）。 |
| [`crates/trainer-app/src/ui_expert.rs`](crates/trainer-app/src/ui_expert.rs) | 专家模式五标签页（战力辅助、内存扫描与编解码、特征码补丁、双会话指针扫描与模块清单、`.utt` 工程表）。 |
| [`crates/trainer-app/src/ui_dock.rs`](crates/trainer-app/src/ui_dock.rs) | 底部可折叠监视/锁定表格、伴随探测成果面板与状态条。 |
| [`crates/trainer-app/src/ui_actions.rs`](crates/trainer-app/src/ui_actions.rs) | UI 帧交互意图数据结构定义。 |
| [`crates/trainer-app/src/theme.rs`](crates/trainer-app/src/theme.rs) | 桌面界面配色、字体与组件样式封装。 |

---

## 六、 测试与探测工具 crate

| 文件路径 | 职责说明 |
|---|---|
| [`crates/helper-target/Cargo.toml`](crates/helper-target/Cargo.toml) | `helper-target` 包定义。 |
| [`crates/helper-target/src/main.rs`](crates/helper-target/src/main.rs) | 自有 x64 原生测试目标程序，承载 `Int32/Int64/UInt16/Float32/Float64`、UE5 风格 `3×f64` 坐标、技能冷却计时器与 UI 镜像血量副本，支持控制台命令（`inc`, `dec`, `hit`, `heal`, `shoot`, `reload`, `move`, `move64`, `cast`, `cd_tick`, `sync_ui`, `quit`），用于确定性端到端回归验证。 |
| [`crates/ce-typed-probe/Cargo.toml`](crates/ce-typed-probe/Cargo.toml) | `ce-typed-probe` 包定义。 |
| [`crates/ce-typed-probe/src/main.rs`](crates/ce-typed-probe/src/main.rs) | 受控端到端探针工具：启动 worker 与 `helper-target`，执行命名管道 ACL 校验、Hello 握手、4 类型 Exact 扫描、分页、写值回读、Unknown 增量扫描、取消以及退出隔离等 15 项指标验证，并输出结构化 JSON 报告。 |

---

## 七、 辅助脚本与工程文档

| 文件路径 | 职责说明 |
|---|---|
| [`crates/trainer-core/tests/action_scan_integration.rs`](crates/trainer-core/tests/action_scan_integration.rs) | 针对 `helper-target.exe` 的动作导向模糊与精确收敛端到端集成测试。 |
| [`crates/trainer-core/tests/e2e_subsystems.rs`](crates/trainer-core/tests/e2e_subsystems.rs) | 针对 `helper-target.exe` 的实机子系统端到端测试，覆盖 `NativeBackend`、`PointerScanner::scan_live`、`CompanionStructScanner`、`DifferentialRadar`、`CoordinateRadar`、`DetourPatcher` 与 `demo.utt` 反序列化验证。 |
| [`crates/trainer-core/tests/fixtures/demo.utt`](crates/trainer-core/tests/fixtures/demo.utt) | 标准 schema v1 `TrainerTable` 演示配置样本，由测试与打包脚本共同校验和分发。 |
| [`scripts/package_release.py`](scripts/package_release.py) | 便携版发布打包脚本：检查 Release 产物 PE GUI 子系统与内嵌 `requireAdministrator` 清单，复制 `demo.utt` 并生成说明文件与压缩包。 |
| [`scripts/ce-integration-probe.ps1`](scripts/ce-integration-probe.ps1) | PowerShell legacy 探针脚本，用于早期验证 CE 7.5 no-UAC 启动模式及基础命名管道功能。 |
| [`scripts/verify-ce-headless-worker.ps1`](scripts/verify-ce-headless-worker.ps1) | 无头窗口探测脚本，通过 P/Invoke `EnumWindows` 确保 CE worker 启动时无任何可见 GUI 顶级窗口（Headless 验证）。 |
| [`docs/UNIVERSALTRAINER-DEVELOPMENT-BASELINE.md`](docs/UNIVERSALTRAINER-DEVELOPMENT-BASELINE.md) | 项目初始开发基线规范与门禁制度文档。 |
| [`docs/PHASE1-TYPED-BRIDGE-RESULT.md`](docs/PHASE1-TYPED-BRIDGE-RESULT.md) | Phase 1 受控 Typed Bridge 的端到端测试证据与结论记录。 |
| [`docs/CE-INTEGRATION-PROBE-RESULT.md`](docs/CE-INTEGRATION-PROBE-RESULT.md) | 历史 CE 7.5 legacy probe 探针结果与失败排查记录。 |
| [`docs/CE-IPC-LICENSE-AUDIT.md`](docs/CE-IPC-LICENSE-AUDIT.md) | Cheat Engine 源码外部 IPC 与开源许可/再分发合规审计报告。 |
| [`docs/TECHNICAL_DECISIONS.md`](docs/TECHNICAL_DECISIONS.md) | 关键架构与技术决策记录 (ADR)：记录 Detour 引擎选型、时间源一致性、纯用户态边界等决策依据。 |
| [`docs/VERIFICATION_MATRIX.md`](docs/VERIFICATION_MATRIX.md) | 模块 L0-L5 成熟度验证矩阵：端到端与实机实测证据追踪表。 |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | 项目工程化与版本演进路线图：记录各阶段目标、门禁条件与未完成事项。 |

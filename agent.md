# AI 协作与维护指南 (agent.md)

本文档面向后续接手此项目的 AI 协作者与工程团队，阐述 UniversalTrainer 的核心设计哲学、架构守则、开发铁律及日常操作命令。

---

## 一、 项目背景与当前研发状态

UniversalTrainer 最初为 Windows x64 受控单机进程数值观察原型，后经由需求升级与架构修正，演进为**面向单机游戏玩家的实用型万能修改器**。

### 当前已通过测试验证的关键模块（事实基线）
- [x] **默认管理员权限**：通过 [`crates/trainer-app/build.rs`](crates/trainer-app/build.rs) 使用 `cargo:rustc-link-arg-bin=trainer-app=/MANIFEST:EMBED` 与 `/MANIFESTUAC:level='requireAdministrator' uiAccess='false'` 仅对主程序 `trainer-app.exe` 嵌入管理员 UAC 清单（测试逻辑拆分至 `crates/trainer-app/src/lib.rs`，确保非提权环境下 `cargo test` 亦可直接执行）；
- [x] **x64 / x86 (WOW64) 架构边界**：`TargetPointerWidth`（`Bits32` 4字节截断，`Bits64` 8字节）贯穿进程与指针寻址；x64 支持完整功能，x86 支持内存扫描/读写/冻结/指针链与只读 AOB 扫描，NOP 补丁/Code Cave Hook/SpeedHack 明确限定 x64 并在非 x64 目标 fail-closed 拦截；
- [x] **高容错模块枚举**：支持 `TH32CS_SNAPMODULE32` 与针对 `ERROR_BAD_LENGTH` 的 5 次退避重试；
- [x] **结构化多级指针链**：`PointerPath` 实现了无歧义、带空指针与越界保护的严格解引用，并在 `AddressTarget` 中支持动态重定位追踪；
- [x] **正交数值编解码层**：`ValueCodec` 将物理存储类型（`StorageType`）与编码规则（`Xor32/64`、线性变换 $y = ax + b$）彻底解耦，支持首扫物理预编码加速；
- [x] **有界自动指针扫描引擎**：`PointerScanner` 实现了带深度、偏移与模块根限制的反向 BFS 搜索，支持取消令牌与跨场景有效指针路径二次验证；
- [x] **游戏引擎指纹识别**：`EngineDetector` 自动识别 Mono、IL2CPP、Unreal、Native；`Il2CppClassLocator` 提供标准的静态单例指针路径构造；
- [x] **属性扫描向导模式（smart_scan）**：提供生命值、移动速度、攻击速度、金币资源的语义模板与动作驱动筛选（减少/增加/未变动），内置启发式对齐与物理范围置信度评估算法；
- [x] **游戏修改工程表持久化（table）**：类比 CE 的 `.CT` 表，实现 `TrainerTable` 与 `TableEntry`，支持将逆向出的静态地址与动态指针链固化进工程列表，支持 `.utt` / `.json` 文件导入导出与跨进程启动自动重定向解引用；
- [x] **后台数值循环写入（freeze）**：基于 `FreezeController` 独立后台工作线程（50ms 周期），实现循环写入，支持动态指针链重解析与写入健康度统计；
- [x] **Native 内存扫描引擎与特征码补丁（native_backend & pattern）**：`NativeBackend` 实现 `MemoryBackend` 契约，支持精确值、未知初值快照、增量筛选、`ValueCodec` 编解码与分页读取；`pattern.rs` 使用按页分段可读区间的 `scan_module`，`CodePatch` 复用 `DetourPatcher::apply_patch_safe`（架构校验、线程挂起与 RIP 冲突检测、保护属性切换、`FlushInstructionCache`、字节回读校验）；
- [x] **全局热键调度与边沿检测系统（hotkey）**：实现 `HotkeyTracker`（严格上升沿判定）与 `HotkeyDispatcher`（30ms 后台轮询），支持数字小键盘 `NumPad 1~9`（保留 `NumPad 3` 用于目标 HP 清零）、功能键 `F1~F12` 与修饰键组合；`sync_hotkey_bindings` 对监视项、AOB 补丁（`F9~F12`）、生命守护（`F2`）、变速预设（`F5~F8`）执行去重与冲突提示；
- [x] **生命值自动回填与受击保护（guardian）**：实现 `GodModeGuardian` 与 `ContextGuardBuilder`（自动选取不与 `entity_reg` 冲突的临时寄存器、使用 `pushfq/popfq` 保护caller `RFLAGS`、支持超过 127 字节保护动作的 `near jne rel32` 跳转及全部 16 个寄存器的 `encode_zero_32`、拒绝不合法的 `RSP` 与非有限/不可解析数值配置）；
- [x] **单体目标追踪与状态修改（sentinel）**：实现 `TargetSentinel`，支持越界检查、4 种数值类型的最大/当前生命值读取、防自身伤害拦截保护（`SuicidePrevented`）以及严格数值解析错误返回；
- [x] **x86_64 Detour 与指令重定位引擎（detour & hook）**：基于 `iced-x86` 实现了边界解码（`InstructionDecoder::decode_preamble` 与 `decode_exact_block`）、RIP 相对寻址与 1:N 扩展分支重定位（`InstructionRelocator`，结合 `new_instruction_offsets` 与顺延游标处理合成多指令序列）、邻近跳板编排（`allocate_near_code_cave` 溢出与大区域步进保护）、多线程挂起 RIP 碰撞校验与 `OpenThread/SuspendThread` 权限拒绝快速失败（`ScopedThreadSuspender`）、字节回读校验（`PatchVerificationFailed`）；
- [x] **SpeedHack Agent 进程内时钟倍率引擎（speedhack-agent）**：实现独立 `cdylib` 动态库，`TimeScaler` 使用 `initialized` 标志与无锁 `Wrap32Tracker` 隔离 QPC、`GetTickCount64`、`GetTickCount`（32 位回绕）与 `timeGetTime` 四个时钟通道；`clock_hooks.rs` 以 `RwLock<Option<Arc<TimeScaler>>>` 与 `IN_FLIGHT_DETOURS` 原子计数及 `has_thread_rip_in_ranges` 检查替代裸指针，避免卸载阶段释放仍在执行的跳板页或缩放器；严格最小化 `DllMain`，通过 `inject_and_start_speedhack_with_session` 传入会话令牌调用 `SpeedHack_StartIpcServer`；
- [x] **本地命名管道 IPC 通信与异步节流（ipc）**：实现 40 字节版本化消息头（含 `payload_len` 序列化与 `MAX_PAYLOAD_SIZE` 校验）、仅限当前用户 SID 访问的 Named Pipe DACL（`D:P(A;;FA;;;<USER_SID>)`）、基于 `OVERLAPPED` 与 `CancelIoEx` 的连接与读写超时控制，以及服务端启动时强制会话绑定支持；
- [x] **桌面应用界面（trainer-app）**：代码拆分为 `lib.rs`、`runtime_daemon.rs`、`ui_*.rs`、`theme.rs`，集成了最小化仍生效的独立后台守护（`BackgroundRuntime` 承载冻结、生命守护、目标哨兵与热键执行）、大内存全量块快照/磁盘溢出扫描、双会话 `.utp` 指针交叉过滤、x86 架构门禁以及异步 SpeedHack IPC 工作线程；
- [x] **测试覆盖**：工作区共 **125 个单元测试与 `helper-target.exe` 实机集成测试** 全部通过（PASS），`clippy --workspace --all-targets --all-features -- -D warnings` 0 警告，`cargo fmt --all -- --check` 通过。

---

## 二、 架构原则与绝对禁忌（铁律）

在后续的代码修改中，**必须严格遵守以下法则，严禁破坏已建立的技术约定**：

### 1. 指针宽度必须保持一等公民
- **铁律**：严禁把目标进程指针直接当成宿主机的 `usize` 或 `u64` 解释！
- **准则**：读取 32 位目标进程内存中的指针时，必须使用目标指针宽度（`TargetPointerWidth::Bits32`），并在读取后强制执行 `& 0xFFFF_FFFF` 截断。凡是涉及地址计算，必须调用 `pointer_width.is_valid_address(addr)` 校验。

### 2. 严禁破坏数值编解码层的正交解耦
- **铁律**：严禁在 `ValueType` 中随手添加形如 `XorInt32` 或 `DividedFloat` 的特异枚举！
- **准则**：底层存储类型（`StorageType`）与用户层编码规则（`CodecRule`）必须保持分离，所有显示、扫描与写值必须共用同一套 `ValueCodec` 进行 `decode` 与 `encode`。

### 3. 指针链表达保持结构化
- **铁律**：严禁在核心算法层将多级指针退化为脆弱的括号字符串（如 `[[[base+0x10]+0x20]]`）！
- **准则**：内部一律使用 `PointerPath { module_name, base_rva, offsets }`。字符串解析仅存在于 UI 输入边界处。

### 4. 纯用户态安全与 CE 许可证隔离边界
- **铁律**：
  1. 严禁引入任何内核驱动提权、BYOVD 漏洞利用、反作弊对抗或代码注入绕过代码；如果目标进程属于无法正常访问的受保护进程，保持 fail-closed 并直接返回不支持；
  2. 严禁将 Cheat Engine 运行时二进制直接打包随软件对外分发（CE 核心源码具有版权保留与混合许可），受控的 CE worker 仅限开发者在本地隔离研究环境自编译使用。

### 5. 界面规范：严禁在软件界面中出现 Emoji
- **铁律**：严禁在软件界面的按钮、标签、窗口标题、状态提示、说明文本等任何用户可见内容中出现 Emoji 或图形表情符号（包括各类 Unicode 图形符号、表情图案等）。
- **准则**：所有界面文字必须使用严谨、克制、清晰的纯文本技术语言或状态标签（如 `[成功]`、`[锁定]`、`[高] 可信度 95%`），保持专业工程工具风格。

### 6. 管理员权限铁律：默认管理员权限绝不降级
- **铁律**：
  1. 严禁修改或移除 `crates/trainer-app/build.rs` 中的 `/MANIFESTUAC:level='requireAdministrator'` 链接器清单指令！
  2. 严禁将 `requireAdministrator` 替换为 `asInvoker` 或 `highestAvailable`！
  3. 严禁在用户拒绝 UAC 提权时允许程序以普通权限降级继续执行修改或扫描功能！
  4. 严禁为了免弹窗或减少 UAC 提示而将管理员权限设为可选启动模式！
- **准则**：遇到无法正常访问的受保护进程时，直接报告访问拒绝或不支持，保持 fail-closed 原则，绝不引入内核驱动或非法绕过。

---

## 三、 质量与工程基线（0 容忍）

任何新提交或修改必须满足以下三道门禁：

1. **单元测试必须全绿**：
   ```powershell
   cargo test --workspace
   ```
   所有新增算法或数据结构必须配套编写针对性单元测试（含正常往返与边界异常用例）。
2. **Clippy 严格检查必须 0 警告**：
   ```powershell
   cargo clippy --workspace --all-targets --all-features -- -D warnings
   ```
   不压制警告，不引入未经审查的 `allow`。
3. **代码格式统一**：
   ```powershell
   cargo fmt --all -- --check
   ```

---

## 四、 研发状态真实性与 L0-L5 成熟度分级守则

AI 协作者在评估与汇报模块研发状态时，必须严格遵守以下真实性守则：
- 严禁在未阅读实现源码的情况下宣称功能已完成；
- 严禁将单元测试通过等同于真实游戏环境验证通过；
- 严禁将指令重定位编码成功等同于 Hook 一定安全；
- 严禁将四个时钟 API Hook 等同于全引擎时间虚拟化；
- 严禁将固定结构体偏移作为跨版本通用规律；
- 严禁将内存地址可读等同于目标变量识别成功；
- 严禁在未核对实际测试输出的情况下修改测试统计数量。

### 模块成熟度体系 (L0 ~ L5)
| 等级 | 名称 | 定义 | 验证依据 |
|---|---|---|---|
| **L0** | 设计完成 | 架构与接口已明确定义并记录在文档中 | 接口契约、类型定义 |
| **L1** | 代码完成 | 核心功能与逻辑已编写完毕 | 源码就绪，能通过基础编译 |
| **L2** | 单元测试通过 | 针对核心算法的正常与边界测试全部通过 | `cargo test` 本地通过 |
| **L3** | 集成验证通过 | 在自有测试进程 (`helper-target`) 中端到端验证通过 | 集成测试 PASS，时钟/读写确定性验证 |
| **L4** | 真实目标验证通过 | 在明确支持的真实游戏进程环境中实机验证通过 | 实际游戏进程测试日志与验证报告 |
| **L5** | 稳定性验证通过 | 经历长时间运行、高频压力与异常恢复测试 | 长期测试、无泄漏、异常回滚成功 |

所有模块的成熟度记录于 [`docs/VERIFICATION_MATRIX.md`](docs/VERIFICATION_MATRIX.md)。

---

## 五、 后续工作演进建议

后续若需继续扩展功能，建议按以下独立路径切入：

1. **管理员权限清单维护**：
   - `crates/trainer-app/build.rs` 必须保留 `cargo:rustc-link-arg-bin=trainer-app=/MANIFEST:EMBED` 与 `/MANIFESTUAC:level='requireAdministrator' uiAccess='false'`，确保发布包中 `UniversalTrainer.exe` 始终内嵌 UAC 清单。
2. **UI 线程与进程句柄规范**：
   - 任何跨进程命名管道通信或大范围内存扫描均应在后台工作线程执行，避免阻塞 GUI 渲染循环。

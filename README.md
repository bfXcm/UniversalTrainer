# UniversalTrainer

UniversalTrainer 是一个面向 Windows 单机游戏的本地数值审查、指针追踪与内存修改工具。项目采用 Rust 编写，支持 x64 全功能及 x86 (WOW64) 基础内存扫描与指针解析，将进程访问、内存读写、地址解析、数值编解码与后台守护正交解耦。

---

## 核心功能与能力

### 1. 架构与权限管理
- **强制管理员权限（Mandatory Administrator Privileges）**：
  UniversalTrainer 强制要求管理员权限启动。主程序通过 Windows UAC 清单（Application Manifest）声明 `requireAdministrator`。双击启动时，Windows 将弹出 UAC 提权确认；若用户拒绝提权，程序将直接退出，**绝不降级为普通权限模式继续运行**。
- **架构能力边界（x64 vs x86 WOW64）**：
  - **x64 目标进程**：支持完整功能（进程枚举、内存扫描/读写/冻结、多级指针扫描与 `.utp` 跨重启过滤、AOB 特征码扫描、指令边界自动识别 NOP 补丁、Code Cave Hook、SpeedHack 变速代理）。
  - **x86 (32 位 WOW64) 目标进程**：支持进程枚举、模块解析、32 位指针截断寻址、内存扫描/读写/冻结、双会话指针扫描与只读 AOB 扫描；**暂不支持**指令边界 NOP 补丁、Code Cave Hook 与 SpeedHack DLL 注入（相关操作会明确提示并 fail-closed 拦截）。
- **高健壮性模块枚举**：ToolHelp 模块快照启用 `TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32`，并内置针对 `ERROR_BAD_LENGTH`（错误码 24）的自动退避重试机制。

### 2. 结构化多级指针链（PointerPath）
- **无歧义寻址表示**：采用结构化的 `PointerPath { module_name, base_rva, offsets }` 模型，消除了多层嵌套括号表达式的语法歧义。
- **安全解引用语义**：严格按目标进程指针宽度进行逐级解引用，强制校验**空指针检测（`NullPointer`）**、**非法/未映射地址检测（`InvalidAddress`）**和**算术溢出检测（`AddressOverflow`）**。
- **动态重定位追踪**：支持将指针链绑定至监视列表，游戏切图、换场景或重启后，可通过重新解析自动定位到最新动态物理地址。

### 3. 数值编解码解耦层（ValueCodec）
- **存储与规则解耦**：彻底分离底层物理存储类型（`I8/I16/I32/I64`, `U8/U16/U32/U64`, `F32/F64`）与数值编解码规则。
- **支持混淆与加密编码**：
  - `Identity`：原生原始内存格式；
  - `Xor32` / `Xor64`：支持指定位宽的异或掩码（区分整型掩码与 IEEE 754 浮点二进制位掩码）；
  - `Linear`：支持线性缩放与偏置变换（$y = ax + b$）。
- **扫描前物理编码支持**：精确值扫描前由 `ScanRequest` 与 `NativeBackend` 预先将逻辑数值编码为物理字节，并可在二次筛选时按 `ValueCodec` 解码对比增减。

### 4. 有界自动多级指针扫描引擎（PointerScanner & `.utp` 双会话交叉过滤）
- **有界反向递推搜索**：通过配置最大递归层级（`max_depth`）、基址最大偏移量（`max_offset`）、基址根模块限定（`allowed_modules`）与结果数量上限，先剔除无效非指针整型并限定已提交可读目标区间，控制状态空间规模。
- **异步控制与进度反馈**：支持 `Arc<AtomicBool>` 原子取消令牌，并在后台线程执行避免阻塞界面。
- **双会话持久化与重启后交叉过滤（`PointerScanSession` / `rescan_live`）**：支持将首轮扫描候选集保存为 `.utp` 文件；游戏重启并重新定位目标新地址后，加载 `.utp` 并在新进程中交叉过滤（带中间指针读缓存），淘汰瞬态伪路径，仅保留跨重启稳定的模块根指针链以固化至 `.utt` 工程表。

### 5. 游戏引擎特征探测与运行时定位（EngineDetector）
- **自动引擎指纹识别**：附加目标进程后，根据加载的模块特征自动识别引擎类型：
  - `UnityMono`：检测到 `mono.dll` 或 `mono-2.0-bdwgc.dll`；
  - `UnityIl2Cpp`：检测到 `GameAssembly.dll`；
  - `UnrealEngine`：检测到虚幻引擎相关模块；
  - `NativeWin32`：传统原生或未知程序。
- **IL2CPP 版本化结构定位器（`Il2CppClassLocator`）**：
  - 支持 `Il2CppLayoutProfile` 动态切换版本化 `static_fields` 结构偏移（默认 x64 为 `0xB8`，x86 为 `0x5C`）；
  - 提供输入 Class RVA、单例静态偏移与实例字段偏移一键生成完整 `PointerPath` 的辅助方法。

### 6. 面向普通玩家的属性扫描向导模式（Wizard Mode）
- **四步向导**：
  - **属性语义模板（`AttributePreset`）**：预设常见游戏属性，包含生命值/护盾（HP/MP）、移动速度（Move Speed）、攻击速度/射速（Attack Speed）、金币/弹药/资源（Money/Ammo）及通用自定义。内置合理物理范围区间与默认参考数值。
  - **多类型并发探索**：系统依据模板同时探测 `Int32`、`Int64`、`Float32` 等候选变量。
  - **动作化语义筛选（`PlayerAction`）**：依据游戏内动作点击“数值减少”、“数值增加”、“数值未变”完成多轮收敛。
  - **启发式置信度打分（`SmartCandidate`）**：根据内存对齐规则与物理合法性为候选计算置信度。
  - **一键锁定推荐数值**：点击“锁定推荐值”，将候选地址加入监视并执行数值锁定。

### 7. 游戏修改工程表与固化导出导入（TrainerTable / Cheat Table）
- **类比 CE .CT 表的工程固化**：逆向解析出数值的真实地址或多级指针链后，支持将当前游戏的全部修改项固化为一个工程表（[`TrainerTable`](crates/trainer-core/src/table.rs)）。
- **完整持久化元数据**：保存目标进程名、架构要求、游戏引擎类型、每个条目的描述、寻址方式（静态或多级指针）、数值类型、自定义编解码规则与推荐锁定数值。
- **随时导入与导出**：支持导出为可读的 `.utt` / `.json` 文件，也支持从文件重新导入，或保存在内存工程列表中随时切换。
- **多级指针跨场景自动重定向（`resolve_all`）**：在游戏重启或换关卡后，一键调用工程表，系统自动根据游戏当前模块基址重新逐级解引用指针链，绑定最新物理内存地址，免除重复逆向。

### 8. 常驻数值锁定守护引擎（FreezeController）
- **后台定时循环**：基于独立的后台守护线程（默认 50ms 周期），写入设定数值，应对游戏内部每帧刷新覆盖问题。
- **动态重定位写入**：支持静态物理地址与动态多级指针链目标，每一周期根据最新的模块基址与指针链计算物理地址并执行写入。
- **健康度统计**：记录写入总周期数、成功写入数、写入失败数与活跃目标计数，界面展示守护状态。

### 9. 特征码扫描与代码补丁（AOB Pattern Scanner & CodePatch）
- **带通配符特征码检索**：支持形如 `48 89 5C 24 ?? 57 48 83 EC 20` 的十六进制特征码，在指定模块内存镜像空间中搜索关键代码定位点。
- **安全内存保护切换**：打补丁前使用 Windows `VirtualProtectEx` 临时申请 `PAGE_EXECUTE_READWRITE`，写入 NOP 代码指令或自定义 Hook 字节序列，并立即还原原页面内存保护属性。
- **补丁还原**：保存原始机器码备份，支持随时将打过补丁的代码段还原原样。

### 10. 全局热键调度与最小化后台守护（HotkeyDispatcher & BackgroundRuntime）
- **后台线程直接执行（窗口最小化仍生效）**：`HotkeyDispatcher`（30ms 边沿检测）通过后台回调将热键直接派发给独立后台守护线程 `BackgroundRuntime`（50ms 周期）。即使修改器窗口最小化导致 GUI 帧暂停刷新，以下功能仍在后台持续运行并响应热键：数值冻结切换（`NumPad`）、生命值自动回填守护（`F2` 及 50ms 阈值监测）、单体目标探测与清零（`NumPad 3`）、x64 代码补丁切换（`F9~F12`）、SpeedHack 倍率切换（`F5~F8`）。
- **独立后台边沿检测**：利用 Windows `GetAsyncKeyState` 结合状态机进行**上升沿触发检测（Edge Triggered）**，避免长按连发。
- **小键盘与组合键支持**：支持 `NumPad 1~9`、`F1~F12`、`Insert/Home/Delete` 以及 `Ctrl/Alt/Shift` 组合修饰键（含向导模式 `Ctrl+F1..F4` 采样热键）。
- **自动分配与固化**：修改项入表时自动按序分配空闲的小键盘热键（如 NumPad 1、NumPad 2），并且热键绑定会随着 `.utt` 工程表一同保存和重新导入。

### 11. 生命值自动回填模块（GodModeGuardian）
- **动态双轨联动**：同时追踪当前生命值（`Current HP`）与最大生命值（`Max HP`）。
- **骤降保底回填**：支持配置触发阈值（如 95%），角色受到高额伤害时触发基准值回填。
- **受击状态锁定**：支持可选绑定角色受击状态位或计时器，持续写入指定数值。

### 12. 单体目标追踪与状态修改引擎（TargetSentinel）
- **动态多级指针锁定追踪**：追踪游戏内“当前锁定目标（Lock-on Target）”或准星所对实体的基地址与生命值。
- **防误伤保护（Suicide Prevention）**：内置玩家自身基地址比对，当检测到目标指针指向本地玩家自身时，拦截修改并发出告警。
- **目标修改调度**：
  - **一键修改模式**：在游戏内按下 `NumPad 3`，即时将当前锁定实体的生命值清零；
  - **自动处理模式**：后台自动检测锁定目标并在命中时执行修改。

### 13. 桌面修改器前端（trainer-app）
- 基于 `eframe` / `egui` 构建的原生 Windows 桌面界面，支持顶部切换 **属性向导模式** 与 **专家模式**。
- **界面纯文本规范**：严格遵守无 Emoji 规范，所有交互控件、说明与状态信息均采用专业、克制的纯文本标签。
- **目标选择与只读检查**：支持进程枚举、架构/指针宽度识别、引擎探测徽章展示。
- **模块与指针工具**：模块基址计算、多级指针路径配置与结构化寻址预览。
- **编解码仿真器**：输入展示值仿真查看内存物理十六进制字节串与解码验证。
- **内存扫描控制台**：支持精确值、变动、未变、增加、减少等扫描条件，候选结果列表分页展示。
- **常驻地址监视与锁定列表（Watch & Freeze List）**：支持静态地址与动态指针链入表，支持备注编辑、当前值刷新与固定目标值锁定（Freeze），每项支持下拉改绑快捷热键。
- **工程表管理控制台**：支持将当前修改项固化进工程列表、支持指定路径导出/导入工程文件、应用至当前游戏。
- **特征码与补丁控制台**：提供带通配符的 AOB 搜索与自动识别指令长度（通过 `InstructionDecoder`）的 NOP 注入/还原控制面板（热键绑定 `F9~F12`）。
- **战斗辅助面板**：数值锁定守护开关（F2）、单体目标追踪监视器与目标数值修改控制台。

---

## 模块结构

```text
UniversalTrainer/
├── crates/
│   ├── trainer-core/      # 核心契约、Native 内存访问、指针链、编解码、指针扫描、引擎探测、高频守护、Detour、AOB补丁、全局热键
│   ├── speedhack-agent/   # 独立进程内时间倍率拦截代理 DLL 与 IPC 通信端
│   ├── ce-backend/        # CE 运行时受控适配层（UTB7 帧协议、当前用户 SID 窄 ACL 管道、TypedBridgeClient）
│   ├── trainer-app/       # 桌面 GUI 修改器前端
│   ├── helper-target/     # 自有 x64 内存测试目标进程
│   └── ce-typed-probe/    # 端到端自动化受控探针
├── docs/                  # 架构决策 (ADR)、验证矩阵、路线图与许可证报告
├── scripts/               # 验证与探针辅助脚本
├── Cargo.toml             # Workspace 根配置
├── ARCHITECTURE.md        # 系统深度架构与技术设计文档
├── FILE_MAP.md            # 完整文件树与模块职责映射
└── agent.md               # 协作者接手与维护指南
```

---

## 构建与运行

### 环境要求
- Windows 10 (1709+) 或 Windows 11 x64
- Rust 工具链：`1.96.0` (`stable-x86_64-pc-windows-msvc`)
- Visual Studio C++ 生成工具 (MSVC)

### 常用命令

```powershell
# 运行工作区全部单元与集成测试 (125 个测试)
cargo test --workspace

# 执行严格代码静态检查 (0 警告基线)
cargo clippy --workspace --all-targets --all-features -- -D warnings

# 代码格式化检查
cargo fmt --all -- --check

# 构建 Release 优化二进制
cargo build --workspace --release
```

编译产物位于 `target/release/`：
- `trainer-app.exe`：修改器桌面主程序 (内嵌 UAC requireAdministrator 清单)；
- `speedhack_agent.dll`：时间倍率注入代理；
- `helper-target.exe`：供测试验证使用的目标进程。

---

## 安全与合规边界

1. **纯用户态单机工具**：本项目不包含驱动级反作弊对抗、内核隐藏、未签名驱动加载（BYOVD）或 PatchGuard 绕过代码。如果目标进程属于受系统/驱动严密保护的进程，系统将直接报告不支持并保持 fail-closed。
2. **Cheat Engine 许可证隔离**：Cheat Engine 核心源码包含权利保留与混合许可条款。**本项目严禁将 CE 运行时二进制随产品打包对外再分发**。受控的 CE worker 仅限开发者在本地隔离研究环境中自行编译使用。

# UniversalTrainer 技术架构决策记录 (ADR)

> 状态：现行有效  
> 适用版本：0.1.0+  
> 编写规范：遵循事实优先、技术可行性分析与权衡记录原则，杜绝无测试依据的性能宣传词。

---

## 目录

- [ADR-001: 基于 iced-x86 的自研 x86_64 Detour 与 1:N 指令重定位](#adr-001-基于-iced-x86-的自研-x86_64-detour-与-1n-指令重定位)
- [ADR-002: SpeedHack 时钟域分离与显式入口启动流程](#adr-002-speedhack-时钟域分离与显式入口启动流程)
- [ADR-003: 强制管理员权限清单与纯用户态安全边界](#adr-003-强制管理员权限清单与纯用户态安全边界)
- [ADR-004: 数值编解码规则与物理存储类型正交解耦](#adr-004-数值编解码规则与物理存储类型正交解耦)
- [ADR-005: 有界反向 BFS 指针扫描与资源预算控制](#adr-005-有界反向-bfs-指针扫描与资源预算控制)
- [ADR-006: IL2CPP 版本化布局配置与静态偏移解耦](#adr-006-il2cpp-版本化布局配置与静态偏移解耦)
- [ADR-007: MemoryBackend 抽象特征隔离 Native 与 CE 双后端](#adr-007-memorybackend-抽象特征隔离-native-与-ce-双后端)

---

## ADR-001: 基于 iced-x86 的自研 x86_64 Detour 与 1:N 指令重定位

### 1. 背景与上下文

在 Windows x86_64 环境下，外部修改器拦截目标进程函数入口主要有三种方式：
1. **直接导入第三方 C 库（如 MinHook / Microsoft Detours）**：通过 C-FFI 绑定调用。
2. **传统 Code Cave 覆写**：在空白代码段写入简单绝对跳转，未对截断指令作细致指令边界和重定位分析。
3. **基于纯 Rust 指令解码器自研 Detour 引擎**：使用 `iced-x86` 解码指令前缀，精确重定位前导指令（Preamble）。

### 2. 决策

UniversalTrainer 采用 **方案 3**：基于 `iced-x86` 实现用户态 Inline Detour 引擎，由以下模块协同工作：
- `InstructionDecoder`：严格按照 x86_64 指令边界反汇编，至少提取 5 字节（rel32）或 14 字节（abs64）前导指令。
- `InstructionRelocator`：通过 `BlockEncoder` 处理 RIP 相对寻址与分支指令重定位，允许 1 条原始指令展开为 N 条重定位指令（如短条件跳转展开为近条件跳转）。
- `TrampolineManager`：在目标地址 ±1.75GB 范围内分配可读可写可执行（PAGE_EXECUTE_READWRITE）跳板页，降低 rel32 溢出概率。
- `ScopedThreadSuspender`：在补丁写入期间挂起目标进程中除当前线程以外的所有线程，并读取线程上下文验证 RIP 未处于即将被修改的指令区间内。

### 3. 技术权衡

| 考虑维度 | 自研 iced-x86 方案 | MinHook / Detours FFI |
|---|---|---|
| **Rust 类型安全** | 统一采用 `Result<T, PatchError>` 与 RAII 守卫 | 依赖裸指针与 C 回调，错误跨 FFI 传递容易丢失上下文 |
| **重定位透明度** | 输出详细 `RelocationReport`，记录原始与重定向 IP/目标 | 黑盒处理，难以在宿主端审计指令位移差异 |
| **依赖与交叉编译** | 纯 Rust 依赖，Cargo 原生构建 | 依赖外部 MSVC C/C++ 工具链与静态库链接 |
| **工程复杂度** | 较高，需自行处理线程挂起竞争、RIP 碰撞与回滚 | 较低，上游成熟实现 |

### 4. 约束与实施规则

- **Relay 与 JMP 长度明确**：绝对跳转机器码长度为 14 字节（`FF 25 00 00 00 00 <8-byte-target>`），跳板内存槽位按 16 字节对齐分配。
- **重定位校验**：重定位前后必须通过 `RelocationReport` 确认内存与分支偏移计算无符号溢出；重定位失败必须完整回滚，严禁退化为盲目复制裸字节。

---

## ADR-002: SpeedHack 时钟域分离与显式入口启动流程

### 1. 背景与上下文

游戏变速器（SpeedHack）通常通过挂钩系统时间 API（如 `QueryPerformanceCounter`、`GetTickCount64`、`timeGetTime` 等）缩放返回增量。以往实现中存在两项常见隐患：
1. 在 `DllMain` 的 `DLL_PROCESS_ATTACH` 事件中直接调用 `CreateThread` 启动命名管道 IPC 监听，违反 Windows 动态链接库最佳实践，可能在持有 Loader Lock 期间引发死锁。
2. 将所有时钟源视为同一种无状态线性计数器，在频繁调整倍率或时间源不同步时引发单调递增断裂（时钟倒流或突跳）。

### 2. 决策

UniversalTrainer 采取以下工程重构：
1. **DllMain 极简化**：`speedhack-agent.dll` 的 `DllMain` 仅执行最基本的返回值初始化，不创建线程，不执行复杂同步操作。
2. **显式导出函数与远程线程启动**：导出 `SpeedHack_StartIpcServer(LPVOID)`，主程序在 `CreateRemoteThread` 调用 `LoadLibraryW` 成功后，再次通过 `CreateRemoteThread` 调用该导出函数启动 IPC 服务。
3. **时钟域（ClockDomain）严格分类**：
   - `HighResolutionMonotonic`：QPC 高精度单调时钟，独立维护锚点映射：  
     $$\text{VirtualTime} = \text{AnchorVirtual} + (\text{RawCurrent} - \text{AnchorRaw}) \times \text{SpeedFactor}$$
   - `SystemUptime`：`GetTickCount` / `GetTickCount64`，单独维护以毫秒为单位的虚实映射。
   - `MultimediaUptime`：`timeGetTime`，通过多媒体时钟独立锚点处理。
   - `InterruptTime` / `UnbiasedInterruptTime`：中断时间。
   - `WallClock`：禁止挂钩修改系统绝对墙上时钟（如 `GetLocalTime` / `GetSystemTime`），防止安全凭据与网络校验失效。

### 3. 技术权衡

- **优势**：彻底消除注入阶段的 Loader Lock 死锁风险；倍率动态切换时严格保证虚假时间的单调非递减性。
- **代价**：注入流程增加一次远程线程调用（`call_remote_export`），需要注入器具备查询远程模块导出表或本地基址换算的能力。

---

## ADR-003: 强制管理员权限清单与纯用户态安全边界

### 1. 背景与上下文

修改器操作 Windows 目标进程内存涉及 `OpenProcess`、`VirtualAllocEx`、`WriteProcessMemory`、`CreateRemoteThread` 等 API。若程序以标准用户权限启动，将因权限不足无法获取必要句柄。部分同类工具试图通过提供无 UAC 降级模式，或试图引入内核漏洞利用驱动（BYOVD）突破系统安全边界。

### 2. 决策

UniversalTrainer 坚持以下不可逾越的原则：
1. **嵌入 UAC Manifest**：在 `crates/trainer-app/build.rs` 中嵌入 MSVC 链接器指令 `/MANIFESTUAC:level='requireAdministrator' uiAccess='false'`。程序启动时强制由 Windows 系统弹出提权对话框。
2. **拒绝降级运行**：若用户拒绝提权，程序由系统直接拒绝启动，绝不提供普通权限降级模式。
3. **纯用户态与 Fail-Closed**：
   - 严禁引入任何内核驱动或带有已知漏洞的第三方签名驱动（BYOVD）。
   - 严禁尝试绕过 Windows PatchGuard、DSE 或受保护进程（PPL / Protected Process Light）限制。
   - 遇到受保护反作弊进程直接报告操作受限，执行 Fail-Closed，绝不引入不稳定提权代码。

### 3. 最小权限实施

即使主程序拥有管理员令牌，在打开目标进程时仍遵循最小权限原则：
- 内存扫描与静态分析：申请 `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ`。
- 数值写入与锁定：增补 `PROCESS_VM_WRITE | PROCESS_VM_OPERATION`。
- DLL 注入与线程创建：按需增补 `PROCESS_CREATE_THREAD`。

---

## ADR-004: 数值编解码规则与物理存储类型正交解耦

### 1. 背景与上下文

游戏中的逻辑数值与其内存实际存储格式存在多种对应关系：
- 现实逻辑值（如金币 100）可能以 4 字节整数 `i32` 存储，也可能以浮点数 `f32`、定点缩放（`value * 10`）、异或加密（`value ^ key`）或 BCD 码存储。
- 若将存储类型与表现形式混杂（例如在枚举中声明 `I32Xor`、`F32Scaled`），会导致排列组合爆炸，使扫描、冻结和编辑模块的代码急剧膨胀。

### 2. 决策

UniversalTrainer 确立 `StorageType` 与 `CodecRule` 正交解耦架构：
1. **`StorageType`**：仅代表目标进程中的物理内存占用形态：
   - `I8`, `I16`, `I32`, `I64`, `U8`, `U16`, `U32`, `U64`, `F32`, `F64`。
2. **`CodecRule`**：定义显示数值与底层内存数值之间的变换规则：
   - `Identity`：原始字节直接映射。
   - `Xor32 { mask }` / `Xor64 { mask }`：32/64 位定宽异或掩码（兼容整型与 IEEE 754 浮点位模式）。
   - `Linear { scale, offset }`：线性变换（$\text{memory} = \text{scale} \times \text{display} + \text{offset}$）。
3. **编解码契约与边界防护**：
   - `ValueCodec::encode(&self, value: &NumericValue) -> Result<Vec<u8>, CodecError>`
   - `ValueCodec::decode(&self, raw: &[u8]) -> Result<NumericValue, CodecError>`
   - 编解码器严格拦截 `NaN`、`Infinity`、无符号整型下溢（负数输入）、数值截断溢出以及非法缩放因子（非有限或 `scale == 0.0`）。

---

## ADR-005: 有界反向 BFS 指针扫描与资源预算控制

### 1. 背景与上下文

基于静态基址寻找动态多级指针链（Multi-level Pointer Chain）是逆向工程的核心任务。暴力全内存深度优先搜索极易引发指数级路径爆炸，造成内存耗尽（OOM）或扫描器假死。

### 2. 决策

UniversalTrainer 实现基于有界反向广度优先搜索（Bounded Reverse BFS）的指针扫描算法，并强制引入 `PointerScanBudget`：
1. **反向寻址**：从目标动态地址（Resolved Address）出发，向基址方向反查各级候选指针。
2. **三维资源预算守卫**：
   - `max_candidates_per_level`（默认 50,000）：每层扩展的候选指针上限，超出即自动截断并产生警告。
   - `max_memory_bytes`（默认 4GB）：扫描过程临时存储上限。
   - `max_duration_ms`（默认 60,000ms）：单次扫描最长允许耗时，超时主动中止。
3. **模块对齐与基址归属**：所有终止指针必须归属于目标进程有效主模块或已加载动态库，禁止将瞬态堆地址作为指针链基址。

---

## ADR-006: IL2CPP 版本化布局配置与静态偏移解耦

### 1. 背景与上下文

Unity IL2CPP 编译后的二进制文件中，运行时元数据（如 `Il2CppClass`、`Il2CppType` 等）内部结构偏移随 Unity 主版本（Unity 2018 / 2019 / 2020 / 2021 / 2022 / 2023 / 6000）不断演进。  
硬编码单一偏移（例如将 x64 下 `Il2CppClass.static_fields` 固定为 `0xB8`）在面对不同版本引擎编译的游戏时必然导致指针解析错位。

### 2. 决策

UniversalTrainer 引入版本化布局配置机制：
1. **`Il2CppLayoutProfile`**：显式声明特定引擎版本下的结构体字段偏移：
   - `static_fields_offset`
   - `type_definition_offset`
   - `generic_class_offset`
2. **预置配置与外部扩展**：
   - `default_x64`：对应现代 Unity 常见 64 位偏移（`0xB8`）。
   - `default_x86`：对应 32 位 Unity 偏移（`0x5C`）。
   - 支持通过 JSON/TOML 配置注入指定 Unity 次版本的差异偏移，严禁在业务逻辑中裸写硬编码数值。

---

## ADR-007: MemoryBackend 抽象特征隔离 Native 与 CE 双后端

### 1. 背景与上下文

UniversalTrainer 同时支持基于原生 Win32 API 的独立后端（Native Backend）与通过命名管道受控连接 Cheat Engine 的后端（CE Backend）。以往两套后端存在各自独立的读写调用接口，导致上层 UI 与自动化功能需要编写大量分支判断。

### 2. 决策

定义统一的底层内存访问抽象特征 `MemoryBackend`：
```rust
pub trait MemoryBackend: Send + Sync {
    fn read_memory(&self, address: Address, size: usize) -> Result<Vec<u8>, CoreError>;
    fn write_memory(&self, address: Address, data: &[u8]) -> Result<(), CoreError>;
    fn first_scan(&self, request: &ScanRequest) -> Result<(), CoreError>;
    fn next_scan(&self, filter: NextScanFilter, value: Option<&str>) -> Result<(), CoreError>;
    fn cancel_scan(&self) -> Result<(), CoreError>;
}
```

- **职责边界**：
  - `NativeBackend`：位于 `trainer-core/src/native_backend.rs`，持有目标进程 `OwnedHandle`，执行原生分块扫描、增量筛选、`ValueCodec` 变换及内存读写，并向桌面 UI 提供分页结果接口。
  - `CeBackend`：通过已审查的命名管道协议（UTB7）向受控 CE worker 发送结构化查询与控制指令。
- **上层解耦**：冻结控制器、指针扫描器与特征码扫描引擎仅依赖 `MemoryBackend` 特征，不感知具体通信细节。

# UniversalTrainer 系统架构与深度技术设计 (ARCHITECTURE)

本文档阐述 UniversalTrainer 的核心架构理念、分层设计、内存与指针模型、数值编解码机制以及引擎适配方案。

---

## 一、 系统总体架构与分层设计

系统的核心设计原则是：**进程访问、内存读写、地址解析、数值转换与引擎运行时解析各层相互独立、正交解耦**。

```mermaid
flowchart TD
    subgraph UI_Layer["1. 表现展示层 (trainer-app)"]
        GUI["egui / eframe Windows 桌面界面"]
        ProcessUI["进程选择与状态展示"]
        ResolverUI["基址解析与指针链预览"]
        CodecUI["数值编解码仿真器"]
        ScanUI["内存扫描控制台"]
        WatchUI["监视与锁定列表 (Watch & Freeze List)"]
        GUI --> ProcessUI
        GUI --> ResolverUI
        GUI --> CodecUI
        GUI --> ScanUI
        GUI --> WatchUI
    end

    subgraph Backend_Trait["2. 统一后端接口抽象 (MemoryBackend Trait)"]
        MB["pub trait MemoryBackend<br/>(read_memory, write_memory, first_scan, next_scan, cancel_scan)"]
    end

    subgraph Core_Layer["3. 核心领域与算法层 (trainer-core Native Backend)"]
        direction TB
        ProcessMgr["ProcessManager<br/>(ToolHelp 快照 / IsWow64Process2 / ERROR_BAD_LENGTH 重试)"]
        ArchModel["架构与指针模型<br/>(TargetArchitecture / TargetPointerWidth)"]
        NativeScan["NativeBackend<br/>(精确/未知初扫 / 二次过滤 / 分页)"]
        PointerEngine["结构化指针链<br/>(PointerPath / AddressTarget)"]
        CodecEngine["数值编解码器<br/>(ValueCodec: StorageType + CodecRule)"]
        ScannerEngine["自动指针扫描引擎<br/>(PointerScanner: Bounded BFS + Budget)"]
        EngineDetect["引擎特征探测<br/>(EngineDetector / Il2CppClassLocator / LayoutProfile)"]
    end

    subgraph Backend_Layer["4. 后端受控桥接层 (ce-backend)"]
        CeBackendGate["CeBackend 门禁 (Provenance 校验)"]
        TypedClient["TypedBridgeClient (Protected DACL 管道)"]
        UTB7Frame["UTB7 二进制帧协议 (命令白名单)"]
        CeBackendGate --> TypedClient --> UTB7Frame
    end

    subgraph Target_Layer["5. 目标与隔离环境"]
        Worker["Cheat Engine 7.5 Worker<br/>(普通用户态 / 无 UAC asInvoker / -UTBRIDGE)"]
        TargetProcess["Windows 目标游戏进程<br/>(x64 原生 或 x86 WOW64)"]
    end

    UI_Layer --> Backend_Trait
    Backend_Trait --> Core_Layer
    Backend_Trait --> Backend_Layer
    Core_Layer --> TargetProcess
    Worker -->|OpenProcess / ReadProcessMemory| TargetProcess
```

---

## 二、 核心机制技术解析

### 1. 目标架构与指针宽度一等公民模型

#### 架构边界与技术问题
64 位修改器在读取 32 位（WOW64）目标进程时，若直接使用宿主机的 64 位指针类型解释目标内存，会导致读取了相邻的脏数据或高位未清零，造成地址计算严重偏差。

#### 解决方案
UniversalTrainer 将指针宽度提升为一等公民 `TargetPointerWidth`：

```rust
pub enum TargetPointerWidth {
    Bits32, // 目标为 32 位 (WOW64)
    Bits64, // 目标为 64 位原生
}
```

- **统一载体与物理截断**：内存地址在内部统一使用 `u64` 存储。当目标进程为 `Bits32` 时，任何从目标进程内存读取的指针必须显式执行 `ptr & 0xFFFF_FFFF` 截断，强制丢弃高 32 位脏数据。
- **合法地址空间上限**：
  - `Bits32`：最大合法物理地址为 `0xFFFF_FFFF`（4 GiB）；
  - `Bits64`：最大合法物理地址限制在 Windows x64 典型用户态虚拟地址空间上限 `0x7FFF_FFFF_FFFF`。
- **架构精确判定**：
  `IsWow64Process2` 在目标非 WOW64 时 `pProcessMachine` 会返回 `IMAGE_FILE_MACHINE_UNKNOWN`，此时必须读取 `pNativeMachine`（若为 `AMD64` 则判定为原生 x64）。
- **快照高并发重试**：
  64 位调用者快照 32 位 WOW64 模块列表时，若目标正在加载 DLL，`CreateToolhelp32Snapshot` 可能返回 `ERROR_BAD_LENGTH`（24）。系统内置 5 次退避重试循环保证枚举成功率。

---

### 2. 结构化多级指针链（PointerPath）与动态重定位

#### 寻址表示结构化
摒弃含糊的多层括号表达式，统一采用结构化数据结构：

```rust
pub struct PointerPath {
    pub module_name: String,
    pub base_rva: u64,
    pub offsets: Vec<i64>,
}
```

#### 严格解引用语义
寻址过程严格遵循以下状态迁移：

```text
Initial_Address = Module_Base + Base_RVA
    ↓ 校验合法性 (ValidAddress)
Current = Initial_Address
    ↓ 循环对于每个 Offset:
    Read_Pointer(Current, TargetPointerWidth)
    ↓ 空指针校验: if ptr == 0 => Err(NullPointer)
    ↓ 截断与范围校验: if !is_valid(ptr) => Err(InvalidAddress)
    Current = ptr + Offset
    ↓ 溢出与范围校验: if !is_valid(Current) => Err(InvalidAddress)
    ↓ 
返回最终字段绝对物理地址 (Final Target Address)
```

#### 动态指针追踪价值
在监视列表项 [`WatchEntry`](crates/trainer-core/src/lib.rs) 中，地址目标支持静态与动态双模式：
- 若绑定 `AddressTarget::Dynamic(PointerPath)`，即使目标游戏发生**场景切换、关卡重新加载或游戏彻底重启**，每次刷新都会重新从模块基址沿着指针链解引用，自动锁定变量的新物理地址，彻底解决单机游戏动态内存漂移问题。

---

### 3. 数值编解码层（ValueCodec）与扫描加速

#### 正交解耦模型
将数值处理抽象为两个正交维度：
1. **存储类型（`StorageType`）**：定义物理内存上的字节尺寸（`I8/I16/I32/I64`, `U8/U16/U32/U64`, `F32/F64`）；
2. **编解码规则（`CodecRule`）**：
   - `Identity`：原始字节直接映射；
   - `Xor32 { mask }` / `Xor64 { mask }`：异或掩码转换（对整型值与浮点 IEEE 754 二进制位进行无符号异或）；
   - `Linear { scale, offset }`：线性数值变换 $y = ax + b$（存储值与展示值之间的放大比率与偏置）。

#### 扫描物理预编码加速
对于带编码的数值（如金币实际以 `value ^ 0x5A5A` 存放）：
- **传统劣质方案**：将全内存所有数据全部拉到客户端，由客户端逐字节解码后再对比。这种方案需要传输数十 GB 内存，导致严重卡顿。
- **UniversalTrainer 方案**：
  在发起 Exact Scan 前，由 [`ScanRequest::encoded_scan_value`](crates/trainer-core/src/lib.rs) 将用户输入的展示值通过 `ValueCodec::encode` 预先计算出**物理内存存储的实际字节**，直接将物理值传递给底层扫描核心。扫描核心直接对物理字节进行内存比对，无需在扫描循环内部逐个执行编解码运算，完成后再通过 `ValueCodec::decode` 解码为展示值。

---

### 4. 有界自动多级指针扫描算法（PointerScanner）

为了解决全内存自动指针扫描中极易出现的组合爆炸和死循环问题，`PointerScanner` 采用了**严格有界反向广度优先搜索（Bounded Reverse BFS）**，并内置 `PointerScanBudget` 资源预算守卫（控制单层候选集上限 `max_candidates_per_level`、内存扫描总上限 `max_memory_bytes` 与超时阈值 `max_duration_ms`）：

```mermaid
sequenceDiagram
    participant U as 扫描发起端
    participant PS as PointerScanner
    participant M as 目标内存块集合

    U->>PS: scan(target_address, config)
    loop 每层深度 Depth 1..=max_depth
        PS->>PS: 检查 cancel_token 标志 (支持随时中断)
        PS->>M: 在全可读内存块中按 pointer_alignment 步进扫描
        Note over PS,M: 查找: slot_value <= target && (target - slot_value) <= max_offset
        alt 槽位地址落在 allowed_modules 内
            PS->>PS: 命中基址根！构建完整 PointerPath 存入结果
        else 槽位地址为动态堆地址 (且 depth < max_depth)
            PS->>PS: 将该槽位地址作为下一轮的待寻址目标
        end
        PS-->>U: 触发进度回调 (Depth, Paths_Found, Candidates)
    end
    PS->>U: 返回结果集 (<= max_results)
```

#### 有效候选路径二次验证（`filter_paths`）
游戏换场景或使用控制台命令改变目标地址后，调用 `filter_paths`：并发测试所有候选路径，仅保留能够准确解析出当前已知最新目标地址的路径，有效剔除瞬态失效路径。

---

### 5. 游戏引擎特征适配机制

#### 自动引擎指纹识别（EngineDetector）
`trainer-app` 在附加目标进程后，通过分析加载的模块表特征，自动建立引擎适配上下文：
- 识别 `mono.dll` / `mono-2.0-bdwgc.dll` $\rightarrow$ 启用 Mono 上下文；
- 识别 `GameAssembly.dll` $\rightarrow$ 启用 IL2CPP 上下文；
- 识别虚幻引擎相关 DLL $\rightarrow$ 启用 Unreal Engine 上下文。

#### Unity IL2CPP 运行时对象定位链路与版本化布局
IL2CPP 将 C# 类元数据编译为了 C++ 原生数据结构。其静态单例寻址依赖 `Il2CppClass` 的结构偏移：

```text
GameAssembly.dll + Class_RVA
    ↓ deref
指向目标 Il2CppClass 结构体
    ↓ + static_fields 偏移 (依据 Il2CppLayoutProfile：默认 x64 为 0xB8, x86 为 0x5C，支持自定义与版本化配置)
指向类的静态变量内存池
    ↓ deref + 静态单例字段偏移 (Singleton_Offset)
获取单例堆对象实例物理指针 (Target Instance Pointer)
    ↓ deref + 实例字段偏移 (Instance_Field_Offset)
目标生命值/金币物理虚拟地址
```

`Il2CppClassLocator::build_singleton_field_path_with_profile` 基于版本化布局配置 `Il2CppLayoutProfile`，支持针对不同 Unity 引擎版本与元数据定义灵活调整，并在静态字段尚未初始化（指针为 0）时识别未构造状态，避免误报内存破坏。

#### Unity Mono 适配路线定论
- **已否决路线（纯外部读取 API）**：`mono_assembly_foreach` 等函数需要函数指针回调，无法在外部无注入环境下跨进程执行。
- **确立路线（路线 A：辅助注入 DLL + 命名管道）**：
  若后续版本需要提取完整的动态类型树，必须采用成熟的 `MonoDataCollector` 机制（将微型采集器 DLL 注入目标进程，并在目标内部创建 `\\.\pipe\cemonodc_pid<PID>` 专属管道进行结构反射查询）。

---

### 6. 属性扫描向导与启发式置信度系统 (Wizard System)

#### 需求场景与设计目标
传统内存修改工具（如 Cheat Engine）要求玩家理解内存对齐、整数有符号/无符号位宽、IEEE 754 单/双精度浮点数、十六进制基地址和指针多级偏移等底层逆向概念。

UniversalTrainer 在表现层与领域层引入**属性扫描向导模式**，封装底层技术细节：

```mermaid
flowchart LR
    A["选择属性预设<br/>(血量/移速/攻速/金币)"] --> B["输入当前数值<br/>(多类型并发扫描)"]
    B --> C["游戏内动作驱动筛选<br/>(减少/增加/未变动)"]
    C --> D["启发式置信度打分<br/>(对齐+物理范围约束)"]
    D --> E["数值锁定<br/>(加入常驻监视表)"]
```

#### 核心机制
1. **属性语义模板（`AttributePreset`）**：
   - 映射现实游戏属性（如生命值、移动速度、攻击间隔/冷却、金币资源）；
   - 内置物理合理性区间（例如移动速度通常在 `(0.01..=500.0)` 之间，生命值在 `(0.0..=100_000_000.0)` 之间）；
   - 提供参考修改数值（生命值 `999999`，移速 `15.0`，冷却 `0.05`，金币 `99999999`）。
2. **多类型并发探索**：
   - 普通玩家不知道血量是 `Int32` 还是 `Float32`。向导模式自动按预设关联的候选类型列表并发生成并检索，彻底免除玩家猜测类型的心理负担。
3. **动作驱动筛选（`PlayerAction`）**：
   - 玩家不需要理解什么是“大于上次值”或“小于上次值”，界面直接呈现日常操作语言：
     - `数值减少 (掉血/消耗/花钱)` $\rightarrow$ 映射为 `NextScanFilter::Decreased`；
     - `数值增加 (吃药/拾取/获得)` $\rightarrow$ 映射为 `NextScanFilter::Increased`；
     - `数值未变 (站立不动/静止)` $\rightarrow$ 映射为 `NextScanFilter::Unchanged`。
4. **启发式置信度评分引擎（`SmartCandidate`）**：
   - **基础分**：50 分；
   - **内存对齐奖励**：4 字节对齐 +15 分，8 字节对齐 +10 分；
   - **物理范围约束**：落在该预设合理物理区间 +20 分并附带合规说明，偏离常规区间 -30 分；
   - **动作校验加分**：每通过一次游戏内动作验证二次收敛，置信度持续提高并高亮显示（[高] 95%）。
5. **一键锁定推荐上限数值（Instant Boost & Freeze）**：
   - 筛选出高置信度候选后，点击“锁定推荐值”，无需复杂配置，直接添加到常驻修改器锁定列表中并开启冻结循环，实现即点即用。

---

### 7. 游戏修改工程表与多级指针自动重定向机制 (TrainerTable / Cheat Table)

#### 设计目标
类比 Cheat Engine 的 `.CT` 表，玩家或逆向分析者在找到变量地址和多级指针链后，必须能够将成果固化保存，并在下次启动游戏或切换关卡时一键调用生效，无需重新进行耗时的扫描与逆向。

#### 工程表数据结构
```rust
pub struct TrainerTable {
    pub schema_version: u32,
    pub title: String,
    pub target_process_name: String,
    pub target_architecture: Option<Architecture>,
    pub target_engine: Option<EngineType>,
    pub notes: String,
    pub entries: Vec<TableEntry>,
}
```

#### 多级指针跨场景自动重定向原理（`resolve_all`）
- 静态绝对地址在单机游戏重启或由于 ASLR 重新加载后必然失效；
- 因此工程表优先固化 `AddressTarget::Dynamic(PointerPath { module_name, base_rva, offsets })`；
- 当玩家加载工程表并点击“一键应用至当前游戏”时，系统调用 `resolve_all`：
  1. 枚举目标游戏当前的全部加载模块，提取目标主模块（如 `GameAssembly.dll`）的最新物理基地址；
  2. 加上 `base_rva` 计算一级指针地址；
  3. 逐级在目标内存中解引用并累加各级偏移；
  4. 自动绑定并算出最新运行态的真实物理内存地址，写入活动监视与锁定列表，立即使修改和冻结生效！

---

### 8. 后台常驻高频数值锁定守护架构 (FreezeController / FreezeDaemon)

#### 单次写入的局限性
单机游戏中，许多变量（如当前血量、耐久度、弹药量、坐标）在每帧的物理循环或脚本逻辑中都会被游戏引擎重新计算覆盖。单纯通过单次 `WriteProcessMemory` 写入一个新数值，极易在数毫秒内被游戏自身逻辑重置还原。

#### 守护架构实现
1. **独立后台守护线程**：脱离 UI 刷新率，后台工作线程以可配置的高频周期（默认 50ms）常驻循环；
2. **动态重解引用与地址冲突检测**：对于动态 `PointerPath` 目标，每个周期自动调用模块与指针链解析，若目标换关卡或指针暂时失效则平滑跳过；写入前对已解析出的物理地址执行冲突检测（防止不同条目覆写同一地址并记录 `address_conflicts` 遥测）；
3. **健康度统计与进程存活探测**：原子维护 `successful_writes`、`failed_writes` 与 `address_conflicts`；当连续写入失败超过阈值时主动探测目标进程是否存活，若目标已退出则自动终止守护线程释放句柄，避免产生僵尸线程。

---

### 9. 特征码扫描与动态代码补丁架构 (AOB Pattern Scanner & CodePatch)

#### 纯数据修改的局限
很多单机游戏（尤其是具备复杂实体组件架构或 JIT 编译的游戏）中，不同怪物的血量和玩家共用同一个数据结构。如果直接修改数据，可能导致所有怪物也拥有无限生命；或者指针层级极深、更新频繁导致多级指针难以稳定工作。

#### 代码补丁方案
1. **AOB 特征码扫描（Array of Bytes Pattern Scanner）**：
   - 提取对特定字段执行扣减指令（例如 `sub [rax+0x18], ecx`）的代码特征字节；
   - 支持带 `??` 通配符的十六进制字符串解析（如 `48 89 5C 24 ?? 57 48 83 EC`）；
   - 在目标进程可执行代码段中高速匹配定位目标指令物理虚拟地址；
2. **安全内存保护切换与 NOP 补丁**：
   - Windows 默认代码段具备 `PAGE_EXECUTE_READ` 保护，不可直接写入；
   - 调用 `VirtualProtectEx` 临时切换为 `PAGE_EXECUTE_READWRITE`；
   - 写入对应长度的 `0x90` (x86/x64 NOP 指令) 或自定义跳转桩，屏蔽伤害扣减；
   - 立即将内存保护属性还原为原样，避免触发页保护异常；
   - 保存原始指令字节，支持随时一键完全还原。

---

### 10. 全局热键调度与边沿检测机制 (HotkeyDispatcher & Edge Trigger)

#### 体验核心与免切屏需求
成熟商业修改器（风灵月影、WeMod）最核心的交互优势在于全屏游戏免切屏。玩家在游戏内全神贯注战斗时，通过按数字小键盘 `NumPad 1` 或 `F1` 即可即时切换功能。

#### 边沿检测架构
1. **无感后台轮询**：
   - 独立的 30ms 轮询线程，调用 Windows 原生 `GetAsyncKeyState`；
   - 不捕获/吞掉（eat）物理按键，保证游戏原生输入不受干扰；
2. **纯逻辑边沿检测状态机（`HotkeyTracker`）**：
   - 判定 `is_currently_active && !was_previously_active` 严格上升沿；
   - 避免长按按键时造成每 30ms 疯狂连发反转；
   - 严格匹配修饰键 `Ctrl / Alt / Shift`；
3. **与 UI 和守护引擎联动**：
   - UI 线程每帧通过无锁通道 `drain_events()` 拉取热键触发事件；
   - 即时反转条目的 `frozen` 锁定状态，下一毫秒自动同步至 `FreezeDaemon` 生效；
   - 快捷键配置完全融入 `TableEntry` 与 `.utt` 工程表持久化。

---

### 11. 高级双轨无限生命与伤害免疫守护架构 (GodModeGuardian)

#### 常见数值锁定的失效场景
普通修改器的数值锁定（不断写回固定血量值）在面对以下三种情况时会直接失效：
1. **单帧超额致命伤害**：单次伤害大于当前血量，同一帧内触发死亡回调；
2. **血量上限动态变动**：角色升级、吃药或穿脱装备导致 Max HP 改变，固定数值导致溢出重置或截断；
3. **物理碰撞/坠落扣血**：某些引擎按百分比或环境致命体积（Kill Volume）结算。

#### 守护架构机制
1. **双轨生命动态联动**：同时解析当前生命与最大生命两级指针，始终以真实的当前最大生命值为上限；
2. **骤降保底回填（Safety Threshold）**：设定触发阈值（如 95%），只要当前血量低于安全线，立即触发基准值回填；
3. **无敌帧计时器状态锁定**：持续锁定角色的无敌帧倒计时（`i-frames timer`）或受击免疫位，让游戏物理引擎无法命中角色受击框（Hurtbox）。

---

### 12. 单体目标追踪与防自杀一击必杀架构 (TargetSentinel)

#### 传统一击必杀的缺陷与突破
传统修改器试图全局修改伤害乘数，容易造成玩家自身受到同样倍率伤害致死；直接搜索怪物血量又面临动态怪物生成导致的地址频繁失效。

#### 单体目标追踪架构
1. **锁定目标多级指针追踪（Lock-on Target Cache）**：
   - 提取玩家当前视角锁定或准星所对实体的基地址指针；
   - 仅对“正在战斗的目标”生效，避免影响全图其他 NPC 或剧情关键角色；
2. **防误伤与防自杀安全拦截（Suicide Prevention）**：
   - 在执行写 0 前，必须将目标实体地址与本地玩家自身实体地址进行比对；
   - 一旦发现目标指针由于丢失锁定而回落到玩家自身，强制拦截写入并触发告警，保障玩家自身不受误修改；
3. **一键置零与自动写入**：
   - 游戏内热键 `NumPad 3` 即时将目标生命值置零；
   - 自动清零模式下后台线程以 50ms 周期检查，当检测到目标被锁定后将生命值写入为 0。

---

### 13. x86_64 Detour 与指令重定位引擎 (Detour / Trampoline Engine)

#### 传统 Code Cave 的失效场景
传统注入方式简单地将目标函数入口的前 5 字节或固定字节拷贝到远程跳板中执行。在 x86_64 体系下，这存在两个致命问题：
1. **指令边界截断**：x86_64 指令为 1~15 字节变长编码，若直接固定截取 5 字节，极易将 6 字节或更长的指令腰斩，破坏后续指令并导致 CPU 解码崩溃；
2. **RIP-relative 寻址失效**：现代 64 位编译器广泛生成 `[rip + disp32]` 形式的内存读取、全局数据引用和相对分支跳转（CALL / JMP / Jcc）。一旦代码物理地址发生位移，原有的 32 位位移差必然指向错误内存，导致访问越界（STATUS_ACCESS_VIOLATION）。

#### 模块划分与核心处理机制
```mermaid
flowchart TD
    A["目标函数入口地址"] --> B["InstructionDecoder<br/>(按真实 IP 解码，识别 >= 5 字节指令边界)"]
    B --> C["TrampolineManager<br/>(分配目标邻近 +-1.75GB 可执行页)"]
    C --> D["InstructionRelocator<br/>(重新编码 RIP-relative 与相对分支)"]
    D --> E["双向语义一致性校验<br/>(反向反编译验证实际目标物理地址)"]
    E --> F["Trampoline 写入与 FlushInstructionCache"]
    F --> G["DetourPatcher<br/>(挂起其他线程 -> 内存保护切换 -> 原子写入 0xE9 -> 恢复保护 -> 刷新缓存 -> 恢复线程)"]
```

1. **完整指令边界探测（`InstructionDecoder`）**：
   - 使用 `iced-x86` 并在 64 位模式下以目标函数的物理地址作为真实 IP 逐条反编译；
   - 收集累计长度 $\ge 5$ 字节（满足 `0xE9 rel32` 最小补丁尺寸）的完整前导指令，严禁在指令内部切分。
2. **RIP-relative 位移重计算与重编码（`InstructionRelocator`）**：
   - 利用 `iced_x86::BlockEncoder` 针对跳板物理基址重新计算每条指令的 32 位位移；
   - 超出 $\pm 2\text{ GB}$ 限制时立即返回 `DisplacementOutOfRange` 并保持 fail-closed，严禁回退为直接复制；
   - 短条件跳转（rel8）自动扩展为近条件跳转（rel32）；
   - 支持 1:N 指令展开映射，输出详细的指令级审计报告 `RelocationReport`，区分 `RipRelativeMemory`、`RelativeCall`、`RelativeJump`、`ConditionalBranch`、`LoopBranch` 等重定位类型；
   - 重新编码后执行反向解码验证：再次解码并核对每条新指令的引用物理目标与原指令一致。
3. **多线程并发安全、RIP 冲突检测与缓存一致性（`DetourPatcher` / `ScopedThreadSuspender`）**：
   - 利用 ToolHelp 遍历目标进程活跃线程并挂起（排除调用线程自身）；
   - **严格 RIP 指令指针冲突检测**：通过 `GetThreadContext`（`CONTEXT_CONTROL` 标志）检查每个挂起线程的当前 `RIP` 是否落入待覆写的指令字节区间 `[target_address, target_address + patch_size)`；
   - 若检测到碰撞，立即恢复所有已挂起线程并让步休眠（最多重试 5 次）；若持续冲突则终止 Hook 安装并保持 fail-closed，杜绝线程因恢复执行处于半写入状态的代码而产生不可逆的非法指令异常；
   - 内存保护通过 `VirtualProtectEx` 临时切换，写入完成后强制还原；
   - 显式调用 Win32 原生 `FlushInstructionCache` 同步多核 CPU 一级指令缓存；
   - RAII 保证无论成功还是回滚，挂起的线程必定恢复执行，绝不造成死锁；
   - 引入明确的 `HookState` 事务状态机（`Uninstalled` $\rightarrow$ `Preparing` $\rightarrow$ `ThreadsSuspended` $\rightarrow$ `MemoryProtected` $\rightarrow$ `TrampolineReady` $\rightarrow$ `EntryPatched` $\rightarrow$ `Active` $\rightarrow$ `Removing` $\rightarrow$ `Restored` / `Failed`）。

---

### 14. 进程内时间倍率控制架构 (SpeedHack Agent Engine)

#### 核心技术限制与问题
1. **时间倒流与物理引擎异常**：切换倍率时，若简单重设倍率直接乘算总时间，倍率下调会导致虚拟时间倒退，干扰渲染与物理计算；
2. **32 位 / 64 位时钟混用与回绕**：系统运行超过 49.7 天时 `GetTickCount64` 高于 `2^32`，而 `GetTickCount` 与 `timeGetTime` 仅返回 32 位毫秒计数器并会自然回绕，若共用同一基线会导致 32 位通道差值计算归零或跳变；
3. **卸载竞争与悬空引用**：若先清零跳板或释放 Code Cave 再还原目标函数入口，或通过裸指针持有缩放器实例，高并发线程仍在回调中执行时可能触发访问违例（Use-After-Free）；
4. **跨模块 2GB 寻址限制与 Loader Lock 风险**：系统 DLL 常位于高地址，需 14 字节 Relay 绝对跳转中继，且禁止在 `DllMain` 创建线程。

#### 架构与解决方案
```mermaid
flowchart LR
    A["目标时钟 API<br/>(QPC / GTC64 / GTC32 / timeGetTime)"] --> B["5字节 0xE9 跳转"]
    B --> C["16字节 Relay 中继跳板<br/>(jmp [rip+0] 绝对跳转)"]
    C --> D["Detour 回调 + InFlightGuard"]
    D --> E["原函数 Trampoline<br/>(读取物理时钟)"]
    E --> F["TimeScaler 4 独立时钟通道<br/>(Wrap32Tracker + Arc 保活)"]
    F --> D
    D --> G["返回缩放时间给调用方"]
```

1. **数学连续时间映射与独立通道（`TimeScaler`）**：
   - `ClockChannel` 使用显式 `initialized` 布尔标志替代 `base_real == 0` 哨兵值，支持基准为 0；
   - 通过 `qpc_channel`、`tick64_channel`、`tick32_channel` 与 `multimedia_channel` 彻底隔离四类时钟；
   - `Wrap32Tracker` 基于无锁 `AtomicU64` 与有符号 32 位差值将 `GetTickCount` 与 `timeGetTime` 扩展为单调 64 位时间线后再缩放、按低 32 位返回，正确处理跨越 `0xFFFF_FFFF` 回绕与多线程微小乱序。
2. **安全引用与有序排空卸载（`ClockHooks`）**：
   - 回调通过 `RwLock<Option<Arc<TimeScaler>>>` 获取 `Arc<TimeScaler>` 引用并立即释放锁，并用 `IN_FLIGHT_DETOURS` 记录在途回调深度；
   - 卸载时先还原所有函数入口原始字节以截断新流量，等待 `IN_FLIGHT_DETOURS` 排空并挂起目标线程调用 `ScopedThreadSuspender::has_thread_rip_in_ranges` 验证无线程 `RIP` 停留在 Code Cave 后，再清零静态跳板指针并释放可执行页。
3. **严格最小化 `DllMain` 与显式启动**：
   - 导出 `SpeedHack_StartIpcServer(param)` 接收可选 64 位会话令牌（通过 `inject_and_start_speedhack_with_session` 由远程工作线程触发）。

---

### 15. 宿主与 Agent 命名管道 IPC 通信与异步节流

#### 核心设计
1. **40 字节版本化二进制消息头 (`IpcHeader`)**：
   - 固定 40 字节头部：魔数 `0x53504544` ("SPED")、协议版本 1、消息类型、目标 PID、会话鉴权 `session_id`、状态码、浮点倍率以及偏移 36..40 的 `payload_len`（解包时强制限制 `<= MAX_PAYLOAD_SIZE`）。
2. **命名管道安全与超时控制**：
   - `IpcServer::start_with_session` 通过当前进程用户 SID 构造 `D:P(A;;FA;;;<SID>)` 受保护 DACL 限制同账户访问，拒绝其它用户连接并禁止 `session_id == 0` 握手；
   - 服务端与客户端均基于 `FILE_FLAG_OVERLAPPED`、`WaitForSingleObject` 与 `CancelIoEx` 实现确定性 I/O 超时，避免半开或异常对端导致线程永久阻塞。
3. **UI 异步 IPC 工作线程与真实硬件时钟读取**：
   - 桌面端由独立后台线程托管 `ThrottledSpeedController` 并合并高频滑块请求，渲染主线程不直接执行命名管道阻塞 I/O；
   - `read_real_hardware_clocks_all()` 分别通过 `TRAMPOLINE_QPC`、`TRAMPOLINE_GTC64`、`TRAMPOLINE_GTC` 与 `TRAMPOLINE_TIME_GET_TIME` 绕过拦截读取真实硬件时间基准。

---

## 三、 安全与访问控制边界

1. **UAC 管理员提升令牌（`requireAdministrator`）**：
   - 作用：赋予修改器足够的特权访问与目标权限相同的普通管理员级单机游戏。
   - 边界：提权无法突破内核驱动保护或受 Windows PatchGuard 保护的进程。面对受保护目标时，系统统一返回访问拒绝并保持 fail-closed。
2. **最小权限原则**：
   - 内部仅在必要时请求 `PROCESS_QUERY_INFORMATION` 与标准的内存读写权限，避免盲目请求特权掩码。

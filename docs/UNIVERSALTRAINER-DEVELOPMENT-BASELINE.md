# UniversalTrainer 开发基线

> 当前增量：CE 7.5 typed bridge 与 Rust client 已在自有 helper-target 上完成 E2E PASS；许可证/发布仍 NO-GO

> 基线日期：2026-08-28  
> 基线状态：CE IPC/LICENSE AUDIT NO-GO；等待受控 bridge 或书面许可  
> 本轮状态：CE 7.5 x64 source build 与无 UAC Int32 research probe `PASS`；产品 typed bridge/再分发仍 `NO-GO`

## 1. 基线结论

原规格书可以作为项目方向，但不能直接作为实现合同。以下规则作为后续开发的唯一基线：

1. 产品是 Windows x64、离线、面向用户有权分析的本地/单机进程的内存观察与数值实验工具。
2. 第一目标是扫描器的正确性、进程生命周期安全和可重复验证，不是快速扩展 Pointer/AOB/调试器功能。
3. 扫描、筛选和目标进程的内存读写由 Cheat Engine 后端负责；GUI 不直接调用 CE、Win32 内存 API 或 CE 窗口。
4. 任何无法通过正常用户态 `OpenProcess` 获得所需权限的进程均报告“不支持/访问被拒绝”，不提权、不绕过、不隐藏。
5. V0.1 必须先用自有 `helper-target.exe` 完成端到端验收；不能用“能编译”“HTTP/日志成功”或旧二进制替代真实交互证据。

## 2. 范围和不可做事项

### 2.1 V0.1 范围

- Windows 10 1709+ x64、Windows 11 x64。
- x64 UniversalTrainer 进程，目标进程也必须是 x64。
- 进程枚举、连接/断开、退出检测、模块枚举、内存区域枚举。
- `Int32`、`Int64`、`Float32`、`Float64` 的 Exact Scan。
- Unknown Initial Snapshot，以及 `Changed`、`Unchanged`、`Increased`、`Decreased` 筛选。
- 结果分页、Watch List、验证后的写值、限频 Freeze。
- Absolute Address profile、日志、错误模型和自有测试目标。
- CE 后端适配层：`MemScan`、`FoundList`、进度、结果分页和受控的读写/冻结。

### 2.2 明确不做

- 反作弊绕过、驱动/内核隐藏、进程保护绕过、调试器隐藏。
- EAC、BattlEye、Vanguard 等保护机制的规避或对抗。
- 代码注入、远程线程、远程内存分配、汇编补丁、网络游戏服务端篡改。
- 通过模拟鼠标/键盘控制 CE 主窗口、解析 CE 屏幕文字或抓取 CE 非稳定 stdout 作为协议。
- Linux、macOS、ARM64、32 位目标进程。
- Pointer Scanner、AOB、反汇编、Find What Accesses/Writes、插件、脚本、联网、账号和自动更新。

## 3. 工具链和依赖基线

### 3.1 已验证的本地工具链

本轮工作区只读检查结果：

```text
rustc 1.96.0 (ac68faa20 2026-05-25)
cargo 1.96.0 (30a34c682 2026-05-25)
active toolchain: stable-x86_64-pc-windows-msvc
installed targets: x86_64-pc-windows-msvc, x86_64-pc-windows-gnu
```

开发基线固定为：

- Rust toolchain：`1.96.0`。
- target：`x86_64-pc-windows-msvc`。
- Cargo edition：`2024`。
- workspace resolver：`3`。
- `rust-toolchain.toml` 应声明 `rustfmt` 和 `clippy` 组件；该文件在 Phase 0 创建。
- `Cargo.lock` 纳入版本控制；依赖更新必须单独审查并记录，不使用未经审查的 Git 依赖。

`rust-version` 设为 `1.96`。这是为了与当前本地工具链和 eframe 基线同时闭合，而不是宣称所有历史 Rust 版本都支持。

### 3.2 依赖版本快照

以下版本是 2026-08-27 从 crates.io 页面检索到的候选基线，工程 manifest 使用精确版本，最终以提交时生成并审核过的 `Cargo.lock` 为准：

| 用途 | crate | 基线版本 | 规则 |
|---|---|---:|---|
| Windows API | `windows` | `0.62.2` | 只启用所需 Win32 features |
| GUI | `eframe` | `0.36.1` | 使用 native Windows；默认 wgpu，先不切换 renderer |
| 序列化 | `serde` | `1.0.229` | `derive` feature |
| JSON | `serde_json` | `1.0.151` | profile/metadata |
| 结构化日志 | `tracing` | `0.1.44` | core 只依赖 facade |
| 日志订阅器 | `tracing-subscriber` | `0.3.23` | app 层初始化文件日志 |
| 错误 | `thiserror` | `2.0.20` | core 错误类型 |
| 应用边界错误 | `anyhow` | `1.0.104` | 仅 app/入口层聚合上下文 |
| Snapshot 映射 | `memmap2` | `0.9.11` | CE 后端 V0.1 不使用；只有自有 SnapshotStore 重新进入范围时才启用 |

CE 运行时不是 Rust crate，单独记录供应链基线：

| 组件 | 候选版本 | 当前状态 |
|---|---:|---|
| Cheat Engine x86_64 runtime | `7.5` | 已由固定 source commit 构建 no-UAC research variant；不进入产品发布物，stock 再分发仍 `NO-GO` |
| Cheat Engine public source | tag `7.5` / commit `59930b596dabbd83e37191e4a58e72f09a9beb75` | 当前源码基线；IPC/`LuaMemscan` 审计以该 commit 为准 |

推荐的 workspace 依赖入口如下。API 所在模块以 `windows-rs 0.62.2` 文档为准，不能按旧版本示例猜测：

```toml
[workspace]
resolver = "3"
members = [
    "crates/trainer-core",
    "crates/trainer-app",
    "crates/helper-target",
]

[workspace.package]
edition = "2024"
rust-version = "1.96"

[workspace.dependencies]
eframe = "=0.36.1"
windows = { version = "=0.62.2", features = [
    "Win32_Foundation",
    "Win32_System_Diagnostics_ToolHelp",
    "Win32_System_Threading",
] }
serde = { version = "=1.0.229", features = ["derive"] }
serde_json = "=1.0.151"
tracing = "=0.1.44"
tracing-subscriber = "=0.3.23"
thiserror = "=2.0.20"
anyhow = "=1.0.104"
# CE-backed V0.1 does not need memmap2. Re-add only with a separately approved
# SnapshotStore design and tests.
# memmap2 = "=0.9.11"
```

说明：当前 workspace 只需要 UniversalTrainer 自己做进程身份/生命周期和 ToolHelp 枚举，因此不启用 `Win32_System_Diagnostics_Debug` 或 `Win32_System_Memory`。`ReadProcessMemory`/`WriteProcessMemory` 与 `VirtualQueryEx` 仍作为 CE user-mode 行为的 Windows 语义参考，但不进入 UniversalTrainer 的 V0.1 扫描调用链。`OpenProcess`、`GetProcessTimes`、`QueryFullProcessImageNameW`、`IsWow64Process2` 的 Rust 入口以 `Win32::System::Threading` 文档为准；如果实际编译提示某个 API 的 feature 路径不同，必须以 windows-rs feature search 和生成文档更新此表，不得扩大到 `Win32_*_ALL`。

## 4. 工程边界和目录

```text
UniversalTrainer/
├── Cargo.toml
├── Cargo.lock
├── rust-toolchain.toml
├── README.md
├── docs/
│   ├── architecture.md
│   ├── scan-engine.md
│   └── profile-format.md
├── crates/
│   ├── trainer-core/
│   │   └── src/
│   │       ├── process.rs
│   │       ├── process_identity.rs
│   │       ├── backend.rs
│   │       ├── scan_contract.rs
│   │       ├── watcher.rs
│   │       ├── freeze.rs
│   │       ├── resolver.rs
│   │       ├── profile.rs
│   │       └── error.rs
│   ├── ce-backend/
│   │   └── src/
│   │       ├── worker.rs
│   │       ├── ipc.rs
│   │       ├── memscan_adapter.rs
│   │       └── foundlist_adapter.rs
│   ├── trainer-app/
│   │   └── src/main.rs
│   └── helper-target/
│       └── src/main.rs
├── profiles/
├── cache/
└── logs/
```

职责固定为：

```text
egui/eframe UI
    ↓ channel / controller API
trainer-app application controller
    ↓ typed commands/events
trainer-core / CeBackend
    ↓ private local IPC, no GUI automation
Cheat Engine worker (user-mode only)
    ↓ CE MemScan / FoundList / read-write APIs
Windows target process
```

`trainer-core` 不包含 UI 类型。V0.1 的扫描循环不在 UniversalTrainer 中重复实现，而由 `CeBackend` 转换为 CE 的 `MemScan` 调用。GUI 只发送 typed command、接收 typed event，不直接调用 CE Lua、Win32 内存 API 或 CE 窗口。UniversalTrainer 自己的 Win32 代码只负责进程身份只读核验、worker 生命周期和 IPC；如果未来新增本地 FFI，仍必须隔离在小型适配函数中。

### 4.1 CE 后端集成决策

V0.1 的产品集成不再假定 stock CE 可以直接作为 private IPC worker。当前分为两条路线：

- **研究路线（当前唯一可执行路线）**：使用固定 CE 7.5 source variant 做本地探针；当前 `asInvoker + -UTLUA:<pipe>` 模式无需 UAC，仅针对自有 helper，不随产品打包，不注入目标进程，不启用 driver/DBK/DBVM。
- **产品路线（当前 `NO-GO`）**：固定 CE source commit，裁剪非必要组件并实现受控 typed bridge；完成许可证、源码对应、ACL、认证、协议、取消和 clean-machine 证据后才可开启。

产品路线的目标架构是 **CE worker sidecar + private local IPC**：

- UniversalTrainer 只能启动一个版本、SHA-256 和来源可追溯的 x86_64 CE worker。
- 研究 variant 的启动参数和资源必须固定记录；`main.lua`/`defines.lua` 缺失会使 CE Lua 枚举常量退化，不能作为有效 runtime。
- bridge 只能调用 typed allow-list：attach、MemScan、FoundList、progress、typed read/write、cancel、shutdown。
- 传输只能使用 ACL 限制到当前 logon SID/当前用户的本机 named pipe 或等价 IPC；不使用窗口点击、剪贴板、屏幕识别或 stdout 文本抓取。
- stock CE 的 Lua server 不得直接作为产品 bridge：它是任意 Lua script/function dispatch，且当前源码使用 `WD` 宽 ACL。
- `ce-integration-probe` 的研究结果只能说明指定 runtime 在指定环境的事实，不能绕过产品路线的许可证和 IPC 门禁。
- 产品路线必须补齐 CE 内部 `TMemscan.TerminateScan(false)` 的受控 bridge；停止请求只能终止 worker 扫描，不得终止目标进程。

在产品路线放行前，研究物暂时不是产品发布物；目标发布物暂定为：

```text
UniversalTrainer.exe
ce-runtime/cheatengine-x86_64.exe
ce-runtime/bridge.lua
licenses/ce-notices/
profiles/
logs/
```

“单 EXE”只有在 CE 内核完成许可证、静态/动态链接和再分发审查，并且通过 clean Windows smoke 后才可重新评估。当前不能把 `ce-runtime` 复制进 UniversalTrainer 发布目录。

### 4.2 CE API 映射

UniversalTrainer 的 typed contract 映射到 CE API，禁止在 UI 层拼接任意 Lua：

| UniversalTrainer 操作 | CE API/对象 | 约束 |
|---|---|---|
| attach | `openProcess(pid)`、`targetIs64Bit()` | PID 之外必须由 app 核对 process identity |
| First Exact | `createMemScan`、`firstScan(soExactValue, ...)` | `Int32/Int64/Float32/Float64` 映射为 `vtDword/vtQword/vtSingle/vtDouble` |
| First Unknown | `firstScan(soUnknownValue, ...)` | CE 持有内部 region snapshot/result state |
| Next Scan | `nextScan(soChanged/soUnchanged/soIncreasedValue/soDecreasedValue, ...)` | generation 必须与 UniversalTrainer session 一致 |
| 进度 | `OnGuiUpdate` 或 `getProgress()` | 转为 typed progress event，不传递原始 Lua table |
| 结果页 | `createFoundList` → `initialize` → `getCount/getAddress/getValue` | count、地址、索引和类型必须校验 |
| 读写 | `readInteger/readQword/readFloat/readDouble` 及对应 write 函数 | 统一做返回值/异常/回读验证 |

CE `MemScan` 文档列出的扫描对象和参数是后端能力来源；CE 版本升级时必须重跑 mapping probe。FoundList 公开文档目前不完整，适配器以官方源码中实际导出的 `initialize`、`deinitialize`、`getCount`、`getAddress`、`getValue` 为实现参考，并用 helper-target 固定索引语义。

## 5. CE 后端和 Windows 边界合同

### 5.1 句柄权限归属

UniversalTrainer 自己只做进程身份和 worker 生命周期核验，使用最小查询权限：

```text
PROCESS_QUERY_LIMITED_INFORMATION
SYNCHRONIZE        # 仅在使用等待句柄检测退出时请求
```

CE worker 自己负责打开目标进程并持有扫描句柄。它必须使用 CE 的普通用户态路径：不启用 `PROCESS_ALL_ACCESS`、`SeDebugPrivilege`、DBK/DBVM、内核驱动或任何保护进程绕过。CE 无法正常打开目标时，UniversalTrainer 只报告访问失败，不尝试第二套隐藏访问路径。

权限不足时显示 Windows 错误码和可操作建议，不能降级为“假连接”。UniversalTrainer 的本地身份句柄与 CE 的扫描句柄必须分开建模，不能把其中一个句柄的成功外推为另一个句柄可写。

### 5.2 目标架构

使用 `IsWow64Process2` 判断目标进程机器类型和宿主机器类型：

- native target 必须是 `IMAGE_FILE_MACHINE_AMD64`。
- WOW64 的 x86 target 直接显示“不支持 32 位目标”。
- ARM64 host/target 直接显示“不支持 ARM64”。
- `IsWow64Process2` 在目标 Windows 版本上不可用时，目标最低版本条件不满足，报告不支持；不使用模糊猜测。

### 5.3 进程和模块枚举

- `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` + `Process32FirstW/NextW` 枚举进程。
- CE worker 使用 `openProcess` 完成目标 attach；UniversalTrainer 仍保存本地进程身份。
- 模块信息以 CE 后端提供的数据为准；如果 UniversalTrainer 需要独立核验模块，使用 `TH32CS_SNAPMODULE`，并按官方要求对 `ERROR_BAD_LENGTH` 重试。
- 64 位工具只接收 64 位目标；不把 CE 的 32 位模块列表误当作 64 位模块列表。
- `QueryFullProcessImageNameW` 记录规范化可执行文件路径。
- 进程身份至少包含：`pid`、`creation_time`、`exe_path`、`architecture`。PID 单独不能作为写入资格。

### 5.4 CE 扫描区域映射

UniversalTrainer 不重复实现 `VirtualQueryEx` 扫描器。CE 的 `MemScan` 负责区域枚举和扫描范围；UniversalTrainer 将产品选项转换为 CE 的 region/protection 参数：默认 `MEM_PRIVATE + MEM_IMAGE`，`MEM_MAPPED` 为显式高级选项。

V0.1 默认请求 CE 扫描以下可读类型：

```text
PAGE_READWRITE
PAGE_WRITECOPY
PAGE_READONLY
PAGE_EXECUTE_READWRITE
PAGE_EXECUTE_WRITECOPY
PAGE_EXECUTE_READ
```

`PAGE_NOACCESS`、`PAGE_GUARD`、`MEM_FREE`、`MEM_RESERVE` 跳过。区域枚举、块读取、Unknown 初始值快照和 CE 内部结果持久化均由 CE 负责；UniversalTrainer 只消费经过协议校验的结果。

### 5.5 读写和错误语义

CE Lua 提供 `readInteger`、`readQword`、`readFloat`、`readDouble` 及对应写入函数。基线规则：

- CE 后端把 Lua 返回值、异常和进程退出统一转换为 `BackendError`；不能从空值、异常文本或缺失结果推断成功。
- 写入前由 UniversalTrainer 校验 process identity；写入由 CE 执行，随后必须用 CE 重新读取验证。
- 写入顺序固定为：身份核验 → CE 读取原值 → CE 写入 → CE 重新读取 → 比较；结果只能是 `WriteOk`、`WriteFailed` 或 `WriteVerificationFailed`。
- CE 的用户态读写失败、目标退出或 worker IPC 断开，均停止本次 Watch/Freeze，并清除旧值可信标记。
- UniversalTrainer 不自行调用 `ReadProcessMemory`/`WriteProcessMemory` 形成绕过 CE 的 fallback scanner；否则 CE 不再是扫描器核心。

## 6. 扫描器语义基线

### 6.1 类型和字节规则

V0.1 只实现四种类型，按 Windows x64 little-endian 解码。候选槽位必须完整落在同一个可读区域内；默认按自然对齐，advanced alignment 才允许 1 字节步进。块扫描需要保留 `type_size - 1` 字节尾部，避免跨块漏检，但不能跨区域拼接。

浮点规则以 CE MemScan 的 rounding 参数为准：

- `rtRounded` 作为 V0.1 默认值，必须在 GUI 中显示为 CE rounding 语义。
- `rtTruncated`、`rtExtremerounded` 后续可以暴露，但不能在 V0.1 宣称为 epsilon 比较。
- 如果未来产品必须提供绝对 epsilon，须作为 CE 扫描后的二次过滤，并单独验证大结果集性能；不能悄悄把 CE 的 rounding 说成 epsilon。
- `NaN` 默认不匹配；Infinity 只有在明确输入时参与比较。
- 不使用浮点的裸 `==` 作为默认用户语义。

### 6.2 Exact Scan

Exact Scan 不在 UniversalTrainer 中重写。适配器把产品请求映射为：

```text
createMemScan()
firstScan(soExactValue, vtDword/vtQword/vtSingle/vtDouble, ...)
waitTillDone()
createFoundList(memscan)
foundlist.initialize()
```

进度来自 CE 的 `OnGuiUpdate` 或 `getProgress()`；结果来自 `FoundList` 的 count/address/value 接口。`OnlyOneResult`/`IsUnique` 不用于普通结果列表，因为 CE 文档明确指出非唯一时可能返回随机匹配地址。

### 6.3 Unknown Initial Snapshot

Unknown Initial 由 CE MemScan 负责。CE 文档明确将 `LastScanWasRegionScan` 标识为 Unknown Initial，并支持后续 `soChanged`、`soUnchanged`、`soIncreasedValue`、`soDecreasedValue` 等 Next Scan。V0.1 不再创建第二套自有 snapshot/bitmap 存储。

CE 结果目录由 backend 创建到每个 session 的隔离临时目录；UniversalTrainer 只保存引用和元数据：

```text
cache/session-<id>/
├── backend-metadata.json
└── ce-result-ref.json
```

`backend-metadata.json` 必须写入 process identity、CE runtime version/hash、类型映射、rounding、alignment、扫描范围和 generation。CE 结果文件不能直接当成可信业务数据，读取时必须检查：

- scan generation 与当前 session 一致。
- FoundList 初始化成功，count 在边界内，address 能解析为 x64 地址。
- `getValue(index)` 与请求类型一致；index 语义必须在 `ce-integration-probe` 中固定并测试，不能假定 0/1 起始。
- `newScan`、CE worker 退出或目标进程退出后，旧结果立即失效。
- 结果目录空间、生命周期和清理由 backend 负责；不能删除仍被 CE worker 使用的目录。

### 6.4 Watch、写值和 Freeze

- Watch 默认 100 ms，允许 50/100/250/500/1000 ms，绝不低于 20 ms。
- V0.1 逐条通过 CeBackend 调用 CE typed read；V0.2 再评估批量 Lua/IPC 读取，不能在 app 中重写扫描读路径。
- 读失败显示状态并清除旧值可信标记，不能继续显示陈旧值为当前值。
- Freeze 默认 100 ms，由 UniversalTrainer worker 调度，循环中重新校验 process identity，再调用 CE typed write；不依赖 CE UI timer 作为唯一生命周期管理。CE 文档说明 timer callback 运行在 CE 主线程，不能让 callback 阻塞扫描或 IPC。
- 连续 5 次写失败自动停止并显示“地址失效”；进程退出立即停止 Watch/Freeze/Scan、释放句柄。
- UI 的结果表必须分页/虚拟化，不创建与 5000 万候选等量的 UI row。

## 7. Resolver 和 Profile 基线

V0.1 只保留 `AbsoluteResolver`。Absolute 地址只适合作为当前进程/固定测试目标的临时记录，载入时必须再次验证，不应默认自动启用 Freeze。

V0.2 才实现 `ModuleOffsetResolver`、Pointer Chain。Module + Offset 只有在地址确实属于目标模块且 offset 在模块映像范围内时才可保存。

V0.3 才实现 AOB；匹配数为 0 或大于 1 都必须报 profile 失效/不唯一，禁止静默取第一个。

Profile 入口固定包含：

```json
{
  "schema_version": 1,
  "name": "Example Game",
  "process_name": "ExampleGame.exe",
  "architecture": "x64",
  "entries": []
}
```

每个 entry 必须带稳定 id、显示名、类型、resolver、是否允许写/冻结和验证状态。JSON 解析失败、类型不匹配、resolver 缺字段都应返回 `ProfileInvalid`；不得以空 profile 静默继续。

## 8. 分阶段交付与门禁

| 阶段 | 交付 | 必须通过的门禁 |
|---|---|---|
| Phase 0 | workspace、x64 helper、CE runtime provenance、无 UAC 研究性 worker 启动/关闭、IPC 事实探针、进程身份、attach/detach、已知地址读取、基础 GUI | 仅研究环境；当前 CE 7.5 no-UAC variant 的 Int32 slice 已通过；若依赖 `{$LUACODE}`/`luaclient` 注入，结果标注 `FAIL product-contract`；CE worker 不加载 driver/DBK/DBVM；`fmt`、`clippy`、`test`、release build 通过 |
| Phase 1 | CE `MemScan` adapter、Exact Scan、CE progress、FoundList 分页、Next/New | helper 上的 Exact 四种类型；CE 结果 count/address/value 校验；mapping probe 通过；UI 不阻塞 |
| Phase 2 | CE Unknown Initial、Changed/Unchanged/Increased/Decreased、结果目录生命周期 | helper 执行 `T0 → T1 → T2` 变化序列后 CE 候选保留/剔除正确；generation 和旧结果失效正确；CE worker 取消隔离通过 |
| Phase 3 | CE typed read/write、Watch、Freeze、进程退出处理 | 写后重新读取验证；helper 主动改变值时 Freeze 恢复；连续失败自动停止；退出后无 stale handle/worker 崩溃 |
| Phase 4 | Absolute Profile、日志、CE runtime 打包、许可证/notice、portable release smoke | 退出重启后 profile 可读取；CE artifact 版本/hash 可追溯；许可证允许的再分发证据齐全；干净 Windows 10/11 x64 上启动和核心流程通过 |

每阶段只能在上一阶段门禁通过后开始。V0.1 完成定义是 Phase 0–4 全部通过，不是“Phase 0 能启动”。

## 9. 统一验证命令和证据分级

源码/单元层：

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --locked
cargo build --workspace --release --target x86_64-pc-windows-msvc
```

发布前还要：

1. 运行 x64 `helper-target.exe`，记录实际 PID、架构、已知地址读取、变化序列、写入回读、Freeze 和退出处理。
2. 记录 `cargo metadata --locked`、构建 target、二进制 SHA-256 和依赖锁文件摘要。
3. 在 Windows 10 x64 和 Windows 11 x64 各做一次 packaged/portable smoke；验证启动、profile、日志路径和无额外运行时安装要求。
4. 区分静态代码、单元测试、构建、helper 集成、真实目标进程、clean-machine packaged 的结论。下层证据不能替代上层证据。

结论词只使用：`PASS`、`PARTIAL`、`FAIL`、`NOT RUN`、`NO-GO`。本基线当前的实现验证结论为 `PARTIAL`：CE 7.5 source/Int32 research slice/GUI startup 已有证据，四类型、取消、worker exit、产品 bridge、许可证和发布仍未闭环。

## 10. 对原方案的已确认修正

1. 扫描器核心改为 CE `MemScan`；UniversalTrainer 不再自研第二套 V0.1 扫描循环。
2. `OpenProcess` 不使用 `PROCESS_ALL_ACCESS`，并按 app 身份核验与 CE worker 扫描权限分离。
3. x64 识别采用 `IsWow64Process2`，不是只看 PID、进程名或调用进程位数。
4. CE Unknown Initial 结果由 CE 管理；UniversalTrainer 保存 backend 引用和 generation，不维护第二套 bitmap snapshot。
5. CE 浮点扫描以 `rtRounded` 等 CE rounding 为准，不能把 CE rounding 错称为 `0.0001` epsilon。
6. V0.1 类型以验收标准为准，先映射 CE 的四种类型；UInt、Int8/16、Between、Pointer 等后移。
7. `tracing-subscriber` 是文件日志所需的补充依赖，纳入基线；没有网络运行时依赖。
8. “单 EXE、无需安装”改为延期目标；当前 no-UAC CE 7.5 runtime 仅限隔离研究，stock/variant sidecar 当前不可发布，artifact、版本、hash、notice 和再分发许可必须先闭环。
9. Absolute Address profile 默认视为易失记录；稳定地址能力不能靠 UI 文案伪装，必须有 resolver 验证证据。

## 11. 当前风险和停止条件

- 受保护进程或安全产品拦截：停止并报告 `NO-GO`，不尝试新权限、驱动或注入方案。
- CE worker 在扫描期间频繁分配/释放内存或结果文件失效：清除失效结果并保留错误计数；不得牺牲正确性换候选数量。
- CE 结果目录预计超过可用磁盘：停止首轮，不创建半成品并提示清理路径。
- stock CE 无法提供产品级、可审查的启动/IPC/取消闭环：研究 variant 只能把 Int32 slice 推进到 `PASS`，产品路线仍 `NO-GO`；不退回窗口自动化。
- CE 7.5 GitHub release 没有 Windows runtime asset：当前 source-built variant 的运行性 probe 为 `PASS (Int32 slice)`，但再分发和发布仍为 `NO-GO`，直到 artifact、SHA-256、notices 和授权闭环。
- CE 源码/依赖的实际许可范围未完成逐文件审查：只允许本地开发探针，不允许随产品打包或再分发。
- `unsafe` 边界无法写出可审查的句柄/指针/长度不变量：停止扩展功能，先补适配层测试。
- helper 流程通过但真实目标未测：结论最多为 `PARTIAL`，不能宣称通用游戏兼容。
- 外部 IPC 仍是任意 Lua dispatch 或使用 `WD` 宽 ACL：产品路线 `NO-GO`，不能进入发布集成。

## 12. 参考资料（本轮联网核对）

- [Microsoft: OpenProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocess)
- [Microsoft: Process Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [Microsoft: VirtualQueryEx](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex)
- [Microsoft: ReadProcessMemory](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-readprocessmemory)
- [Microsoft: WriteProcessMemory](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-writeprocessmemory)
- [Microsoft: IsWow64Process2](https://learn.microsoft.com/en-us/windows/win32/api/wow64apiset/nf-wow64apiset-iswow64process2)
- [Microsoft: CreateToolhelp32Snapshot](https://learn.microsoft.com/en-us/windows/win32/api/tlhelp32/nf-tlhelp32-createtoolhelp32snapshot)
- [Microsoft: GetProcessTimes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes)
- [Rust: Install Rust](https://www.rust-lang.org/tools/install)
- [Cargo Book: Cargo.toml vs Cargo.lock](https://doc.rust-lang.org/cargo/guide/cargo-toml-vs-cargo-lock.html)
- [Cargo Book: Rust version](https://doc.rust-lang.org/cargo/reference/rust-version.html)
- [Cargo Book: Profiles](https://doc.rust-lang.org/cargo/reference/profiles.html)
- [crates.io: windows 0.62.2](https://crates.io/crates/windows/0.62.2)
- [crates.io: eframe 0.36.1](https://crates.io/crates/eframe)
- [crates.io: memmap2 0.9.11](https://crates.io/crates/memmap2)
- [crates.io: tracing-subscriber 0.3.23](https://crates.io/crates/tracing-subscriber)
- [windows-rs feature search](https://microsoft.github.io/windows-rs/features/)

Cheat Engine 资料：

- [Cheat Engine 官方仓库](https://github.com/cheat-engine/cheat-engine)
- [Cheat Engine 7.5 GitHub release](https://github.com/cheat-engine/cheat-engine/releases/tag/7.5)
- [Cheat Engine 官方下载页](https://www.cheatengine.org/downloads.php)
- [Cheat Engine 官方说明页](https://www.cheatengine.org/aboutce.php)
- [CE Wiki: Memory Scanning](https://wiki.cheatengine.org/index.php?title=Cheat_Engine:Memory_Scanning)
- [CE Wiki: Lua `createMemScan`](https://wiki.cheatengine.org/index.php?title=Lua:createMemScan)
- [CE Wiki: Lua `MemScan`](https://wiki.cheatengine.org/index.php?title=Lua:Class:MemScan)
- [CE Wiki: Lua `createFoundList`](https://wiki.cheatengine.org/index.php?title=Lua:createFoundList)
- [CE Wiki: Lua `openProcess`](https://wiki.cheatengine.org/index.php?title=Lua:openProcess)
- [CE Wiki: Lua `targetIs64Bit`](https://wiki.cheatengine.org/index.php?title=Lua:targetIs64Bit)
- [CE Wiki: Lua `readInteger`/读写函数索引](https://wiki.cheatengine.org/index.php?title=Help_File:Script_engine)
- [CE Wiki: Lua `createTimer`](https://wiki.cheatengine.org/index.php?title=Lua:createTimer)
- [CE Wiki: Building Cheat Engine](https://wiki.cheatengine.org/index.php?title=Cheat_Engine:Building)
- [CE source: `LuaFoundlist.pas`](https://github.com/cheat-engine/cheat-engine/blob/7.5/Cheat%20Engine/LuaFoundlist.pas)

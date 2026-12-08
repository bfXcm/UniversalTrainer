# Cheat Engine 外部 IPC 与许可证审计

> Phase 1 typed bridge 已在独立报告中完成自有 helper-target E2E PASS；本审计继续保留 legacy IPC 与许可证 NO-GO 结论，见 docs/PHASE1-TYPED-BRIDGE-RESULT.md。

> 审计日期：2026-08-27  
> 审计对象：Cheat Engine 官方仓库 tag `7.5`，提交 `59930b596dabbd83e37191e4a58e72f09a9beb75`（2023-02-23）  
> 结论：外部 IPC `FAIL`（不满足当前产品合同）；许可证/再分发 `NO-GO`；CE 7.5 research probe 已完成 Int32 slice，产品集成仍 `NO-GO`

## 1. 范围与证据

本次只读审计使用了：

- Cheat Engine 官方仓库：<https://github.com/cheat-engine/cheat-engine>
- 官方下载页：<https://www.cheatengine.org/downloads.php>
- 官方说明页：<https://www.cheatengine.org/aboutce.php>
- 官方 Wiki 的 Memory Scanning、Lua `MemScan`、Lua server 相关页面。
- Windows 官方 named-pipe ACL/SDDL 文档。

本地源码副本保存在本工作区临时审计目录 `.tmp-ce-audit/source`，仅用于本轮读取和 provenance 记录，未修改上游。

本轮已将源码副本切换到你指定的 `7.5` tag。GitHub `7.5` release 页面显示源码 commit `59930b596dabbd83e37191e4a58e72f09a9beb75`，release API 没有 Windows 二进制 assets，只有源码归档入口。因此本审计不再把 7.7 artifact 作为 CE 7.5 的 runtime 证据。

为满足无 UAC 研究要求，另由该 source commit 构建了临时 `asInvoker` x64 variant，并增加受控 `-UTLUA:<pipe>` 启动入口；该 variant 仅用于自有 helper 的本地探针，不是 stock CE，也不构成产品再分发授权。

此前取得的 7.7 Windows artifact（当前 CE 7.5 基线排除，仅保留历史完整性证据）：

```text
URL: https://d2wwjzpygc2eff.cloudfront.net/J47G0wGhI.exe
FileVersion/ProductVersion: 7.7.0
Size: 6,882,816 bytes
SHA-256: 94378BCD6FE2055FC4B2CE5E66AC44DD7C758C70C595F815AABE0C3FBE886398
Authenticode: Valid
Signer: Plooto Inc / Sectigo Public Code Signing CA EV R36
```

该签名证明下载文件由对应签名证书签署，不等于 CE 核心源码许可证或 UniversalTrainer 再分发授权。PowerShell 下载方式得到的另一份文件只有 5,806,494 bytes，hash 为 `31FEF11CAF001EA798CF7E2E1FEB48E585861B7001832DA7F468B744D0DBF369`，与完整签名副本不一致，已排除，不运行。7.7 artifact 当前也从 CE 7.5 基线和 probe 中排除。

## 2. 外部 IPC 审计

### 2.1 可确认存在的通道

`Cheat Engine/lua_server.pas` 实现了 Windows named pipe server：

- 管道名为 `\\.\pipe\` 加调用方传入的 name。
- `CreateNamedPipe` 使用 duplex、byte stream、blocking wait。
- 连接后创建 `TLuaServerHandler` 线程；server 线程继续监听后续连接。
- handler 支持命令字节 `1`、`2`、`3`、`4`，分别进入脚本、脚本多返回值、Lua 函数调用和异步脚本路径。
- 脚本路径读取一个 `integer` 长度，分配 buffer 后调用 `lua_dostring`；因此这是任意 Lua 代码执行协议，不是受限的扫描命令协议。

`Cheat Engine/LuaHandler.pas` 注册了 `openLuaServer`。这意味着在 CE 自己的 Lua VM 中运行一段预置脚本可以创建 server；但是“外部启动 CE 后即可连接”的稳定启动合同仍未找到：

- `autoassemblercode.pas` 在处理 `{$LUACODE}` 时创建 `CELUASERVER<CE PID>`。
- 同一路径会把 `luaclient-x86_64.dll` 或 `luaclient-i386.dll` 加载到目标进程，并写入 server name。
- `frmautoinjectunit.pas` 的“Call Lua”路径也生成 `loadlibrary(luaclient-...)`、`luacall(openLuaServer(...))` 和调用导出函数的汇编。
- `luaclientfunctions.pas` 的 client 通过 `CreateFile('\\.\pipe\'+pipename)` 连接，并发送 command/script/function payload。
- stock table/autorun 路径没有形成版本化的外部启动/握手合同；本次实际验证的是临时 variant 的 `-UTLUA:<pipe>` 路径，它无需目标注入，但仍只是 CE legacy raw Lua pipe。

因此，stock CE 的常见 `{$LUACODE}` 路径依赖 AutoAssembler/目标进程 client 初始化；预置 CE Lua 脚本路径可能绕开注入，但仍没有安全、typed、可版本化的外部控制合同。按 UniversalTrainer 当前明确禁止的“目标进程注入/隐藏/绕过”边界，它不能作为默认外部 IPC 产品方案。

本地审计副本的关键文件 SHA-256：

```text
Cheat Engine/lua_server.pas                         A09D0EEA4D3ECFB6AB0B0254B942A6B055F7619AE0B4392003831DB91BBC85DC
Cheat Engine/LuaHandler.pas                         9D4136EABF6A076BCAFA23A6F9A78E6A67110F89DA839959CEAC3DD8DD127375
Cheat Engine/LuaMemscan.pas                         7E02FBB52588BA5453956360C8FD6BA08C00514DAAD0AF1EEB5CCC3F3D837CCE
Cheat Engine/memscan.pas                            0DE447D97CC55E38BE3A51FF92ECED2E5AD66DE52B9C6C48EF8F157CB084B5C2
Cheat Engine/luaclient/luaclientfunctions.pas      40F5DF4D9789ABE0DFED632E4C8FAD5A12F0C6C2111025EBAB78D231CF8873BD
Cheat Engine/luapipeserver.pas                      CC5CE960DB308ED1554BF64D2E94B8D9E2E0747493452E7841F41DCE210E1140
Cheat Engine/luapipe.pas                            94474EDA80CEEBC093E7A6502607640F862D9BDDCED65E1FEA215839BDE8A209
Cheat Engine/frmautoinjectunit.pas                 1AB0D538494EA7B413369AF4AE1B311019AB53D1658E16754F3F6BEB8CA79140
Cheat Engine/autoassemblercode.pas                 22A80DD66D13443A68E6612B8AE0CEC8186F1230370547AA9889796583ED4D11
```

### 2.2 安全和协议问题

`lua_server.pas` 与 `luapipeserver.pas` 都使用：

```text
D:(D;;FA;;;NU)(A;;0x12019f;;;WD)(A;;0x12019f;;;CO)
```

其中 `WD` 是 Everyone，`0x12019f` 是一组广泛的文件/管道访问位；在 `PIPE_ACCESS_DUPLEX` 下，客户端具有读写能力。Microsoft 文档也明确说明 named pipe 的安全描述符控制两端访问，duplex handle 带有 generic read/write；若要限制不同用户/session，应使用 logon SID 等窄 ACL。该 SDDL 不能作为 UniversalTrainer 所需的“private local IPC”基线。

其他可审查风险：

1. 没有 UniversalTrainer 级别的 client 身份认证、一次性 nonce、版本协商或 session binding。
2. 脚本命令允许调用 CE Lua VM 的全部已注册能力；协议本身没有把 MemScan 限定为 typed allow-list。
3. server handler 的同步脚本路径会通过 `synchronize` 进入 CE 主线程；长操作可能阻塞 CE GUI 或 IPC 响应。
4. `ReadFile`/`WriteFile` 的数据是裸 byte stream；没有公开的 magic、版本、最大消息长度、请求 id、错误 envelope 或明确 endian/packing 合同。
5. `lua_server.pas` 的 handler 没有暴露受支持的 scan-cancel 命令。CE `memscan.pas` 内部有 `TMemscan.TerminateScan(forceTermination)`，但 `LuaMemscan.pas` 没有把它注册为 Lua/IPC API。
6. `LuaPipeServer.createPipe` 虽然提供可从 CE Lua 创建的原始 pipe，但同样不是 MemScan RPC，且使用同样的宽 ACL；它还要求先在 CE Lua 中执行脚本来创建 server。

### 2.3 IPC 结论

| 项目 | 结论 | 依据 |
|---|---|---|
| CE 是否有 named pipe | `PASS` | `lua_server.pas`、`luapipeserver.pas` |
| 是否有 MemScan 专用稳定外部协议 | `FAIL` | 通道是任意 Lua script/function dispatch |
| 是否可在不注入目标的前提下由外部启动 | `PASS` research variant / `FAIL` stock product-contract | 临时 CE 7.5 variant 使用 `asInvoker + -UTLUA:<pipe>` 实测成功；stock 常见路径仍可能通过 `{$LUACODE}`/`luaclient` 初始化 |
| 是否满足 private/authenticated IPC | `FAIL` | `WD`/Everyone 宽 ACL；无 app session auth |
| 是否有可审查取消 API | `FAIL` | 内部 `TerminateScan` 未经 LuaMemscan 暴露 |
| 能否作为本地研究探针 | `PASS` Int32 slice / `PARTIAL` overall | no-UAC variant 已在自有 helper 上完成 Int32；四类型、取消、worker exit 尚未全部验证，不能外推为产品合同 |

## 3. 许可证与供应链审计

### 3.1 CE 主体许可未闭环

官方仓库根目录没有 `LICENSE`、`COPYING` 或顶层 `NOTICE` 文件。相关核心文件包含：

```text
Cheat Engine/memscan.pas:1       Copyright Cheat Engine. All Rights Reserved.
Cheat Engine/autoassemblercode.pas:1
Cheat Engine/CEFuncProc.pas:1
```

`LuaMemscan.pas`、`LuaFoundlist.pas`、`lua_server.pas`、`LuaPipe*.pas` 等文件也没有给出可以据此进行产品再分发的统一宽泛授权。GitHub 公共可见不等于授予复制、修改、再许可或再分发权。

官方 README 将项目描述为个人使用的 modding development environment；官方 about 页说明源码可见、用户可以编译自己的版本使用；官方下载页强调 educational purposes 和遵守目标应用 EULA/TOS。当前证据没有给出“允许将 CE runtime、CE 核心源码或改造后的 CE 组件随 UniversalTrainer 产品再分发”的明确许可。

因此当前结论不是“CE 一定禁止所有使用”，而是：**本项目没有足够许可证据把 CE 当作可打包、可再分发的产品组件。** 需要权利人书面许可，或由法律审查确认适用的完整授权条款后才能放行。

### 3.2 仓库包含混合许可组件

源码还包含多个不同许可边界，不能用单一“CE 开源”标签覆盖：

| 路径/组件 | 现场证据 | 对本项目影响 |
|---|---|---|
| `Cheat Engine/tcclib` | `README` 指向 LGPL；有 `COPYING`；`Changelog` 记录部分 TinyCC 代码重许可为 MIT，并有 `RELICENSING` | 若编译/打包相关功能，需按实际文件和链接方式履行 LGPL/MIT 条件 |
| `Cheat Engine/lua`、`lua53` | Lua 源码自带 Lua.org copyright/license 文本 | 需保留 Lua notice；版本和实际编译对象要固定 |
| `Cheat Engine/luaJit.pas` | 文件包含 MIT license 文本 | 需保留对应 notice |
| `Cheat Engine/LuaSyntax.pas`、`SynHighlighterAA.pas`、`jvdesign/*` | 文件头出现 MPL/GPL 或第三方 copyright 条款 | 需逐文件确认是否进入最终 runtime，以及组合/修改义务 |
| `DBK UEFI/*` | 出现 Intel BSD-2-Clause-Patent 标识 | 当前产品明确排除 DBK/DBVM；不可误打包 |
| Lazarus/FPC、GUI/调试/脚本/运行库等 | README 和 project file 引用多个外部组件，但仓库没有单一完整 SBOM/notice 目录 | 需要构建 provenance、版本和 license inventory |

### 3.3 许可证结论

| 使用方式 | 当前结论 |
|---|---|
| 阅读 CE 文档、阅读源码、做本地架构研究 | `PASS`，不产生产品再分发 |
| 使用用户自行安装的官方 CE 做一次性本地探针 | `PARTIAL`，需保留版本/hash/环境记录，不把结果当作发布授权 |
| 将官方 CE 二进制复制进 UniversalTrainer 安装包/ZIP | `NO-GO`，缺少明确再分发许可证据 |
| 修改 CE 源码并随产品发布 | `NO-GO`，CE 主体许可、混合组件义务、源码对应关系和 notices 未闭环 |
| 直接把 CE scanner 源码编译进 UniversalTrainer | `NO-GO`，同上，并会扩大衍生作品/源代码交付义务 |

## 4. 推荐决策

当前基线中的 “stock CE worker + private IPC” 需要改为：

1. **研究探针路线**：仅对固定 CE 7.5 source variant 做本地 probe；当前 no-UAC `asInvoker + -UTLUA` 已验证 Int32 slice；不随 UniversalTrainer 打包，不修改目标进程，不启用 DBK/DBVM/driver。
2. **产品路线**：若必须让 CE 成为扫描核心，应固定 CE source commit，建立最小 source fork，删去不需要的调试/注入/驱动/网络能力，并新增一个受控 typed IPC bridge。bridge 至少需要：
   - 每次启动随机 session secret，并通过继承句柄或受保护的启动参数传递；
   - named pipe ACL 限制到当前 logon SID/当前用户，不使用 `WD`；
   - 固定 magic/version/request-id/length limit/endian/error envelope；
   - typed allow-list，只映射 attach、MemScan、FoundList、read/write、progress、cancel；
   - 将 `TMemscan.TerminateScan(false)` 通过受控 bridge 暴露，并测试 worker 崩溃只影响 worker，不终止目标；
   - 生成完整 SBOM、源码对应关系、版权/许可证 notices 和 source-offer/源码交付方案。
3. 在上述 bridge 和许可闭环前，UniversalTrainer 发布状态保持 `NO-GO`；不退回窗口自动化，也不在 Rust 中偷偷实现第二套扫描器。

## 5. 下一步探针门禁

`ce-integration-probe` 只有在以下前置条件满足后执行：

- CE runtime 的实际文件路径、版本、SHA-256 已记录。
- 运行方式已确认不安装驱动、不启用 DBK/DBVM、不修改目标进程。
- 研究环境与产品打包目录隔离。
- IPC server 的启动方式已明确；本次使用 no-UAC source variant 的 `-UTLUA:<pipe>`，结果必须标为 legacy research IPC，不满足产品 typed bridge 合同。
- helper-target 为自有 x64 测试进程。

探针至少覆盖：启动/连接、x64 attach、Exact 四类型、Unknown Initial、Next Scan、FoundList count/address/value、进度、typed read/write、目标退出、worker 退出、取消隔离和结果目录清理。

## 6. 参考资料

- [CE 官方仓库](https://github.com/cheat-engine/cheat-engine/tree/7.5)
- [CE 7.5 GitHub release](https://github.com/cheat-engine/cheat-engine/releases/tag/7.5)
- [CE 官方下载页](https://www.cheatengine.org/downloads.php)
- [CE 官方说明页](https://www.cheatengine.org/aboutce.php)
- [CE Wiki: Memory Scanning](https://wiki.cheatengine.org/index.php?title=Cheat_Engine:Memory_Scanning)
- [CE Wiki: Lua `MemScan`](https://wiki.cheatengine.org/index.php?title=Lua:Class:MemScan)
- [CE Wiki: Lua `createMemScan`](https://wiki.cheatengine.org/index.php?title=Lua:createMemScan)
- [CE Wiki: Lua `createFoundList`](https://wiki.cheatengine.org/index.php?title=Lua:createFoundList)
- [CE source: `lua_server.pas`](https://github.com/cheat-engine/cheat-engine/blob/7.5/Cheat%20Engine/lua_server.pas)
- [CE source: `LuaHandler.pas`](https://github.com/cheat-engine/cheat-engine/blob/7.5/Cheat%20Engine/LuaHandler.pas)
- [CE source: `LuaMemscan.pas`](https://github.com/cheat-engine/cheat-engine/blob/7.5/Cheat%20Engine/LuaMemscan.pas)
- [CE source: `memscan.pas`](https://github.com/cheat-engine/cheat-engine/blob/7.5/Cheat%20Engine/memscan.pas)
- [CE source: `luaclientfunctions.pas`](https://github.com/cheat-engine/cheat-engine/blob/7.5/Cheat%20Engine/luaclient/luaclientfunctions.pas)
- [Microsoft: Named Pipe Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)
- [Microsoft: SID Strings](https://learn.microsoft.com/en-us/windows/win32/secauthz/sid-strings)
- [Microsoft: ACE Strings](https://learn.microsoft.com/en-us/windows/win32/secauthz/ace-strings)

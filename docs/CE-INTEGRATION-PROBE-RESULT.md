# ce-integration-probe 结果

> 注意：本文第 3 节保留 Phase 0 legacy Lua pipe 对照记录；当前 Phase 1 typed bridge 证据见 docs/PHASE1-TYPED-BRIDGE-RESULT.md。legacy 通道仍不满足产品 IPC 合同。

> 执行日期：2026-08-28  
> 研究结果：`PASS`（受控 CE 7.5 source variant + 自有 helper）  
> 产品结论：legacy IPC `FAIL`；许可证/再分发 `NO-GO`

## 1. 运行基线

```text
Release: https://github.com/cheat-engine/cheat-engine/releases/tag/7.5
Source tag: 7.5
Source commit: 59930b596dabbd83e37191e4a58e72f09a9beb75
Compiler: Lazarus 2.2.2 / FPC 3.2.2 / x86_64-win64
Runtime: .\.tmp-ce-audit\ce75-runtime\cheatengine-x86_64-asInvoker.exe
Runtime SHA-256: 220840874864CAD6054C294CE6962844766F07CB2F0D87CBB0C5C639CB77FE95
Lua resources: main.lua + defines.lua copied from the same CE 7.5 source bin
Launch mode: CommandLinePipe (普通用户，无 UAC)
Target: .\target\x86_64-pc-windows-msvc\release\helper-target.exe
```

该 runtime 是研究专用 variant，不是 stock CE 二进制：临时构建使用 `asInvoker` manifest，并增加 `-UTLUA:<pipe>` 受控启动入口；它只调用 CE 已有的 `openLuaServer`，不加载 driver/DBK/DBVM，不注入 helper。`main.lua`/`defines.lua` 是 CE Lua 常量初始化所必需的同源资源，缺失时 `soExactValue` 会退化为 `nil -> 0` 并表现为 Unknown scan。

## 2. 前置审计结论

| 门禁 | 结果 | 证据 |
|---|---|---|
| CE 7.5 source provenance | `PASS` | tag/commit 固定，源码 checkout 已恢复到该版本 |
| CE 7.5 x64 source build | `PASS` | Lazarus 2.2.2 / FPC 3.2.2，x64 主工程链接成功 |
| legacy named pipe connection | `PASS` | `lua_server.pas` + 实际 pipe 连接 |
| x64 attach | `PASS` | `openProcess(pid)` + `targetIs64Bit()` |
| stock IPC 是 typed MemScan RPC | `FAIL` | stock server 执行 Lua script/function，不是版本化 typed bridge |
| stock IPC 是 private/authenticated | `FAIL` | SDDL 使用 `WD`/Everyone 宽 ACL，无 UniversalTrainer session auth |
| CE 主体可再分发 | `NO-GO` | 核心文件 `All Rights Reserved`，无足够明确的产品再分发授权 |

## 3. 无 UAC probe 实际结果

本次运行入口为：

```powershell
pwsh -NoProfile -File .\scripts\ce-integration-probe.ps1 `
  -CeExecutable .\.tmp-ce-audit\ce75-runtime\cheatengine-x86_64-asInvoker.exe `
  -HelperExecutable .\target\x86_64-pc-windows-msvc\release\helper-target.exe `
  -TimeoutSeconds 30 -LaunchMode CommandLinePipe
```

结果文件：`.\.tmp-ce-audit\ce-probe-7.5-result-no-uac-validated.json`

| 探针项 | 结果 | 实际证据 |
|---|---|---|
| helper startup | `PASS` | PID `3032`；Int32 地址 `0x00007FF70185C000` |
| legacy Lua named pipe | `PASS` | `UniversalTrainerProbe_53b6b292f3524be3933a8ec23410b719` |
| x64 attach | `PASS` | `pid=3032` |
| command-3 function dispatch | `PASS` | `ut_ping() -> 1` |
| CE committed-region visibility | `PASS` | helper 地址出现在 committed region |
| typed direct read | `PASS` | `readInteger(address) -> 123456` |
| target-page Int32 control scan | `PASS` | Exact `0` count `5841` |
| target-page Int32 scan | `PASS` | Exact `123456` count `1`，FoundList index `0` |
| full user-mode Int32 scan | `PASS` | count `1`，FoundList index `0`，地址匹配 helper |
| typed read/write/read-back | `PASS` | `123456 -> 999 -> 123456` |
| Unknown Initial region snapshot | `PASS` | CE `LastScanWasRegionScan=true`；region snapshot 的 `FoundList.Count=0` 是预期语义 |
| Decreased/Unchanged/Increased | `PASS` | count `266/216/16`；helper 地址 index `252/210/10` 均保留 |
| pipe timeout configuration | `PARTIAL` | 当前 `FileStream` 不接受 `ReadTimeout/WriteTimeout`；本次短流程正常完成，生产 bridge 必须有独立 I/O deadline |
| scan cancellation | `NOT RUN` | CE 7.5 `LuaMemscan` 未暴露 `TMemscan.TerminateScan` |
| worker/target exit isolation | `NOT RUN` | 尚未加入完整 worker 生命周期测试 |

本次只实际验证了 `Int32` Exact 与变化筛选；`Int64`、`Float32`、`Float64` 的 CE MemScan Exact 仍为 `NOT RUN`，不能从 Int32 结果外推四类型全部通过。

## 4. 失败尝试与根因

- stock/标准启动路径需要提升或在 table load 下无法稳定建立 probe 入口；为满足“无 UAC”要求，使用了临时 `asInvoker + -UTLUA` variant。
- 首轮 Exact 返回 0 的根因不是 CE scanner 读失败：CE 已写出目标 region 的 `MEMORY.FIRST`，其中包含 `40 E2 01 00`；隔离 runtime 当时缺少 `main.lua`/`defines.lua`，导致 CE Lua 枚举常量未初始化，`soExactValue` 被当作 0。
- 补齐同源 Lua 资源后，command-line pipe 模式在普通用户下完成了上述 `PASS` 链路。
- 早期大范围运行曾因 legacy 同步 script/function 调用无有效 I/O deadline 而阻塞；本 probe 已记录该缺口，产品级 bridge 不得复用这种无限阻塞模型。

## 5. 产品放行边界

本结果证明：固定 CE 7.5 source variant 可以在自有 x64 helper 上完成受控的 legacy Lua pipe、attach、Int32 MemScan、FoundList、读写回读和三类 Next Scan。它不证明 stock CE legacy pipe 满足产品合同，也不构成 CE runtime 的再分发许可。

产品路线仍保持：

1. typed allow-list bridge，只允许 attach、MemScan、FoundList、progress、typed read/write、cancel、shutdown。
2. 当前用户/session 绑定的窄 named-pipe ACL、nonce/secret、magic/version/request-id/length limit/error envelope。
3. CE 内部 `TMemscan.TerminateScan(false)` 的受控映射，以及 worker/target exit isolation 实测。
4. 逐文件许可证、SBOM、版权 notices、源码对应关系和再分发授权闭环。

在这些项目完成前，产品状态维持 `NO-GO`；研究 runtime 不进入 UniversalTrainer 发布目录。

## 6. 当前结论

```text
CE 7.5 source provenance: PASS
CE 7.5 x64 source build: PASS
CE 7.5 no-UAC research probe: PASS (Int32 slice)
CE Int64/Float32/Float64 probe: NOT RUN
stock external IPC product contract: FAIL
product typed/authenticated bridge: NO-GO
license/re-distribution: NO-GO
scan cancellation: NOT RUN
worker/target exit isolation: NOT RUN
overall project readiness: PARTIAL
```

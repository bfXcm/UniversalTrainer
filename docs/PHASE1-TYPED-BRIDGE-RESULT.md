# Phase 1 typed bridge 验证结果

> 执行日期：2026-08-28  
> 研究结论：PASS（CE 7.5 source fork + Rust typed client + 自有 helper-target）  
> 产品结论：仍为 NO-GO（许可证、challenge-response、启动密钥传递和 I/O deadline 尚未完成）

## 1. 本阶段完成内容

- CE 7.5 固定源码 tag/commit：
  7.5 / 59930b596dabbd83e37191e4a58e72f09a9beb75。
- 新增 CE sidecar typed bridge：
  Cheat Engine/UniversalTrainerBridge.pas。
- bridge 使用固定 little-endian UTB7 frame，20 字节 header，命令只允许：
  Hello、Attach、FirstScan、NextScan、GetProgress、GetResults、Read、
  Write、CancelScan、NewScan、Shutdown。
- bridge 不接受 Lua source、Lua function name、目标进程注入、远程线程、
  driver、DBK 或 DBVM 操作。
- Rust 新增 TypedBridgeClient，负责 Hello secret、request_id、status、
  typed payload、结果分页和响应类型检查。
- Rust 新增受限 ce-typed-probe，只接受文件名为
  cheatengine-x86_64-asInvoker.exe 和 helper-target.exe 的本地文件。

## 2. 运行基线

~~~text
Compiler: Lazarus 2.2.2 / FPC 3.2.2 / x86_64-win64
CE runtime: .\.tmp-ce-audit\ce75-runtime\cheatengine-x86_64-asInvoker.exe
CE runtime SHA-256: 5FC4E82670F6BDDEF713618694E53D19D825298DD246611EBC3442F39C25A756
Rust probe: .\target\x86_64-pc-windows-msvc\release\ce-typed-probe.exe
Target: .\target\x86_64-pc-windows-msvc\release\helper-target.exe
Launch: -UTBRIDGE:<pipe-name>:<session-secret>
Elevation: asInvoker; no UAC prompt
~~~

最终结果文件：

.\.tmp-ce-audit\ce-typed-bridge-probe-result.json

该 JSON 记录了实际运行 PID、地址、CE provenance、运行时 SDDL 和所有探针项；
不包含 session secret。

## 3. 端到端结果

| 探针项 | 结果 | 当前证据 |
|---|---|---|
| helper-target startup | PASS | PID 12160，x64 MSVC release |
| x64 process identity | PASS | ProcessManager::inspect，路径为工作区 helper-target |
| typed bridge pipe ACL | PASS | 运行时 SDDL 为当前用户 SID 的 protected DACL，无 WD/AN |
| typed Hello/provenance | PASS | CE 7.5，commit 与固定基线一致 |
| typed Attach | PASS | 仅 user-mode limited OpenProcess |
| typed direct read | PASS | Int32 123456、Int64 9876543210、Float32 87.5、Float64 1234.5 |
| Exact Int32 | PASS | total 1，helper 地址命中 |
| Exact Int64 | PASS | total 1，helper 地址命中 |
| Exact Float32 | PASS | total 1，helper 地址命中 |
| Exact Float64 | PASS | total 1，helper 地址命中 |
| result paging | PASS | 请求 limit 1，返回页与 total 一致；随后分页查找目标地址 |
| typed read/write/read-back | PASS | 四种类型均完成写入与回读；Int32 123456 -> 999 -> 123456 |
| Unknown Initial + Increased | PASS | helper inc 后目标 Int32 地址保留，结果 total 46 |
| scan cancellation | PASS | bridge 映射 TMemScan.TerminateScan(false)，目标仍存活 |
| worker/target exit isolation | PASS | CE 停止后 helper-target 仍响应 hold |

## 4. ACL 修复证据

本阶段没有把静态 SDDL 当作运行时通过依据，实际探针曾捕获以下失败：

1. D:(A;;FA;;;OW) 中 OW 是 Owner Rights，不是当前用户，且未禁止继承；
   运行时 DACL 出现 WD/Everyone 和 AN/Anonymous，判定 FAIL。
2. 改成 D:P(A;;FA;;;CO) 后，protected DACL 生效但客户端 token 未稳定匹配，
   客户端出现 ACCESS_DENIED。
3. 最终方案从 CE 当前进程 token 读取真实用户 SID，使用
   D:P(A;;FA;;;<current-user-SID>)，server handle 追加 WRITE_DAC，并以
   SetKernelObjectSecurity 强制写入。Rust client 在同一实际 pipe handle 上
   读取 SDDL，最终 PASS。

因此当前 bridge pipe 的窄 ACL 有源码路径和运行时 SDDL 两层证据；没有把
stock CE Lua server 的宽 ACL 误认为产品 bridge ACL。

## 5. 工程验证

以下命令均在 x64 MSVC target 下执行：

~~~powershell
cargo fmt --all -- --check
cargo test --workspace --locked --target x86_64-pc-windows-msvc
cargo clippy --workspace --all-targets --all-features --target x86_64-pc-windows-msvc --locked -- -D warnings
cargo build --workspace --release --locked --target x86_64-pc-windows-msvc
~~~

结果：

- Rustfmt：PASS
- workspace tests：PASS，backend 13 个、trainer-core 4 个
- strict Clippy：PASS
- x64 MSVC release build：PASS
- CE 7.5 x64 source build：PASS，完整重建最终链接成功
- typed bridge probe：PASS

## 6. 仍未放行的内容

- Hello 目前是启动参数传递的固定长度 PSK 明文比较，不是
  challenge-response；生产应改为 launcher 通过继承句柄传递 secret，并加入
  nonce、session binding 和 replay protection。
- Rust 当前 File named-pipe I/O 没有独立 read/write deadline；probe 的进程
  启动与扫描轮询有超时，但生产 bridge 仍需 overlapped I/O 或等价 deadline。
- CE 源码包含混合许可证和核心文件的权利保留声明；逐文件 license/SBOM/
  notices/source correspondence 未闭环。
- CE runtime 只允许本地研究，不进入 UniversalTrainer 发布目录；不声称已取得
  CE 7.5 再分发许可。
- 没有运行真实网络游戏、反作弊环境或第三方目标；helper-target 结果不能
  外推为通用游戏兼容性。

## 7. 当前结论

~~~text
CE 7.5 source provenance: PASS
CE 7.5 x64 no-UAC build: PASS
typed allow-list bridge source/build: PASS
typed Rust client source/tests/build: PASS
typed bridge helper-target E2E: PASS
runtime pipe ACL (no WD/AN): PASS
challenge-response/session binding: NOT RUN
independent I/O deadline: NOT RUN
license/re-distribution: NO-GO
product release readiness: NO-GO
~~~

历史 legacy Lua pipe 对照结果仍保留在
docs/CE-INTEGRATION-PROBE-RESULT.md；该通道仍是任意 Lua
script/function dispatch，不得作为产品 IPC。

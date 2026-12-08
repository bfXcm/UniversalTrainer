# Phase 0 骨架验证结果

> 当前阶段：Phase 1 typed bridge 结果见 docs/PHASE1-TYPED-BRIDGE-RESULT.md；本文件保留 Phase 0 历史证据

> 日期：2026-08-28  
> 结论：`PARTIAL`  
> 范围：源代码骨架、CE legacy protocol adapter、CE 7.5 no-UAC research runtime、helper-target、eframe GUI 启动 smoke；不包含产品 typed bridge 与再分发放行

## 已完成

- 创建 Cargo workspace：`trainer-core`、`ce-backend`、`trainer-app`、`helper-target`。
- 创建 `trainer-core` 的进程身份、x64 架构、四种 V0.1 数据类型、扫描模式和 CE 类型映射合同。
- 创建 fail-closed 的 `CeBackend` 外壳；没有 runtime provenance 时不会执行命令。
- 创建研究专用 `LuaPipeClient`，封装 CE legacy command-1/command-3 framing、参数/返回值边界和固定的 scan/read/write helper 映射。
- 创建 `scripts/ce-integration-probe.ps1`，已支持 stock table research mode 和 no-UAC `CommandLinePipe` research mode。
- 创建自有 `helper-target`：Int32、Int64、Float32、Float64、地址输出、inc/dec/hold/set/quit 命令。
- 接入 eframe 0.36.1 GUI：进程刷新、x64 目标选择、只读身份检查和窗口生命周期。

## 本轮验证

| 验证项 | 结果 | 证据 |
|---|---|---|
| Rust 源码 UTF-8 | `PASS` | 工作区源码 UTF-8 严格解码通过 |
| Rustfmt | `PASS` | Rust 1.96.0 rustfmt，所有 crate `.rs` 文件 `--check` 通过 |
| PowerShell probe 脚本解析 | `PASS` | `Parser.ParseFile` 无语法错误 |
| Cargo workspace 元数据 | `PASS` | `cargo metadata --offline --no-deps --format-version 1` |
| helper x64 MSVC 编译 | `PASS` | Rust 1.96.0 `x86_64-pc-windows-msvc`；release artifact |
| helper 运行 smoke | `PASS` | MSVC release；Int32/Int64 `inc/dec`、Float32 `87.5 → 10.25`、Float64 `1234.5 → 999.75`，地址保持稳定 |
| Cargo workspace tests | `PASS` | Rust 1.96.0、x64 MSVC；9 个单元测试通过，doctest 0 个 |
| Cargo Clippy | `PASS` | x64 MSVC；`--workspace --all-targets --all-features --locked -- -D warnings` |
| x64 MSVC release build | `PASS` | Visual Studio Build Tools 17.14.39 / MSVC 14.44.35207；`cargo build --workspace --release --locked --target x86_64-pc-windows-msvc` |
| GUI/window startup smoke | `PASS` | `trainer-app.exe` 成功创建标题为 `UniversalTrainer` 的窗口并退出；未执行真实目标交互 |
| CE 7.5 x64 source build | `PASS` | tag `7.5` / commit `59930b596dabbd83e37191e4a58e72f09a9beb75`；Lazarus 2.2.2 / FPC 3.2.2 |
| CE 7.5 no-UAC runtime 启动/IPC | `PASS` | `asInvoker` research variant + `-UTLUA:<pipe>`，普通用户启动 named pipe 成功 |
| CE MemScan/FoundList/读写 | `PASS` | 自有 x64 helper；目标页/全范围 Int32 Exact、FoundList index、typed read/write 回读通过 |
| CE Unknown/Next Scan | `PASS` | Unknown region snapshot、Decreased/Unchanged/Increased 均保留 helper 地址 |

## 关键 artifact

```text
target/x86_64-pc-windows-msvc/release/trainer-app.exe
SHA-256: BBFF7F4DEDE22633E96549D5E45539901F8AA151FE390E6584CE1ED20F2209C5

target/x86_64-pc-windows-msvc/release/helper-target.exe
SHA-256: ACA69F6F58AFE00CAF1A14B9DB1AB31C059756C18C1F6865BC84680C5DF375F3

.tmp-ce-audit/ce75-runtime/cheatengine-x86_64-asInvoker.exe
SHA-256: 220840874864CAD6054C294CE6962844766F07CB2F0D87CBB0C5C639CB77FE95
```

此前的 GNU artifact 仅用于早期 helper smoke，不是最终发布构建。当前 MSVC release artifact 是主要开发验证产物；CE runtime 仅作为本地研究 runtime，typed bridge 和产品发布许可仍未闭环。

## 当前阻断和下一步

1. 产品级 CE typed/authenticated bridge 尚未实现；stock Lua server 仍只能作为 legacy research adapter，当前 bridge 为 `NO-GO`。
2. legacy `TMemscan.TerminateScan` 未经 Lua 暴露，scan cancellation 为 `NOT RUN`；worker/target exit isolation 也为 `NOT RUN`。
3. 已通过 `cargo fmt --all -- --check`、`cargo test --workspace --locked --target x86_64-pc-windows-msvc`、严格 Clippy、x64 MSVC release build、CE 7.5 x64 source build 和 no-UAC helper probe。
4. 当前 probe 证据见 `docs/CE-INTEGRATION-PROBE-RESULT.md`；CE runtime 不得复制进 UniversalTrainer 发布目录，直到许可证/notice/typed bridge 门禁闭环。

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

use speedhack_agent::AgentState;
use speedhack_agent::ipc::{IpcClient, IpcMessageType};
use trainer_core::process::{OwnedHandle, ProcessManager};

#[allow(dead_code)]
#[derive(Debug)]
struct BenchResult {
    physical_ms: f64,
    qpc_ms: f64,
    qpc_scale: f64,
    tick_ms: f64,
    tick_scale: f64,
    samples: usize,
    monotonic: bool,
}

fn read_bench_result<R: BufRead>(reader: &mut R) -> BenchResult {
    let mut line = String::new();
    loop {
        line.clear();
        let bytes = reader
            .read_line(&mut line)
            .expect("read line from target stdout");
        if bytes == 0 {
            panic!("Target process stdout closed unexpectedly before [BENCH] output");
        }
        let trimmed = line.trim();
        if trimmed.starts_with("[BENCH]") {
            // [BENCH] physical_ms=405.12 qpc_ms=202.50 qpc_scale=0.500x tick_ms=200.00 tick_scale=0.494x samples=39 monotonic=true
            let tokens: Vec<&str> = trimmed.split_whitespace().collect();
            let mut physical_ms = 0.0;
            let mut qpc_ms = 0.0;
            let mut qpc_scale = 0.0;
            let mut tick_ms = 0.0;
            let mut tick_scale = 0.0;
            let mut samples = 0;
            let mut monotonic = false;

            for token in tokens.iter().skip(1) {
                if let Some(val) = token.strip_prefix("physical_ms=") {
                    physical_ms = val.parse().unwrap_or(0.0);
                } else if let Some(val) = token.strip_prefix("qpc_ms=") {
                    qpc_ms = val.parse().unwrap_or(0.0);
                } else if let Some(val) = token.strip_prefix("qpc_scale=") {
                    qpc_scale = val.trim_end_matches('x').parse().unwrap_or(0.0);
                } else if let Some(val) = token.strip_prefix("tick_ms=") {
                    tick_ms = val.parse().unwrap_or(0.0);
                } else if let Some(val) = token.strip_prefix("tick_scale=") {
                    tick_scale = val.trim_end_matches('x').parse().unwrap_or(0.0);
                } else if let Some(val) = token.strip_prefix("samples=") {
                    samples = val.parse().unwrap_or(0);
                } else if let Some(val) = token.strip_prefix("monotonic=") {
                    monotonic = val == "true";
                }
            }

            return BenchResult {
                physical_ms,
                qpc_ms,
                qpc_scale,
                tick_ms,
                tick_scale,
                samples,
                monotonic,
            };
        }
    }
}

fn trigger_bench(child: &mut Child, duration_ms: u64) {
    if let Some(stdin) = child.stdin.as_mut() {
        writeln!(stdin, "speed_bench {duration_ms}").expect("write speed_bench command");
        stdin.flush().expect("flush stdin");
    }
}

#[test]
fn test_live_speedhack_dll_injection_and_quantized_speed_control() {
    // 1. 定位目标可执行文件与待注入 DLL 路径
    let mut target_path = std::env::current_exe().unwrap();
    target_path.pop(); // deps
    target_path.pop(); // debug
    target_path.push("helper-target.exe");
    if !target_path.exists() {
        target_path = std::path::PathBuf::from("target/debug/helper-target.exe");
    }

    let mut dll_path = std::env::current_exe().unwrap();
    dll_path.pop(); // deps
    dll_path.pop(); // debug
    dll_path.push("speedhack_agent.dll");
    if !dll_path.exists() {
        dll_path = std::path::PathBuf::from("target/debug/speedhack_agent.dll");
    }

    assert!(target_path.exists(), "helper-target.exe must exist");
    assert!(dll_path.exists(), "speedhack_agent.dll must exist");

    // 2. 启动 helper-target 测试目标子进程
    let mut child = Command::new(&target_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("Failed to spawn helper-target");

    let pid = child.id();
    let mut stdout_reader = BufReader::new(child.stdout.take().expect("piped stdout"));

    // 稍等目标进程就绪
    thread::sleep(Duration::from_millis(200));

    // 3. 基准测试：未注入时的原生时钟基准 (1.0x)
    trigger_bench(&mut child, 300);
    let baseline = read_bench_result(&mut stdout_reader);
    println!(">> 未注入原生硬件时钟基准: {:?}", baseline);
    assert!(baseline.samples >= 10);
    assert!(
        baseline.monotonic,
        "Baseline hardware clock must be monotonic"
    );
    assert!(
        baseline.qpc_scale >= 0.85 && baseline.qpc_scale <= 1.15,
        "Baseline QPC scale must be ~1.0x, got {:.3}x",
        baseline.qpc_scale
    );

    // 4. 打开目标进程（显式包含 PROCESS_CREATE_THREAD）并执行显式生命周期的 DLL 注入与随机绑定 Session 的 IPC 启动
    let handle = OwnedHandle::open_for_injection(pid)
        .expect("Failed to open process with injection permission");
    let session_id = 0x1234_5678_9ABC_DEF0_u64;
    let module_base = handle
        .inject_and_start_speedhack_with_session(&dll_path, session_id)
        .expect("DLL injection and explicit IPC start must succeed");
    assert!(module_base > 0, "Injected module base must be non-zero");

    // 验证模块枚举能够解析出该 64 位模块
    let modules = ProcessManager::enumerate_modules(pid).expect("enumerate modules");
    let injected_mod = modules
        .iter()
        .find(|m| m.name.eq_ignore_ascii_case("speedhack_agent.dll"));
    assert!(
        injected_mod.is_some(),
        "speedhack_agent.dll must be present in target module list"
    );
    assert_eq!(injected_mod.unwrap().base_address, module_base);

    // 5. 先验证错误 Session ID 无法劫持或访问绑定管道，再建立合法连接
    let unauthorized_client = IpcClient::new(pid, 0xDEAD_BEEF_CAFE_BABE);
    assert!(
        unauthorized_client.hello().is_err(),
        "mismatched session_id must be rejected by bound IPC server"
    );

    let client = IpcClient::new(pid, session_id);

    // 发送 Hello 握手
    let hello_resp = client.hello().expect("IPC hello handshake must succeed");
    assert_eq!(hello_resp.pid, pid);
    assert_eq!(hello_resp.session_id, session_id);
    assert_eq!(hello_resp.status, AgentState::Initialized as i32);

    // 6. 启动时钟拦截 (Start)
    let start_resp = client.start().expect("IPC start must succeed");
    assert_eq!(start_resp.status, 0);

    let status_resp = client.get_status().expect("get status");
    assert_eq!(status_resp.status, AgentState::Active as i32);

    // 7. 量化测试一：0.5x 半速 (Slow Motion)
    let set_half_resp = client.set_speed(0.5).expect("set speed 0.5x");
    assert_eq!(set_half_resp.status, 0);
    assert!((set_half_resp.speed - 0.5).abs() < f64::EPSILON);

    trigger_bench(&mut child, 400);
    let bench_half = read_bench_result(&mut stdout_reader);
    println!(">> 0.5x 半速实测结果: {:?}", bench_half);
    assert!(
        bench_half.monotonic,
        "0.5x scaling must preserve monotonicity"
    );
    assert!(
        bench_half.qpc_scale >= 0.40 && bench_half.qpc_scale <= 0.60,
        "0.5x QPC scale should be ~0.50x, observed {:.3}x",
        bench_half.qpc_scale
    );
    assert!(
        bench_half.tick_scale >= 0.38 && bench_half.tick_scale <= 0.62,
        "0.5x Tick scale should be ~0.50x, observed {:.3}x",
        bench_half.tick_scale
    );

    // 8. 量化测试二：2.0x 两倍速 (Fast Forward)
    let set_double_resp = client.set_speed(2.0).expect("set speed 2.0x");
    assert_eq!(set_double_resp.status, 0);
    assert!((set_double_resp.speed - 2.0).abs() < f64::EPSILON);

    trigger_bench(&mut child, 400);
    let bench_double = read_bench_result(&mut stdout_reader);
    println!(">> 2.0x 两倍速实测结果: {:?}", bench_double);
    assert!(
        bench_double.monotonic,
        "2.0x scaling must preserve monotonicity"
    );
    assert!(
        bench_double.qpc_scale >= 1.70 && bench_double.qpc_scale <= 2.30,
        "2.0x QPC scale should be ~2.00x, observed {:.3}x",
        bench_double.qpc_scale
    );
    assert!(
        bench_double.tick_scale >= 1.65 && bench_double.tick_scale <= 2.35,
        "2.0x Tick scale should be ~2.00x, observed {:.3}x",
        bench_double.tick_scale
    );

    // 9. 量化测试三：1.0x 原速恢复
    let set_normal_resp = client.set_speed(1.0).expect("set speed 1.0x");
    assert_eq!(set_normal_resp.status, 0);
    assert!((set_normal_resp.speed - 1.0).abs() < f64::EPSILON);

    trigger_bench(&mut child, 300);
    let bench_normal = read_bench_result(&mut stdout_reader);
    println!(">> 1.0x 原速恢复实测结果: {:?}", bench_normal);
    assert!(
        bench_normal.monotonic,
        "1.0x scaling must preserve monotonicity"
    );
    assert!(
        bench_normal.qpc_scale >= 0.85 && bench_normal.qpc_scale <= 1.15,
        "1.0x QPC scale should be ~1.00x, observed {:.3}x",
        bench_normal.qpc_scale
    );

    // 10. 停止拦截 (Stop) 并验证时钟恢复
    let stop_resp = client.stop().expect("IPC stop must succeed");
    assert_eq!(stop_resp.status, 0);

    let status_after_stop = client.get_status().expect("get status after stop");
    assert_eq!(status_after_stop.status, AgentState::Stopped as i32);

    trigger_bench(&mut child, 300);
    let bench_stopped = read_bench_result(&mut stdout_reader);
    println!(">> 停止 Hook 后实测结果: {:?}", bench_stopped);
    assert!(
        bench_stopped.monotonic,
        "Clock after Stop must be monotonic"
    );
    assert!(
        bench_stopped.qpc_scale >= 0.85 && bench_stopped.qpc_scale <= 1.15,
        "Clock after Stop should restore to ~1.00x, observed {:.3}x",
        bench_stopped.qpc_scale
    );

    // 11. 优雅下线 (Shutdown)
    let shutdown_resp = client
        .send_request(IpcMessageType::Shutdown, 1.0)
        .expect("IPC shutdown");
    assert_eq!(shutdown_resp.status, 0);

    // 12. 退出测试目标子进程并验证无崩溃
    if let Some(stdin) = child.stdin.as_mut() {
        let _ = writeln!(stdin, "quit");
        let _ = stdin.flush();
    }

    let exit_status = child.wait().expect("child exit");
    assert!(
        exit_status.success(),
        "Target process must exit cleanly without crash"
    );
}

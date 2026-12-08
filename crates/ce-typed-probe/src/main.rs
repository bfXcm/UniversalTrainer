use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use ce_backend::{ResultsPayload, TypedBridgeClient, TypedBridgeError};
use serde::Serialize;
use trainer_core::process::ProcessManager;
use trainer_core::{Architecture, NextScanFilter, ScanMode, ScanRequest, ValueType};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct Args {
    ce: PathBuf,
    helper: PathBuf,
    output: PathBuf,
}

#[derive(Debug, Serialize)]
struct ProbeItem {
    name: String,
    status: &'static str,
    detail: String,
}

#[derive(Debug, Serialize)]
struct ProbeReport {
    runtime: String,
    helper: String,
    overall: &'static str,
    results: Vec<ProbeItem>,
}

struct ProcessGuard {
    child: Child,
}

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

impl ProcessGuard {
    fn wait_for_exit(&mut self, timeout: Duration) -> Result<Duration> {
        let started = Instant::now();
        loop {
            if self.child.try_wait()?.is_some() {
                return Ok(started.elapsed());
            }
            if started.elapsed() >= timeout {
                break;
            }
            sleep(Duration::from_millis(25));
        }

        let _ = self.child.kill();
        let _ = self.child.wait();
        bail!(
            "CE worker did not self-exit within {}; forced cleanup kill was required",
            format_duration(timeout)
        )
    }
}

fn main() -> Result<()> {
    let args = parse_args()?;
    let runtime = args.ce.display().to_string();
    let helper = args.helper.display().to_string();
    let output = args.output.clone();
    let report = match run_probe(&args) {
        Ok(results) => ProbeReport {
            runtime,
            helper,
            overall: "PASS",
            results,
        },
        Err(error) => ProbeReport {
            runtime,
            helper,
            overall: "FAIL",
            results: vec![ProbeItem {
                name: String::from("typed bridge probe"),
                status: "FAIL",
                detail: format!("{error:#}"),
            }],
        },
    };
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    let serialized = serde_json::to_string_pretty(&report)?;
    fs::write(&output, format!("{serialized}\n"))
        .with_context(|| format!("write {}", output.display()))?;
    println!("{serialized}");
    if report.overall != "PASS" {
        bail!("typed bridge probe failed; see {}", output.display());
    }
    Ok(())
}

fn parse_args() -> Result<Args> {
    let mut ce = None;
    let mut helper = None;
    let mut output = PathBuf::from(r".tmp-ce-audit\ce-typed-bridge-probe-result.json");
    let mut arguments = std::env::args_os().skip(1);
    while let Some(argument) = arguments.next() {
        match argument.to_string_lossy().as_ref() {
            "--ce" => ce = arguments.next().map(PathBuf::from),
            "--helper" => helper = arguments.next().map(PathBuf::from),
            "--output" => {
                output = PathBuf::from(arguments.next().context("--output needs a path")?)
            }
            other => bail!("unknown argument {other}; expected --ce, --helper or --output"),
        }
    }
    let ce = canonicalize_required(ce.context("--ce is required")?)?;
    let helper = canonicalize_required(helper.context("--helper is required")?)?;
    if file_name(&ce) != "universaltrainer-ce-worker-x86_64.exe" {
        bail!("--ce must name universaltrainer-ce-worker-x86_64.exe");
    }
    if file_name(&helper) != "helper-target.exe" {
        bail!("--helper must name helper-target.exe");
    }
    Ok(Args { ce, helper, output })
}

fn canonicalize_required(path: PathBuf) -> Result<PathBuf> {
    if !path.is_file() {
        bail!("file not found: {}", path.display());
    }
    Ok(fs::canonicalize(path)?)
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
}

fn run_probe(args: &Args) -> Result<Vec<ProbeItem>> {
    let mut results = Vec::new();
    let mut helper = ProcessGuard {
        child: Command::new(&args.helper)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("start {}", args.helper.display()))?,
    };
    let mut helper_input = helper
        .child
        .stdin
        .take()
        .context("helper stdin unavailable")?;
    let helper_output = helper
        .child
        .stdout
        .take()
        .context("helper stdout unavailable")?;
    let mut helper_output = BufReader::new(helper_output);
    let helper_header = read_line(&mut helper_output, "helper header")?;
    let _helper_commands = read_line(&mut helper_output, "helper command list")?;
    let helper_values = read_line(&mut helper_output, "helper values")?;
    let helper_pid = parse_decimal_field(&helper_header, "pid")? as u32;
    let addresses = HelperAddresses::parse(&helper_values)?;
    results.push(ProbeItem {
        name: String::from("helper-target startup"),
        status: "PASS",
        detail: format!("pid={helper_pid} int32=0x{:016X}", addresses.int32),
    });

    let identity = ProcessManager::inspect(helper_pid)
        .context("inspect helper-target identity")?
        .identity;
    if identity.architecture != Architecture::X64 {
        bail!(
            "helper-target architecture is {:?}, expected X64",
            identity.architecture
        );
    }
    results.push(ProbeItem {
        name: String::from("x64 process identity"),
        status: "PASS",
        detail: format!("pid={} path={}", identity.pid, identity.exe_path),
    });

    let pipe_name = unique_name("UniversalTrainerTypedProbe");
    let secret = session_secret();
    let secret_hex = hex_encode(&secret);
    let mut ce = ProcessGuard {
        child: Command::new(&args.ce)
            .arg(format!("-UTBRIDGE:{pipe_name}:{secret_hex}"))
            .current_dir(args.ce.parent().context("CE executable has no parent")?)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("start {}", args.ce.display()))?,
    };
    let mut client = connect_with_retry(&pipe_name, secret, &mut ce.child)?;
    let pipe_sddl = client.pipe_security_sddl()?;
    let normalized_pipe_sddl = pipe_sddl.to_ascii_uppercase();
    if normalized_pipe_sddl.contains(";;;WD") || normalized_pipe_sddl.contains("EVERYONE") {
        bail!("typed bridge pipe ACL is broader than owner-only: {pipe_sddl}");
    }
    results.push(ProbeItem {
        name: String::from("typed bridge pipe ACL"),
        status: "PASS",
        detail: pipe_sddl,
    });
    let hello = client.hello().context("typed bridge hello")?;
    if hello.runtime_version != "7.5"
        || hello.source_commit != "59930b596dabbd83e37191e4a58e72f09a9beb75"
    {
        bail!(
            "unexpected CE provenance: {} {}",
            hello.runtime_version,
            hello.source_commit
        );
    }
    results.push(ProbeItem {
        name: String::from("typed bridge hello/provenance"),
        status: "PASS",
        detail: format!(
            "CE {} commit {}",
            hello.runtime_version, hello.source_commit
        ),
    });

    client.attach(identity.pid).context("typed bridge attach")?;
    results.push(ProbeItem {
        name: String::from("typed bridge attach"),
        status: "PASS",
        detail: format!("pid={helper_pid}"),
    });

    let direct_values = [
        ("Int32", addresses.int32, ValueType::Int32, "123456"),
        ("Int64", addresses.int64, ValueType::Int64, "9876543210"),
        ("Float32", addresses.float32, ValueType::Float32, "87.5"),
        ("Float64", addresses.float64, ValueType::Float64, "1234.5"),
    ];
    for (name, address, value_type, expected) in direct_values {
        let value = client
            .read_value(address, value_type)
            .with_context(|| format!("read {name} at 0x{address:016X}"))?;
        if !numeric_text_matches(&value, expected, value_type) {
            bail!("{name} read returned {value}, expected {expected}");
        }
        results.push(ProbeItem {
            name: format!("typed direct read {name}"),
            status: "PASS",
            detail: format!("address=0x{address:016X} value={value}"),
        });
    }

    for (name, address, value_type, value) in direct_values {
        let request = ScanRequest {
            session_id: String::from("ce-typed-probe"),
            identity: identity.clone(),
            value_type,
            mode: ScanMode::Exact,
            value: Some(String::from(value)),
            value2: None,
            alignment: Some(natural_alignment(value_type)),
            mapped_memory: false,
        };
        client
            .new_scan()
            .with_context(|| format!("new {name} scan"))?;
        client
            .first_scan(&request)
            .with_context(|| format!("start exact {name} scan"))?;
        let page = wait_for_results(&mut client, DEFAULT_TIMEOUT)
            .with_context(|| format!("finish exact {name} scan"))?;
        if page.total == 0 {
            bail!("exact {name} scan returned no results");
        }
        let first_page = client
            .results(0, 1)
            .with_context(|| format!("page exact {name} results"))?;
        if first_page.items.len() > 1 || first_page.total != page.total {
            bail!("exact {name} result page contract mismatch");
        }
        let found = find_address(&mut client, page.total, address)?;
        if !found {
            bail!("exact {name} scan did not contain 0x{address:016X}");
        }
        results.push(ProbeItem {
            name: format!("Exact {name} scan + result paging"),
            status: "PASS",
            detail: format!("total={} address=0x{address:016X}", page.total),
        });
    }

    client
        .write_value(addresses.int32, ValueType::Int32, "999")
        .context("write Int32")?;
    let written = client
        .read_value(addresses.int32, ValueType::Int32)
        .context("read Int32 after write")?;
    if written != "999" {
        bail!("Int32 write/read-back returned {written}");
    }
    send_helper(&mut helper_input, &mut helper_output, "set32 123456")?;
    let restored = client
        .read_value(addresses.int32, ValueType::Int32)
        .context("read restored Int32")?;
    if restored != "123456" {
        bail!("helper restore returned {restored}");
    }
    for (address, value_type, value, expected) in [
        (
            addresses.int64,
            ValueType::Int64,
            "1111111111",
            "1111111111",
        ),
        (addresses.float32, ValueType::Float32, "88.25", "88.25"),
        (addresses.float64, ValueType::Float64, "4321.5", "4321.5"),
    ] {
        client.write_value(address, value_type, value)?;
        let read_back = client.read_value(address, value_type)?;
        if !numeric_text_matches(&read_back, expected, value_type) {
            bail!("typed write/read-back at 0x{address:016X} returned {read_back}");
        }
    }
    send_helper(&mut helper_input, &mut helper_output, "set64 9876543210")?;
    send_helper(&mut helper_input, &mut helper_output, "setf32 87.5")?;
    send_helper(&mut helper_input, &mut helper_output, "setf64 1234.5")?;
    results.push(ProbeItem {
        name: String::from("typed read/write/read-back"),
        status: "PASS",
        detail: String::from("Int32, Int64, Float32 and Float64"),
    });

    client.new_scan().context("new unknown scan")?;
    let unknown = ScanRequest {
        session_id: String::from("ce-typed-probe-unknown"),
        identity: identity.clone(),
        value_type: ValueType::Int32,
        mode: ScanMode::UnknownInitial,
        value: None,
        value2: None,
        alignment: Some(4),
        mapped_memory: false,
    };
    client.first_scan(&unknown).context("start unknown scan")?;
    let _ = wait_for_results(&mut client, DEFAULT_TIMEOUT).context("finish unknown scan")?;
    send_helper(&mut helper_input, &mut helper_output, "inc")?;
    client
        .next_scan(NextScanFilter::Increased, None)
        .context("start increased next scan")?;
    let changed =
        wait_for_results(&mut client, DEFAULT_TIMEOUT).context("finish increased scan")?;
    if !find_address(&mut client, changed.total, addresses.int32)? {
        bail!("increased next scan did not contain Int32 address");
    }
    send_helper(&mut helper_input, &mut helper_output, "set32 123456")?;
    results.push(ProbeItem {
        name: String::from("Unknown Initial + Increased next scan"),
        status: "PASS",
        detail: format!("total={} address=0x{:016X}", changed.total, addresses.int32),
    });

    client.new_scan().context("new cancellation scan")?;
    client
        .first_scan(&unknown)
        .context("start cancellation scan")?;
    client.cancel_scan().context("cancel scan")?;
    if !ProcessManager::is_running(helper_pid).context("check target after cancellation")? {
        bail!("helper-target exited during scan cancellation");
    }
    results.push(ProbeItem {
        name: String::from("scan cancellation"),
        status: "PASS",
        detail: String::from("TMemScan.TerminateScan(false) acknowledged; target remained alive"),
    });

    client.shutdown().context("typed bridge shutdown")?;
    drop(client);
    let worker_exit_elapsed = ce
        .wait_for_exit(Duration::from_secs(5))
        .context("wait for CE worker self-exit")?;
    if !ProcessManager::is_running(helper_pid).context("check target after CE exit")? {
        bail!("helper-target exited when CE worker stopped");
    }
    send_helper(&mut helper_input, &mut helper_output, "hold")?;
    results.push(ProbeItem {
        name: String::from("worker/target exit isolation"),
        status: "PASS",
        detail: format!(
            "CE self-exited in {} while helper-target remained responsive; forced_kill=false",
            format_duration(worker_exit_elapsed)
        ),
    });
    Ok(results)
}

fn connect_with_retry(
    pipe_name: &str,
    secret: [u8; ce_backend::SESSION_SECRET_LEN],
    ce: &mut Child,
) -> Result<TypedBridgeClient<std::fs::File>> {
    let start = Instant::now();
    loop {
        match TypedBridgeClient::connect(pipe_name, secret) {
            Ok(client) => return Ok(client),
            Err(error) if start.elapsed() < DEFAULT_TIMEOUT => {
                if let Some(status) = ce.try_wait()? {
                    bail!("CE exited with {status} before typed pipe became available");
                }
                sleep(Duration::from_millis(100));
                let _ = error;
            }
            Err(error) => return Err(anyhow!("connect typed bridge: {error}")),
        }
    }
}

fn wait_for_results<T: std::io::Read + std::io::Write>(
    client: &mut TypedBridgeClient<T>,
    timeout: Duration,
) -> Result<ResultsPayload> {
    let start = Instant::now();
    loop {
        match client.results(0, 1) {
            Ok(results) => return Ok(results),
            Err(TypedBridgeError::Remote { status, .. })
                if status == ce_backend::BridgeStatus::Busy && start.elapsed() < timeout =>
            {
                sleep(Duration::from_millis(100));
            }
            Err(error) => return Err(anyhow!(error)),
        }
    }
}

fn find_address<T: std::io::Read + std::io::Write>(
    client: &mut TypedBridgeClient<T>,
    total: u64,
    target: u64,
) -> Result<bool> {
    let page_size = 10_000_u32;
    let mut offset = 0_u64;
    while offset < total && offset < 100_000 {
        let page = client.results(offset, page_size)?;
        if page.items.iter().any(|item| item.address == target) {
            return Ok(true);
        }
        if page.items.is_empty() {
            break;
        }
        offset += page.items.len() as u64;
    }
    Ok(false)
}

fn send_helper(
    input: &mut ChildStdin,
    output: &mut BufReader<ChildStdout>,
    command: &str,
) -> Result<String> {
    writeln!(input, "{command}")?;
    input.flush()?;
    read_line(output, "helper response")
}

fn read_line<R: BufRead>(reader: &mut R, label: &str) -> Result<String> {
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .with_context(|| format!("read {label}"))?;
    if line.is_empty() {
        bail!("{label} stream closed");
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

#[derive(Clone, Copy)]
struct HelperAddresses {
    int32: u64,
    int64: u64,
    float32: u64,
    float64: u64,
}

impl HelperAddresses {
    fn parse(line: &str) -> Result<Self> {
        let addresses = line
            .split_once("addresses ")
            .map(|(_, value)| value)
            .context("helper address section missing")?;
        Ok(Self {
            int32: parse_hex_field(addresses, "int32")?,
            int64: parse_hex_field(addresses, "int64")?,
            float32: parse_hex_field(addresses, "float32")?,
            float64: parse_hex_field(addresses, "float64")?,
        })
    }
}

fn parse_decimal_field(line: &str, field: &str) -> Result<u64> {
    let value = line
        .split_whitespace()
        .find_map(|part| part.strip_prefix(&format!("{field}=")))
        .context("decimal field missing")?;
    Ok(value.parse()?)
}

fn parse_hex_field(line: &str, field: &str) -> Result<u64> {
    let value = line
        .split_whitespace()
        .find_map(|part| part.strip_prefix(&format!("{field}=0x")))
        .context("hex field missing")?;
    Ok(u64::from_str_radix(value, 16)?)
}

fn natural_alignment(value_type: ValueType) -> u32 {
    value_type.natural_alignment()
}

fn numeric_text_matches(actual: &str, expected: &str, value_type: ValueType) -> bool {
    match value_type {
        ValueType::Int8 => actual.parse::<i8>().ok() == expected.parse::<i8>().ok(),
        ValueType::UInt8 => actual.parse::<u8>().ok() == expected.parse::<u8>().ok(),
        ValueType::Int16 => actual.parse::<i16>().ok() == expected.parse::<i16>().ok(),
        ValueType::UInt16 => actual.parse::<u16>().ok() == expected.parse::<u16>().ok(),
        ValueType::Int32 => actual.parse::<i32>().ok() == expected.parse::<i32>().ok(),
        ValueType::Int64 => actual.parse::<i64>().ok() == expected.parse::<i64>().ok(),
        ValueType::Float32 => actual.parse::<f32>().ok() == expected.parse::<f32>().ok(),
        ValueType::Float64 => actual.parse::<f64>().ok() == expected.parse::<f64>().ok(),
    }
}

fn unique_name(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{prefix}_{}_{}", std::process::id(), nanos)
}

fn session_secret() -> [u8; ce_backend::SESSION_SECRET_LEN] {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id() as u128;
    let mixed = nanos ^ (pid << 64) ^ 0xA5A5_5A5A_1234_5678_9ABC_DEF0_1357_2468_u128;
    let mut secret = [0_u8; ce_backend::SESSION_SECRET_LEN];
    for (index, byte) in secret.iter_mut().enumerate() {
        *byte = (mixed.rotate_left((index as u32) * 7) as u8) ^ (index as u8).wrapping_mul(29);
    }
    secret
}

fn hex_encode(value: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(value.len() * 2);
    for byte in value {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn format_duration(value: Duration) -> String {
    format!("{}ms", value.as_millis())
}

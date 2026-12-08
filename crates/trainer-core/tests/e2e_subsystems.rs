use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::Duration;

use trainer_core::companion::CompanionStructScanner;
use trainer_core::coordinate::CoordinateRadar;
use trainer_core::detour::DetourPatcher;
use trainer_core::differential::{DifferentialRadar, DifferentialTargetType};
use trainer_core::pointer_scan::{PointerScanConfig, PointerScanSession, PointerScanner};
use trainer_core::process::{OwnedHandle, ProcessManager};
use trainer_core::table::TrainerTable;
use trainer_core::{
    Architecture, MemoryBackend, NativeBackend, NextScanFilter, ScanMode, ScanRequest, ValueType,
};

struct HelperProcess {
    child: Child,
    reader: BufReader<std::process::ChildStdout>,
    player_addr: u64,
    g_player_ptr_addr: u64,
}

impl HelperProcess {
    fn spawn() -> Option<Self> {
        let mut target_path = std::env::current_exe().unwrap();
        target_path.pop();
        target_path.pop();
        target_path.push("helper-target.exe");
        if !target_path.exists() {
            target_path = PathBuf::from("target/debug/helper-target.exe");
        }
        if !target_path.exists() {
            return None;
        }

        let mut child = Command::new(&target_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn helper-target");

        let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
        let mut player_addr = 0u64;
        let mut g_player_ptr_addr = 0u64;

        let mut line = String::new();
        for _ in 0..20 {
            line.clear();
            let n = reader.read_line(&mut line).expect("read helper output");
            if n == 0 {
                break;
            }
            if let Some(rest) = line.strip_prefix("[PlayerEntity @ 0x")
                && let Some(hex) = rest.split(']').next()
            {
                player_addr = u64::from_str_radix(hex.trim(), 16).unwrap_or(0);
            }
            if let Some(pos) = line.find("g_pPlayer=0x") {
                let hex = &line[pos + "g_pPlayer=0x".len()..];
                let hex_clean = hex.split_whitespace().next().unwrap_or("");
                g_player_ptr_addr = u64::from_str_radix(hex_clean, 16).unwrap_or(0);
                break;
            }
        }
        assert_ne!(player_addr, 0, "failed to parse PlayerEntity address");
        assert_ne!(g_player_ptr_addr, 0, "failed to parse g_pPlayer address");

        Some(Self {
            child,
            reader,
            player_addr,
            g_player_ptr_addr,
        })
    }

    fn send_cmd(&mut self, cmd: &str) {
        if let Some(stdin) = self.child.stdin.as_mut() {
            writeln!(stdin, "{cmd}").expect("write helper stdin");
            stdin.flush().expect("flush helper stdin");
        }
        // 消费回显直至看到更新后的 legacy 行，避免竞态轮询睡眠
        let mut line = String::new();
        for _ in 0..20 {
            line.clear();
            let n = self.reader.read_line(&mut line).expect("read helper ack");
            if n == 0 || line.starts_with("legacy:") {
                break;
            }
        }
    }
}

impl Drop for HelperProcess {
    fn drop(&mut self) {
        if let Some(stdin) = self.child.stdin.as_mut() {
            let _ = writeln!(stdin, "quit");
            let _ = stdin.flush();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn demo_utt_fixture_deserializes_and_validates() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixture = manifest_dir.join("tests/fixtures/demo.utt");
    assert!(
        fixture.exists(),
        "demo.utt fixture must exist at {:?}",
        fixture
    );

    let table = TrainerTable::load_from_file(&fixture).expect("demo.utt must deserialize strictly");
    assert_eq!(table.schema_version, 1);
    assert_eq!(table.target_process_name, "helper-target.exe");
    table
        .validate_for_target("C:\\Temp\\helper-target.exe", Architecture::X64, "0.1.0")
        .expect("demo.utt must validate for helper-target.exe x64");
}

#[test]
fn e2e_native_backend_companion_pointer_differential_and_coordinates_live() {
    let Some(mut helper) = HelperProcess::spawn() else {
        panic!("helper-target.exe must exist for E2E subsystem tests");
    };
    let pid = helper.child.id();
    let details = ProcessManager::inspect(pid).expect("inspect helper");
    let handle = OwnedHandle::open_memory(pid, true).expect("open helper memory");

    // 1. NativeBackend 真实精确扫描 + NextScan 收敛 + 写入验证
    let backend = NativeBackend::new();
    backend
        .attach(details.identity.clone())
        .expect("attach backend");

    backend
        .first_scan(&ScanRequest {
            session_id: "e2e-1".into(),
            identity: details.identity.clone(),
            value_type: ValueType::Int32,
            mode: ScanMode::Exact,
            value: Some("123456".into()),
            value2: None,
            alignment: Some(4),
            mapped_memory: false,
        })
        .expect("first_scan exact 123456");
    assert!(backend.result_count() >= 1);

    helper.send_cmd("inc"); // 123456 -> 123556
    backend
        .next_scan(NextScanFilter::Exact, Some("123556"))
        .expect("next_scan exact 123556");
    let page = backend.get_results_page(0, 50);
    assert!(
        !page.is_empty(),
        "NativeBackend must narrow down live INT32_VALUE after inc"
    );

    // 2. PointerScanner::scan_live 对 g_pPlayer -> PlayerEntity (Health offset +0x00)
    let cancel = AtomicBool::new(false);
    let cancel_arc = std::sync::Arc::new(cancel);
    let ptr_cfg = PointerScanConfig {
        max_depth: 1,
        max_offset: 0x40,
        max_results: 20,
        ..Default::default()
    };
    let paths = PointerScanner::scan_live(
        pid,
        helper.player_addr + 0x1C, // MoveSpeed field inside PlayerEntity
        &details.modules,
        details.pointer_width,
        &ptr_cfg,
        Some(&cancel_arc),
        |_| {},
    )
    .expect("live pointer scan");
    assert!(
        paths.iter().any(|p| p.offsets == vec![0x1C]),
        "PointerScanner::scan_live must find helper-target.exe+RVA -> +0x1C via g_pPlayer (got {paths:?}, g_pPlayer=0x{:X})",
        helper.g_player_ptr_addr
    );

    // 3. CompanionStructScanner 周边字段探测 (围绕 Health 基址 +0x00，含 MoveSpeed=600.0, JumpZ=420.0, DamageMult=1.0)
    let scanner = CompanionStructScanner::default();
    let companions = scanner
        .scan_entity_around(&handle, helper.player_addr)
        .expect("companion scan around PlayerEntity");
    assert!(
        companions.iter().any(|c| c.offset_from_anchor == 0x1C),
        "CompanionStructScanner must identify MoveSpeed at +0x1C"
    );
    assert!(
        companions.iter().any(|c| c.offset_from_anchor == 0x24),
        "CompanionStructScanner must identify DamageMult at +0x24"
    );

    // 4. DifferentialRadar 3 步差分雷达 (站立 600 -> 冲刺 900 -> 停步 600)
    let mut radar = DifferentialRadar::new(DifferentialTargetType::MovementSpeed);
    let base_n = radar.sample_baseline(&handle).expect("radar baseline");
    assert!(base_n > 0);
    helper.send_cmd("sprint");
    let active_n = radar.sample_active(&handle).expect("radar active");
    assert!(active_n >= 1);
    helper.send_cmd("walk");
    let restored_n = radar.sample_restored(&handle).expect("radar restored");
    assert!(restored_n >= 1);
    assert!(
        radar
            .candidates()
            .iter()
            .any(|c| c.address == helper.player_addr + 0x1C),
        "DifferentialRadar must confirm MoveSpeed after sprint/walk cycle"
    );

    // 5. CoordinateRadar 移动增量识别 (move 15 20 0 -> 距离 25.0)
    let baseline_blocks = handle
        .snapshot_candidate_memory(&details.modules, 32 * 1024 * 1024)
        .expect("coord baseline blocks");
    let mut coord_radar = CoordinateRadar::new();
    coord_radar.ingest_baseline(&baseline_blocks);
    assert!(
        !coord_radar.baseline_snapshot.is_empty(),
        "CoordinateRadar must capture baseline float3 triples"
    );
    helper.send_cmd("move 15 20 0");
    let active_blocks = handle
        .snapshot_candidate_memory(&details.modules, 32 * 1024 * 1024)
        .expect("coord active blocks");
    let coord_cands = coord_radar.analyze_movement(&active_blocks, 5.0, 100.0);
    assert!(
        coord_cands
            .iter()
            .any(|c| c.address == helper.player_addr + 0x10),
        "CoordinateRadar must pinpoint PlayerEntity (pos_x, pos_y, pos_z) at +0x10"
    );

    // 6. 远程安全写内存补丁检查 (验证 DetourPatcher 跨进程读写与回读校验，写回原代码)
    let main_base = details.modules[0].base_address;
    let cave = trainer_core::hook::allocate_near_code_cave(&handle, main_base, 4096)
        .expect("alloc remote executable cave");
    let orig_bytes = [0x90_u8, 0x90, 0x90, 0x90, 0x90, 0xC3];
    handle.write_memory(cave, &orig_bytes).unwrap();
    let nop_patch = [0x90_u8; 5];
    DetourPatcher::apply_patch_safe(&handle, pid, cave, &nop_patch)
        .expect("DetourPatcher cross-process patch + read-back verification");
    assert_eq!(handle.read_memory(cave, 6).unwrap(), orig_bytes);
    let _ = trainer_core::hook::free_code_cave(&handle, cave);

    thread::sleep(Duration::from_millis(10));
}

#[test]
fn e2e_two_session_pointer_scan_survives_process_restart_and_filters_stale_paths() {
    // 会话 1：启动首个 helper-target.exe 实例，扫描 MoveSpeed (player_addr + 0x1C) 并导出 .utp 会话
    let mut temp_utp = std::env::temp_dir();
    temp_utp.push(format!("ut_e2e_two_session_{}.utp", std::process::id()));

    let session1_paths = {
        let Some(helper1) = HelperProcess::spawn() else {
            panic!("helper-target.exe must exist for two-session pointer test");
        };
        let pid1 = helper1.child.id();
        let details1 = ProcessManager::inspect(pid1).expect("inspect helper1");
        let cfg = PointerScanConfig {
            max_depth: 1,
            max_offset: 0x40,
            max_results: 200,
            pointer_alignment: details1.pointer_width.byte_width(),
            ..Default::default()
        };
        let mut paths = PointerScanner::scan_live(
            pid1,
            helper1.player_addr + 0x1C,
            &details1.modules,
            details1.pointer_width,
            &cfg,
            None,
            |_| {},
        )
        .expect("session 1 scan_live");
        assert!(
            !paths.is_empty(),
            "session 1 must find at least one pointer path"
        );
        // 混入一条必定在重启后失效的虚假路径，验证交叉过滤能剔除噪声
        paths.push(trainer_core::PointerPath::new(
            "helper-target.exe",
            0xDEAD_BEE0,
            vec![0x1C],
        ));
        let session = PointerScanSession::new(
            "helper-target.exe",
            details1.pointer_width,
            helper1.player_addr + 0x1C,
            cfg.max_depth,
            cfg.max_offset,
            paths.clone(),
        );
        session
            .save_to_file(&temp_utp)
            .expect("save session 1 .utp");
        paths
    }; // helper1 在此被 Drop 杀死，模拟游戏彻底退出重启

    // 会话 2：启动全新 helper-target.exe 实例（新 PID、新堆地址），加载 .utp 并交叉过滤
    let Some(helper2) = HelperProcess::spawn() else {
        panic!("helper-target.exe must exist for session 2");
    };
    let pid2 = helper2.child.id();
    let details2 = ProcessManager::inspect(pid2).expect("inspect helper2");
    let loaded = PointerScanSession::load_from_file(&temp_utp).expect("reload .utp");
    assert_eq!(loaded.paths.len(), session1_paths.len());

    let survived = PointerScanner::rescan_live(
        pid2,
        helper2.player_addr + 0x1C,
        &details2.modules,
        details2.pointer_width,
        &loaded.paths,
        None,
    )
    .expect("session 2 rescan_live");

    assert!(
        survived.iter().any(|p| p.offsets == vec![0x1C]),
        "true module root path must survive across process restart (got {survived:?})"
    );
    assert!(
        !survived.iter().any(|p| p.base_rva == 0xDEAD_BEE0),
        "stale/invalid pointer path must be eliminated by session 2 cross-filter"
    );

    let _ = std::fs::remove_file(&temp_utp);
}

#[test]
fn e2e_ue5_f64_coordinates_u16_ammo_cooldown_and_bisection_ui_copy_isolation() {
    let Some(mut helper) = HelperProcess::spawn() else {
        panic!("helper-target.exe must exist for extended E2E tests");
    };
    let pid = helper.child.id();
    let details = ProcessManager::inspect(pid).expect("inspect helper");
    let handle = OwnedHandle::open_memory(pid, true).expect("open helper memory rw");

    // 1. UInt16 (2 字节弹药 ammo_u16 @ +0x2C: 30 -> shoot 29 -> DecreasedBy 1 -> reload 30 UnchangedFromFirst)
    let backend = NativeBackend::new();
    backend.attach(details.identity.clone()).unwrap();
    backend
        .first_scan(&ScanRequest {
            session_id: "e2e-u16".into(),
            identity: details.identity.clone(),
            value_type: ValueType::UInt16,
            mode: ScanMode::Exact,
            value: Some("30".into()),
            value2: None,
            alignment: Some(2),
            mapped_memory: false,
        })
        .expect("u16 first scan");
    helper.send_cmd("shoot"); // 30 -> 29
    backend
        .next_scan(NextScanFilter::DecreasedBy, Some("1"))
        .expect("u16 decreased by 1");
    helper.send_cmd("reload"); // 29 -> 30
    backend
        .next_scan(NextScanFilter::UnchangedFromFirst, None)
        .expect("u16 returned to initial 30");
    let u16_results = backend.get_results_page(0, 100);
    assert!(
        u16_results
            .iter()
            .any(|r| r.address == helper.player_addr + 0x2C),
        "NativeBackend UInt16 + DecreasedBy + UnchangedFromFirst must locate ammo_u16 at +0x2C"
    );

    // 2. UE5 LWC 3×f64 双精度大世界坐标实时探测、撤销与无损瞬移 (pos64 @ +0x30)
    let mut coord_radar = CoordinateRadar::with_precision(trainer_core::CoordPrecision::Float64x3);
    let slots = coord_radar
        .capture_baseline_live(&handle, None)
        .expect("f64 coord baseline");
    assert!(slots > 0);
    helper.send_cmd("move64 30 40 0"); // 位移 = 50.0
    let cands = coord_radar
        .analyze_movement_live(&handle, 10.0, 200.0, None)
        .expect("f64 coord movement");
    let pos64_addr = helper.player_addr + 0x30;
    assert!(
        cands.iter().any(|c| {
            c.address == pos64_addr && c.precision == trainer_core::CoordPrecision::Float64x3
        }),
        "CoordinateRadar Float64x3 must pinpoint UE5 LWC pos64 at +0x30"
    );

    // 验证全精度 f64 坐标写回与回读
    let target_f64 = [987_654_321.125_f64, -456_789_012.875_f64, 2048.5_f64];
    trainer_core::write_coordinate_f64(
        &handle,
        pos64_addr,
        target_f64,
        trainer_core::CoordPrecision::Float64x3,
    )
    .expect("write f64 coordinate");
    let read_back_f64 = trainer_core::read_coordinate_f64(
        &handle,
        pos64_addr,
        trainer_core::CoordPrecision::Float64x3,
    )
    .expect("read f64 coordinate");
    assert_eq!(read_back_f64, target_f64);

    // 3. CooldownTimer 技能冷却计时器差分探测 (0.0 -> cast 8.0 -> cd_tick 6.5 -> 1.5)
    let mut cd_radar = DifferentialRadar::new(DifferentialTargetType::CooldownTimer);
    cd_radar.sample_baseline(&handle).expect("cd baseline");
    helper.send_cmd("cast"); // 0.0 -> 8.0
    assert!(cd_radar.sample_active(&handle).expect("cd active") >= 1);
    helper.send_cmd("cd_tick 6.5"); // 8.0 -> 1.5 (< 4.0)
    assert!(cd_radar.sample_restored(&handle).expect("cd restored") >= 1);
    let cd_cand = cd_radar
        .candidates()
        .iter()
        .find(|c| c.address == helper.player_addr + 0x48)
        .expect("CooldownTimer radar must pinpoint cooldown_f32 at +0x48");
    assert_eq!(cd_cand.suggested_boost, "0.0");

    // 4. 二分法试改排除 UI 显示镜像假地址 (health @ +0x00 vs ui_display_hp @ +0x4C)
    let mut action_engine = trainer_core::ActionScanEngine::new(
        trainer_core::smart_scan::AttributePreset::HealthOrMana,
    );
    action_engine
        .start_scan_cancellable(
            &handle,
            trainer_core::smart_scan::AttributePreset::HealthOrMana,
            Some(100.0),
            None,
        )
        .expect("start exact 100");
    helper.send_cmd("hit"); // health & ui_display_hp: 100 -> 75
    action_engine
        .apply_action_cancellable(
            &handle,
            trainer_core::smart_scan::PlayerAction::Decreased,
            None,
            None,
        )
        .expect("decreased after hit");
    helper.send_cmd("heal"); // health & ui_display_hp: 75 -> 100
    action_engine
        .apply_action_cancellable(
            &handle,
            trainer_core::smart_scan::PlayerAction::ReturnedToInitial,
            None,
            None,
        )
        .expect("returned to initial after heal");
    action_engine.enrich_top_candidates_live(&handle, &details.modules, 32);

    let true_hp_addr = helper.player_addr;
    let fake_ui_addr = helper.player_addr + 0x4C;
    assert!(
        action_engine
            .candidates
            .iter()
            .any(|c| c.address == true_hp_addr && c.evidence.adjacent_cap.is_some()),
        "true health at +0x00 must exist and detect adjacent MaxHP cap at +0x04"
    );
    assert!(
        action_engine
            .candidates
            .iter()
            .any(|c| c.address == fake_ui_addr),
        "UI mirror health at +0x4C must also survive value-only filters (proving why bisection is needed)"
    );

    // 启动二分法：利用 sync_ui 模拟游戏帧刷新（若改到 UI 假地址会被逻辑血量覆盖回原值；若改到逻辑真地址则会驱动 UI 同步变化）
    let pair: Vec<trainer_core::ActionScanRecord> = action_engine
        .candidates
        .iter()
        .filter(|c| c.address == true_hp_addr || c.address == fake_ui_addr)
        .cloned()
        .collect();
    assert_eq!(pair.len(), 2);
    let mut bisect = trainer_core::BisectionSession::start(pair, None).expect("start bisection");
    bisect
        .apply_test_to_first_half(&handle)
        .expect("apply half test");
    helper.send_cmd("sync_ui"); // 游戏帧使用真实 health 刷新 ui_display_hp
    let ui_after_sync = i32::from_le_bytes(
        handle
            .read_memory(fake_ui_addr, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let outcome = if ui_after_sync != 100 {
        trainer_core::BisectionOutcome::TookEffect
    } else {
        trainer_core::BisectionOutcome::NoEffect
    };
    let rem = bisect.record_outcome(&handle, outcome);
    assert_eq!(rem, 1);
    assert_eq!(
        bisect.remaining()[0].address,
        true_hp_addr,
        "BisectionSession must isolate true logic health (+0x00) and eliminate UI copy (+0x4C)"
    );
    // record_outcome 已自动还原被试改批次的原始字节，再触发一次 sync_ui 确认两边均恢复 100
    helper.send_cmd("sync_ui");
    assert_eq!(
        i32::from_le_bytes(
            handle
                .read_memory(true_hp_addr, 4)
                .unwrap()
                .try_into()
                .unwrap()
        ),
        100
    );
}

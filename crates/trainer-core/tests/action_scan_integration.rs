use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;
use trainer_core::action_scan::ActionScanEngine;
use trainer_core::process::OwnedHandle;
use trainer_core::smart_scan::{AttributePreset, PlayerAction};

#[test]
fn test_live_action_directed_fuzzy_and_exact_convergence() {
    let mut target_path = std::env::current_exe().unwrap();
    target_path.pop(); // deps
    target_path.pop(); // debug
    target_path.push("helper-target.exe");

    if !target_path.exists() {
        // Fallback search relative to workspace
        target_path = std::path::PathBuf::from("target/debug/helper-target.exe");
        if !target_path.exists() {
            return;
        }
    }

    let mut child = Command::new(&target_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("Failed to spawn helper-target");

    thread::sleep(Duration::from_millis(300));

    let pid = child.id();
    let handle = OwnedHandle::open_memory(pid, false).expect("Failed to open process");

    let mut engine = ActionScanEngine::new(AttributePreset::HealthOrMana);

    // Round 0: Initial capture with exact value 100.0 (Health in helper-target starts at 100)
    let initial_count = engine
        .start_scan(&handle, AttributePreset::HealthOrMana, Some(100.0))
        .expect("start_scan failed");

    assert!(
        initial_count > 0,
        "Initial scan should find candidates with 100.0"
    );
    assert_eq!(engine.round, 1);

    // Send "hit" to helper-target (Health drops from 100 to 75)
    if let Some(stdin) = child.stdin.as_mut() {
        let _ = writeln!(stdin, "hit");
        let _ = stdin.flush();
    }
    thread::sleep(Duration::from_millis(150));

    // Round 1: Filter by PlayerAction::Decreased
    let round1_count = engine
        .apply_action(&handle, PlayerAction::Decreased, None)
        .expect("apply_action Decreased failed");

    assert!(round1_count <= initial_count);
    assert_eq!(engine.round, 2);
    assert_eq!(engine.history_steps.len(), 2);

    // Send "heal" to helper-target (Health restores from 75 back to 100)
    if let Some(stdin) = child.stdin.as_mut() {
        let _ = writeln!(stdin, "heal");
        let _ = stdin.flush();
    }
    thread::sleep(Duration::from_millis(150));

    // Round 2: Filter by PlayerAction::Increased
    let round2_count = engine
        .apply_action(&handle, PlayerAction::Increased, None)
        .expect("apply_action Increased failed");

    assert!(round2_count <= round1_count);
    assert_eq!(engine.round, 3);
    assert_eq!(engine.history_steps.len(), 3);

    // Check candidate history breadcrumbs
    let cand = engine
        .candidates
        .iter()
        .find(|c| (c.current_value - 100.0).abs() < 0.001);
    assert!(
        cand.is_some(),
        "Should retain candidate that transitioned 100 -> 75 -> 100"
    );
    let cand = cand.unwrap();
    assert_eq!(cand.format_history(), "100.0 → 75.0 → 100.0");

    // Test undo functionality
    assert!(engine.undo_last_step());
    assert_eq!(engine.round, 2);
    assert_eq!(engine.candidates.len(), round1_count);

    // Clean up child process
    if let Some(stdin) = child.stdin.as_mut() {
        let _ = writeln!(stdin, "quit");
        let _ = stdin.flush();
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn test_live_action_directed_fuzzy_convergence() {
    let mut target_path = std::env::current_exe().unwrap();
    target_path.pop();
    target_path.pop();
    target_path.push("helper-target.exe");

    if !target_path.exists() {
        target_path = std::path::PathBuf::from("target/debug/helper-target.exe");
        if !target_path.exists() {
            return;
        }
    }

    let mut child = Command::new(&target_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("Failed to spawn helper-target");

    thread::sleep(Duration::from_millis(300));

    let pid = child.id();
    let handle = OwnedHandle::open_memory(pid, false).expect("Failed to open process");

    let mut engine = ActionScanEngine::new(AttributePreset::HealthOrMana);

    // Initial fuzzy snapshot: no exact numbers, samples all plausible ranges
    let fuzzy_initial_count = engine
        .start_scan(&handle, AttributePreset::HealthOrMana, None)
        .expect("fuzzy start_scan failed");

    assert!(
        fuzzy_initial_count > 0,
        "Fuzzy initial snapshot should sample candidates"
    );

    // Player action: hit (Health 100 -> 75)
    if let Some(stdin) = child.stdin.as_mut() {
        let _ = writeln!(stdin, "hit");
        let _ = stdin.flush();
    }
    thread::sleep(Duration::from_millis(150));

    let round1_count = engine
        .apply_action(&handle, PlayerAction::Decreased, None)
        .expect("apply_action Decreased failed");

    assert!(
        round1_count < fuzzy_initial_count,
        "Decreased action should significantly reduce candidate count"
    );

    // Player action: heal (Health 75 -> 100)
    if let Some(stdin) = child.stdin.as_mut() {
        let _ = writeln!(stdin, "heal");
        let _ = stdin.flush();
    }
    thread::sleep(Duration::from_millis(150));

    let round2_count = engine
        .apply_action(&handle, PlayerAction::Increased, None)
        .expect("apply_action Increased failed");

    assert!(
        round2_count <= round1_count,
        "Increased action should further converge candidates"
    );

    // Clean up
    if let Some(stdin) = child.stdin.as_mut() {
        let _ = writeln!(stdin, "quit");
        let _ = stdin.flush();
    }
    let _ = child.kill();
    let _ = child.wait();
}

use std::cell::UnsafeCell;
use std::io::{self, BufRead, Write};
use std::sync::atomic::{AtomicI32, AtomicI64, AtomicUsize, Ordering};

#[repr(C)]
pub struct SimulatedPlayerActor {
    pub health: i32,        // +0x00: 100
    pub max_health: i32,    // +0x04: 100
    pub mana: i32,          // +0x08: 50
    pub coins: i32,         // +0x0C: 500
    pub pos_x: f32,         // +0x10: 12.5
    pub pos_y: f32,         // +0x14: 25.0
    pub pos_z: f32,         // +0x18: 0.0
    pub move_speed: f32,    // +0x1C: 600.0 (MaxWalkSpeed)
    pub jump_velocity: f32, // +0x20: 420.0 (JumpZ)
    pub damage_mult: f32,   // +0x24: 1.0 (Base Multiplier)
    pub attack_power: i32,  // +0x28: 85
    pub ammo_u16: u16,      // +0x2C: 30 (2-byte UInt16 ammo clip)
    pub stamina_u8: u8,     // +0x2E: 100 (1-byte UInt8 stamina)
    pub _pad0: u8,          // +0x2F: 0
    pub pos64_x: f64,       // +0x30: 125000.5 (UE5 LWC f64 X)
    pub pos64_y: f64,       // +0x38: -340000.25 (UE5 LWC f64 Y)
    pub pos64_z: f64,       // +0x40: 920.0 (UE5 LWC f64 Z)
    pub cooldown_f32: f32,  // +0x48: 0.0 (Skill remaining cooldown seconds)
    pub ui_display_hp: i32, // +0x4C: 100 (HUD display mirror of health for bisection verification)
}

struct SyncPlayer(UnsafeCell<SimulatedPlayerActor>);
unsafe impl Sync for SyncPlayer {}

static PLAYER: SyncPlayer = SyncPlayer(UnsafeCell::new(SimulatedPlayerActor {
    health: 100,
    max_health: 100,
    mana: 50,
    coins: 500,
    pos_x: 12.5,
    pos_y: 25.0,
    pos_z: 0.0,
    move_speed: 600.0,
    jump_velocity: 420.0,
    damage_mult: 1.0,
    attack_power: 85,
    ammo_u16: 30,
    stamina_u8: 100,
    _pad0: 0,
    pos64_x: 125_000.5,
    pos64_y: -340_000.25,
    pos64_z: 920.0,
    cooldown_f32: 0.0,
    ui_display_hp: 100,
}));

static G_PLAYER_PTR: AtomicUsize = AtomicUsize::new(0);
static INT32_VALUE: AtomicI32 = AtomicI32::new(123_456);
static INT64_VALUE: AtomicI64 = AtomicI64::new(9_876_543_210);
static FLOAT32_BITS: AtomicI32 = AtomicI32::new(87.5_f32.to_bits() as i32);
static FLOAT64_BITS: AtomicI64 = AtomicI64::new(1234.5_f64.to_bits() as i64);

fn print_values() {
    let float32 = f32::from_bits(FLOAT32_BITS.load(Ordering::Relaxed) as u32);
    let float64 = f64::from_bits(FLOAT64_BITS.load(Ordering::Relaxed) as u64);
    let player_ptr = PLAYER.0.get();
    unsafe {
        println!(
            "[PlayerEntity @ 0x{:016X}] Health={} (+0x00) UI_HP={} (+0x4C) Pos=({:.1}, {:.1}, {:.1}) (+0x10) Pos64=({:.2}, {:.2}, {:.2}) (+0x30) MoveSpeed={:.1} (+0x1C) JumpZ={:.1} (+0x20) DamageMult={:.2}x (+0x24) Attack={} (+0x28) Ammo16={} (+0x2C) CD={:.1} (+0x48)",
            player_ptr as usize,
            (*player_ptr).health,
            (*player_ptr).ui_display_hp,
            (*player_ptr).pos_x,
            (*player_ptr).pos_y,
            (*player_ptr).pos_z,
            (*player_ptr).pos64_x,
            (*player_ptr).pos64_y,
            (*player_ptr).pos64_z,
            (*player_ptr).move_speed,
            (*player_ptr).jump_velocity,
            (*player_ptr).damage_mult,
            (*player_ptr).attack_power,
            (*player_ptr).ammo_u16,
            (*player_ptr).cooldown_f32,
        );
    }
    println!(
        "legacy: int32={} int64={} float32={} float64={} addresses int32=0x{:016X} int64=0x{:016X} float32=0x{:016X} float64=0x{:016X} g_pPlayer=0x{:016X}",
        INT32_VALUE.load(Ordering::Relaxed),
        INT64_VALUE.load(Ordering::Relaxed),
        float32,
        float64,
        (&INT32_VALUE as *const AtomicI32) as usize,
        (&INT64_VALUE as *const AtomicI64) as usize,
        (&FLOAT32_BITS as *const AtomicI32) as usize,
        (&FLOAT64_BITS as *const AtomicI64) as usize,
        (&G_PLAYER_PTR as *const AtomicUsize) as usize,
    );
    let _ = io::stdout().flush();
}

fn run_speed_bench(duration_ms: u64) {
    let mut freq = 0i64;
    unsafe {
        let _ = windows::Win32::System::Performance::QueryPerformanceFrequency(&mut freq);
    }
    if freq <= 0 {
        freq = 10_000_000;
    }

    let mut qpc_start = 0i64;
    unsafe {
        let _ = windows::Win32::System::Performance::QueryPerformanceCounter(&mut qpc_start);
    }
    let tick_start = unsafe { windows::Win32::System::SystemInformation::GetTickCount64() };
    let wall_start = std::time::SystemTime::now();
    let target_duration = std::time::Duration::from_millis(duration_ms);

    let mut samples = 0usize;
    let mut last_qpc = qpc_start;
    let mut last_tick = tick_start;
    let mut monotonic = true;

    while wall_start.elapsed().unwrap_or_default() < target_duration {
        std::thread::sleep(std::time::Duration::from_millis(10));
        let mut qpc_cur = 0i64;
        unsafe {
            let _ = windows::Win32::System::Performance::QueryPerformanceCounter(&mut qpc_cur);
        }
        let tick_cur = unsafe { windows::Win32::System::SystemInformation::GetTickCount64() };

        if qpc_cur < last_qpc || tick_cur < last_tick {
            monotonic = false;
        }
        last_qpc = qpc_cur;
        last_tick = tick_cur;
        samples += 1;
    }

    let wall_elapsed = wall_start.elapsed().unwrap_or_default();
    let physical_ms = wall_elapsed.as_secs_f64() * 1000.0;
    let qpc_elapsed_ms = ((last_qpc - qpc_start) as f64 * 1000.0) / (freq as f64);
    let tick_elapsed_ms = (last_tick - tick_start) as f64;

    let qpc_scale = if physical_ms > 0.0 {
        qpc_elapsed_ms / physical_ms
    } else {
        1.0
    };
    let tick_scale = if physical_ms > 0.0 {
        tick_elapsed_ms / physical_ms
    } else {
        1.0
    };

    println!(
        "[BENCH] physical_ms={:.2} qpc_ms={:.2} qpc_scale={:.3}x tick_ms={:.2} tick_scale={:.3}x samples={} monotonic={}",
        physical_ms, qpc_elapsed_ms, qpc_scale, tick_elapsed_ms, tick_scale, samples, monotonic
    );
    let _ = io::stdout().flush();
}

fn main() {
    let player_ptr = PLAYER.0.get();
    G_PLAYER_PTR.store(player_ptr as usize, Ordering::SeqCst);

    println!("helper-target x64 probe process pid={}", std::process::id());
    println!(
        "commands: print | inc | dec | sprint | walk | move <dx> <dy> <dz> | move64 <dx> <dy> <dz> | tp <x> <y> <z> | buff | unbuff | hit | heal | sync_ui | shoot | reload | cast | cd_tick <dt> | set32 <n> | set64 <n> | setf32 <n> | setf64 <n> | speed_bench <ms> | quit"
    );
    print_values();

    let player_ptr = PLAYER.0.get();

    for line in io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let mut args = line.split_whitespace();
        match args.next() {
            Some("print") | Some("hold") => print_values(),
            Some("inc") => {
                INT32_VALUE.fetch_add(100, Ordering::Relaxed);
                INT64_VALUE.fetch_add(100, Ordering::Relaxed);
                print_values();
            }
            Some("dec") => {
                INT32_VALUE.fetch_sub(100, Ordering::Relaxed);
                INT64_VALUE.fetch_sub(100, Ordering::Relaxed);
                print_values();
            }
            Some("sprint") => {
                unsafe {
                    (*player_ptr).move_speed = 900.0;
                }
                println!(">> 角色开启冲刺加速: move_speed = 900.0f");
                print_values();
            }
            Some("walk") => {
                unsafe {
                    (*player_ptr).move_speed = 600.0;
                }
                println!(">> 角色恢复正常行走: move_speed = 600.0f");
                print_values();
            }
            Some("move") => {
                let dx: f32 = args.next().and_then(|v| v.parse().ok()).unwrap_or(15.0);
                let dy: f32 = args.next().and_then(|v| v.parse().ok()).unwrap_or(20.0);
                let dz: f32 = args.next().and_then(|v| v.parse().ok()).unwrap_or(0.0);
                unsafe {
                    (*player_ptr).pos_x += dx;
                    (*player_ptr).pos_y += dy;
                    (*player_ptr).pos_z += dz;
                }
                println!(
                    ">> 角色移动坐标: pos = ({:.1}, {:.1}, {:.1})",
                    unsafe { (*player_ptr).pos_x },
                    unsafe { (*player_ptr).pos_y },
                    unsafe { (*player_ptr).pos_z }
                );
                print_values();
            }
            Some("move64") => {
                let dx: f64 = args.next().and_then(|v| v.parse().ok()).unwrap_or(30.0);
                let dy: f64 = args.next().and_then(|v| v.parse().ok()).unwrap_or(40.0);
                let dz: f64 = args.next().and_then(|v| v.parse().ok()).unwrap_or(0.0);
                unsafe {
                    (*player_ptr).pos64_x += dx;
                    (*player_ptr).pos64_y += dy;
                    (*player_ptr).pos64_z += dz;
                }
                println!(
                    ">> 角色移动双精度大世界坐标: pos64 = ({:.2}, {:.2}, {:.2})",
                    unsafe { (*player_ptr).pos64_x },
                    unsafe { (*player_ptr).pos64_y },
                    unsafe { (*player_ptr).pos64_z }
                );
                print_values();
            }
            Some("tp") | Some("teleport") => {
                let x: f32 = args.next().and_then(|v| v.parse().ok()).unwrap_or(0.0);
                let y: f32 = args.next().and_then(|v| v.parse().ok()).unwrap_or(0.0);
                let z: f32 = args.next().and_then(|v| v.parse().ok()).unwrap_or(0.0);
                unsafe {
                    (*player_ptr).pos_x = x;
                    (*player_ptr).pos_y = y;
                    (*player_ptr).pos_z = z;
                }
                println!(">> 角色瞬移至坐标: pos = ({:.1}, {:.1}, {:.1})", x, y, z);
                print_values();
            }
            Some("buff") => {
                unsafe {
                    (*player_ptr).damage_mult = 1.5;
                }
                println!(">> 角色获得攻击力增益 Buff: damage_mult = 1.50x");
                print_values();
            }
            Some("unbuff") => {
                unsafe {
                    (*player_ptr).damage_mult = 1.0;
                }
                println!(">> 角色增益 Buff 结束恢复原状: damage_mult = 1.00x");
                print_values();
            }
            Some("hit") => {
                unsafe {
                    (*player_ptr).health = ((*player_ptr).health - 25).max(0);
                    (*player_ptr).ui_display_hp = (*player_ptr).health;
                }
                println!(">> 角色受到伤害掉血 25 点");
                print_values();
            }
            Some("heal") => {
                unsafe {
                    (*player_ptr).health = 100;
                    (*player_ptr).ui_display_hp = 100;
                }
                println!(">> 角色喝药恢复满血 100 点");
                print_values();
            }
            Some("sync_ui") => {
                unsafe {
                    (*player_ptr).ui_display_hp = (*player_ptr).health;
                }
                println!(">> 游戏帧刷新 UI 镜像血量");
                print_values();
            }
            Some("shoot") => {
                unsafe {
                    (*player_ptr).ammo_u16 = (*player_ptr).ammo_u16.saturating_sub(1);
                }
                println!(">> 角色射击消耗 1 发弹药");
                print_values();
            }
            Some("reload") => {
                unsafe {
                    (*player_ptr).ammo_u16 = 30;
                }
                println!(">> 角色换弹恢复 30 发弹药");
                print_values();
            }
            Some("cast") => {
                unsafe {
                    (*player_ptr).cooldown_f32 = 8.0;
                }
                println!(">> 角色释放技能进入冷却 8.0 秒");
                print_values();
            }
            Some("cd_tick") => {
                let dt: f32 = args.next().and_then(|v| v.parse().ok()).unwrap_or(2.5);
                unsafe {
                    (*player_ptr).cooldown_f32 = ((*player_ptr).cooldown_f32 - dt).max(0.0);
                }
                println!(">> 技能冷却推进 {:.1} 秒", dt);
                print_values();
            }
            Some("set32") => {
                if let Some(value) = args.next().and_then(|v| v.parse().ok()) {
                    INT32_VALUE.store(value, Ordering::Relaxed);
                }
                print_values();
            }
            Some("set64") => {
                if let Some(value) = args.next().and_then(|v| v.parse().ok()) {
                    INT64_VALUE.store(value, Ordering::Relaxed);
                }
                print_values();
            }
            Some("setf32") => {
                if let Some(value) = args.next().and_then(|v| v.parse::<f32>().ok()) {
                    FLOAT32_BITS.store(value.to_bits() as i32, Ordering::Relaxed);
                }
                print_values();
            }
            Some("setf64") => {
                if let Some(value) = args.next().and_then(|v| v.parse::<f64>().ok()) {
                    FLOAT64_BITS.store(value.to_bits() as i64, Ordering::Relaxed);
                }
                print_values();
            }
            Some("speed_bench") | Some("bench") => {
                let ms: u64 = args.next().and_then(|v| v.parse().ok()).unwrap_or(500);
                run_speed_bench(ms);
            }
            Some("quit") | Some("exit") => break,
            Some(_) | None => println!("unknown command"),
        }
    }
}

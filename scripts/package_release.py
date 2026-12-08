# -*- coding: utf-8 -*-
import argparse
import os
import re
import shutil
import struct
import subprocess
import time
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TARGET_CANDIDATES = [
    os.path.join(ROOT, "target", "x86_64-pc-windows-msvc", "release"),
    os.path.join(ROOT, "target", "release"),
]
DIST_DIR = os.path.join(ROOT, "dist")
PORTABLE_DIR = os.path.join(DIST_DIR, "UniversalTrainer-Portable")
ZIP_PATH = os.path.join(DIST_DIR, "UniversalTrainer-Portable-x64.zip")


REQUIRED_ARTIFACTS = ("trainer-app.exe", "speedhack_agent.dll", "helper-target.exe")
WIN_USER_DIR_RE = re.compile(
    rb"[A-Za-z]:[\\/](?:Users|Documents and Settings)[\\/][^\x00-\x1f\"<>|*?\r\n]{1,120}",
    re.IGNORECASE,
)


def _path_variants(path_value):
    if not path_value:
        return []
    norm = os.path.normpath(path_value).rstrip("\\/")
    if not norm:
        return []
    variants = []
    candidates = [norm, norm.replace("\\", "/")]
    if len(norm) >= 2 and norm[1] == ":":
        upper_bs = norm[0].upper() + norm[1:]
        lower_bs = norm[0].lower() + norm[1:]
        candidates.extend(
            [
                upper_bs,
                lower_bs,
                upper_bs.replace("\\", "/"),
                lower_bs.replace("\\", "/"),
            ]
        )
    for item in candidates:
        if item and item not in variants:
            variants.append(item)
    return variants


def build_sanitized_rustflags():
    user_profile = os.environ.get("USERPROFILE", "")
    cargo_home = os.environ.get("CARGO_HOME") or (
        os.path.join(user_profile, ".cargo") if user_profile else ""
    )
    rustup_home = os.environ.get("RUSTUP_HOME") or (
        os.path.join(user_profile, ".rustup") if user_profile else ""
    )
    temp_dir = os.environ.get("TEMP") or os.environ.get("TMP") or ""

    # Ordered from broad to specific because rustc matches --remap-path-prefix in reverse order.
    remap_rules = [
        (temp_dir, "/tmp"),
        (user_profile, "/user"),
        (cargo_home, "/cargo"),
        (rustup_home, "/rustup"),
        (ROOT, "/workspace"),
    ]

    flags = ["--remap-path-scope=all"]
    for src_prefix, dst_prefix in remap_rules:
        for variant in _path_variants(src_prefix):
            flags.append(f"--remap-path-prefix={variant}={dst_prefix}")
    return flags


def build_sanitized_release():
    env = os.environ.copy()
    existing_flags = []
    if "CARGO_ENCODED_RUSTFLAGS" in env and env["CARGO_ENCODED_RUSTFLAGS"]:
        existing_flags.extend(env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f"))
    elif "RUSTFLAGS" in env and env["RUSTFLAGS"].strip():
        existing_flags.extend(env["RUSTFLAGS"].strip().split())
    env.pop("RUSTFLAGS", None)
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(
        existing_flags + build_sanitized_rustflags()
    )

    print("Building sanitized release binaries with path remapping...")
    subprocess.run(
        ["cargo", "build", "--workspace", "--release"],
        cwd=ROOT,
        env=env,
        check=True,
    )


def scan_file_for_host_leaks(file_path):
    with open(file_path, "rb") as f:
        data = f.read()

    findings = []
    for match in WIN_USER_DIR_RE.finditer(data):
        sample = match.group(0).decode("utf-8", "replace")
        findings.append(f"windows-user-path:{sample}")
        if len(findings) >= 5:
            return findings

    user_profile = os.environ.get("USERPROFILE", "")
    cargo_home = os.environ.get("CARGO_HOME") or (
        os.path.join(user_profile, ".cargo") if user_profile else ""
    )
    rustup_home = os.environ.get("RUSTUP_HOME") or (
        os.path.join(user_profile, ".rustup") if user_profile else ""
    )
    comp_name = os.environ.get("COMPUTERNAME", "")

    sensitive_probes = [
        ("workspace-root", ROOT),
        ("user-profile", user_profile),
        ("cargo-home", cargo_home),
        ("rustup-home", rustup_home),
    ]
    for label, raw_val in sensitive_probes:
        for variant in _path_variants(raw_val):
            for enc_name, needle in (
                ("utf8", variant.encode("utf-8")),
                ("utf16le", variant.encode("utf-16le")),
            ):
                if needle and re.search(re.escape(needle), data, re.IGNORECASE):
                    findings.append(f"{label}({enc_name})")
                    break

    if comp_name and len(comp_name) >= 4:
        for enc_name, needle in (
            ("utf8", comp_name.encode("utf-8")),
            ("utf16le", comp_name.encode("utf-16le")),
        ):
            if re.search(re.escape(needle), data, re.IGNORECASE):
                findings.append(f"computer-name({enc_name})")

    return findings


def verify_portable_dir_no_leaks(portable_dir):
    leaked = {}
    for root_dir, _dirs, files_in_dir in os.walk(portable_dir):
        for file_name in files_in_dir:
            full_path = os.path.join(root_dir, file_name)
            hits = scan_file_for_host_leaks(full_path)
            if hits:
                rel_name = os.path.relpath(full_path, portable_dir)
                leaked[rel_name] = hits
    if leaked:
        details = "; ".join(f"{k}: {', '.join(v[:3])}" for k, v in leaked.items())
        raise RuntimeError(
            f"Privacy check failed: host path or identifier leaked in release package ({details})"
        )
    print(f"Verified zero host path/identifier leaks across all files in {portable_dir}")


def find_release_dir(explicit_dir=None):
    candidates = [os.path.abspath(explicit_dir)] if explicit_dir else TARGET_CANDIDATES
    valid_dirs = []
    for candidate in candidates:
        paths = [os.path.join(candidate, name) for name in REQUIRED_ARTIFACTS]
        if all(os.path.exists(p) for p in paths):
            batch_mtime = min(os.path.getmtime(p) for p in paths)
            valid_dirs.append((batch_mtime, candidate))
    if not valid_dirs:
        raise FileNotFoundError(
            "Missing release artifacts in target/release or target/x86_64-pc-windows-msvc/release"
        )
    valid_dirs.sort(key=lambda item: item[0], reverse=True)
    chosen_mtime, chosen_dir = valid_dirs[0]
    mtime_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(chosen_mtime))
    print(f"Selected release directory: {chosen_dir} (oldest artifact mtime: {mtime_str})")
    return chosen_dir


def verify_pe_subsystem_and_uac(file_path):
    with open(file_path, "rb") as f:
        data = f.read()
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_offset : pe_offset + 4] != b"PE\0\0":
        raise ValueError("Invalid PE signature")

    opt_offset = pe_offset + 24
    magic = struct.unpack_from("<H", data, opt_offset)[0]
    if magic != 0x20B:
        raise ValueError(f"Expected PE32+ (0x20B), got 0x{magic:X}")

    subsystem = struct.unpack_from("<H", data, opt_offset + 68)[0]
    if subsystem != 2:
        raise RuntimeError(f"Expected GUI subsystem (2), got {subsystem}")

    # PE32+ Resource DataDirectory is entry index 2 at opt_offset + 112 + 2*8 = opt_offset + 128
    rsrc_rva, rsrc_size = struct.unpack_from("<II", data, opt_offset + 128)
    if rsrc_rva == 0 or rsrc_size == 0:
        raise RuntimeError(
            "PE resource section (.rsrc) is missing; UAC requireAdministrator manifest is not embedded"
        )
    if b"requireAdministrator" not in data:
        raise RuntimeError(
            "Embedded UAC manifest missing level='requireAdministrator'"
        )
    return subsystem, rsrc_rva, rsrc_size


def package(explicit_release_dir=None, force_build=False, allow_auto_build=True):
    if force_build:
        build_sanitized_release()

    try:
        release_dir = find_release_dir(explicit_release_dir)
    except FileNotFoundError:
        if explicit_release_dir or not allow_auto_build:
            raise
        build_sanitized_release()
        release_dir = find_release_dir(None)

    if not force_build and explicit_release_dir is None and allow_auto_build:
        pre_leaks = []
        for artifact in REQUIRED_ARTIFACTS:
            pre_leaks.extend(scan_file_for_host_leaks(os.path.join(release_dir, artifact)))
        if pre_leaks:
            print(
                "Existing release binaries contain unremapped host paths; rebuilding with path remapping..."
            )
            build_sanitized_release()
            release_dir = find_release_dir(None)
    os.makedirs(PORTABLE_DIR, exist_ok=True)
    tables_dir = os.path.join(PORTABLE_DIR, "tables")
    os.makedirs(tables_dir, exist_ok=True)

    files = {
        os.path.join(release_dir, "trainer-app.exe"): os.path.join(
            PORTABLE_DIR, "UniversalTrainer.exe"
        ),
        os.path.join(release_dir, "speedhack_agent.dll"): os.path.join(
            PORTABLE_DIR, "speedhack_agent.dll"
        ),
        os.path.join(release_dir, "helper-target.exe"): os.path.join(
            PORTABLE_DIR, "helper-target.exe"
        ),
    }

    for src, dst in files.items():
        shutil.copy2(src, dst)
        print(f"Copied: {src} -> {dst}")

    exe_path = os.path.join(PORTABLE_DIR, "UniversalTrainer.exe")
    subsystem, rsrc_rva, rsrc_size = verify_pe_subsystem_and_uac(exe_path)
    print(
        f"Verified PE for {exe_path}: subsystem={subsystem} (GUI), rsrc=0x{rsrc_rva:X} ({rsrc_size} bytes, requireAdministrator present)"
    )

    for fname in os.listdir(PORTABLE_DIR):
        if fname.startswith("README"):
            try:
                os.remove(os.path.join(PORTABLE_DIR, fname))
            except Exception:
                pass

    readme_path = os.path.join(PORTABLE_DIR, "README.txt")
    readme_content = """UniversalTrainer 便携版使用说明
==============================================

本程序为 Windows x64 用户态内存扫描与调试辅助工具，内置原生内存扫描引擎、指针追踪、Detour/Code Cave 模块及 SpeedHack 时钟倍率插件。
已启用 Windows GUI 子系统（无控制台窗口）及管理员清单 (requireAdministrator)。

1. 目录内容：
   - UniversalTrainer.exe  : 修改器桌面主程序 (GUI)
   - speedhack_agent.dll   : 可选动态注入的时钟倍率代理 (拦截 QPC / GetTickCount64 / GetTickCount / timeGetTime)
   - helper-target.exe     : 测试靶标程序 (模拟玩家 HP、坐标、移速、跳跃、倍率、攻击力，供功能验证)
   - tables/               : .utt 工程表目录

2. 功能操作说明：
   - [数值向导模式]：
     支持已知数值多类型/编码采集、未知数值游戏内快捷键采集、三维/双精度坐标采集与瞬移、二分法试改定位及多步撤销。
   - [状态往返差分模式]：
     1) 初始状态 -> 采集基准
     2) 改变状态（如移动/冷却中） -> 采集变动
     3) 恢复初始状态 -> 采集回落校验，筛除未回落字段。
   - [专家模式]：
     提供战力辅助、内存扫描与 ValueCodec 编解码、AOB 特征码与 x64 NOP 补丁、双会话 .utp 指针扫描与模块清单、.utt 工程表管理。
   - [后台采集默认快捷键 (通用 Alt 方案，可在向导顶部切换小键盘方案或录制改键)]：
     Alt+1: 采集初始快照 | Alt+2: 数值减少 | Alt+3: 数值增加 | Alt+4: 数值未变
     Alt+5: 数值变动/移动 | Alt+6: 回到初始值 | Alt+Z: 撤销上一轮 | Alt+P: 暂停/恢复目标进程
   - [常驻功能全局快捷键]：
     NumPad 1/2/4..9: 切换对应监视项锁定 | NumPad 3: 目标 HP 清零 (Target Sentinel)
     F2: 切换生命值自动回填 (Guardian)
     F5: 0.5x | F6: 1.0x | F7: 2.0x | F8: 0.0x (SpeedHack 倍率预设)
     F9..F12: 切换已部署的代码补丁
"""
    with open(readme_path, "w", encoding="utf-8") as f:
        f.write(readme_content)
    print(f"Written: {readme_path}")

    demo_src = os.path.join(
        ROOT, "crates", "trainer-core", "tests", "fixtures", "demo.utt"
    )
    demo_dst = os.path.join(tables_dir, "helper_target_demo.utt")
    if not os.path.exists(demo_src):
        raise FileNotFoundError(f"Missing required demo table fixture: {demo_src}")
    shutil.copy2(demo_src, demo_dst)
    print(f"Copied: {demo_src} -> {demo_dst}")

    verify_portable_dir_no_leaks(PORTABLE_DIR)

    if os.path.exists(ZIP_PATH):
        os.remove(ZIP_PATH)

    with zipfile.ZipFile(ZIP_PATH, "w", zipfile.ZIP_DEFLATED) as zf:
        for root_dir, _dirs, files_in_dir in os.walk(PORTABLE_DIR):
            for file_name in files_in_dir:
                full_path = os.path.join(root_dir, file_name)
                rel_path = os.path.relpath(full_path, DIST_DIR)
                zf.write(full_path, rel_path)

    print(f"Created portable zip: {ZIP_PATH} ({os.path.getsize(ZIP_PATH)} bytes)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Package UniversalTrainer portable release")
    parser.add_argument(
        "--release-dir",
        default=None,
        help="Explicit release build directory containing trainer-app.exe, speedhack_agent.dll, and helper-target.exe",
    )
    parser.add_argument(
        "--build",
        action="store_true",
        help="Force a clean sanitized release build with --remap-path-prefix before packaging",
    )
    parser.add_argument(
        "--no-auto-build",
        action="store_true",
        help="Fail instead of automatically rebuilding when existing binaries contain host paths",
    )
    args = parser.parse_args()
    package(
        explicit_release_dir=args.release_dir,
        force_build=args.build,
        allow_auto_build=not args.no_auto_build,
    )

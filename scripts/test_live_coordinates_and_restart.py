# -*- coding: utf-8 -*-
"""
End-to-End Live Integration Test:
1. Physical Coordinates (3D XYZ, Movement Delta, Teleportation)
2. Bottom Static Base & Multi-level Pointer Chain Resolution (PointerPath)
3. Game Process Restart Survival (PID 1 -> Kill -> PID 2 -> Auto-Rebind & Modify)
"""

import subprocess
import time
import re
import struct
import ctypes
from ctypes import wintypes

PROCESS_ALL_ACCESS = 0x1F0FFF

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)

OpenProcess = kernel32.OpenProcess
OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
OpenProcess.restype = wintypes.HANDLE

ReadProcessMemory = kernel32.ReadProcessMemory
ReadProcessMemory.argtypes = [
    wintypes.HANDLE,
    wintypes.LPCVOID,
    wintypes.LPVOID,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t)
]
ReadProcessMemory.restype = wintypes.BOOL

WriteProcessMemory = kernel32.WriteProcessMemory
WriteProcessMemory.argtypes = [
    wintypes.HANDLE,
    wintypes.LPVOID,
    wintypes.LPCVOID,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t)
]
WriteProcessMemory.restype = wintypes.BOOL

CloseHandle = kernel32.CloseHandle
CloseHandle.argtypes = [wintypes.HANDLE]
CloseHandle.restype = wintypes.BOOL

class MODULEINFO(ctypes.Structure):
    _fields_ = [
        ("lpBaseOfDll", wintypes.LPVOID),
        ("SizeOfImage", wintypes.DWORD),
        ("EntryPoint", wintypes.LPVOID),
    ]

EnumProcessModules = psapi.EnumProcessModules
EnumProcessModules.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(wintypes.HMODULE),
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD)
]
EnumProcessModules.restype = wintypes.BOOL

GetModuleBaseNameW = psapi.GetModuleBaseNameW
GetModuleBaseNameW.argtypes = [
    wintypes.HANDLE,
    wintypes.HMODULE,
    wintypes.LPWSTR,
    wintypes.DWORD
]
GetModuleBaseNameW.restype = wintypes.DWORD

GetModuleInformation = psapi.GetModuleInformation
GetModuleInformation.argtypes = [
    wintypes.HANDLE,
    wintypes.HMODULE,
    ctypes.POINTER(MODULEINFO),
    wintypes.DWORD
]
GetModuleInformation.restype = wintypes.BOOL


def get_process_module_info(h_proc, target_mod_name="helper-target.exe"):
    h_mods = (wintypes.HMODULE * 1024)()
    cb_needed = wintypes.DWORD()
    if not EnumProcessModules(h_proc, h_mods, ctypes.sizeof(h_mods), ctypes.byref(cb_needed)):
        raise RuntimeError(f"EnumProcessModules failed: {ctypes.get_last_error()}")

    count = cb_needed.value // ctypes.sizeof(wintypes.HMODULE)
    mod_name_buf = ctypes.create_unicode_buffer(260)
    for i in range(count):
        h_mod = h_mods[i]
        GetModuleBaseNameW(h_proc, h_mod, mod_name_buf, 260)
        if mod_name_buf.value.lower() == target_mod_name.lower():
            mi = MODULEINFO()
            if not GetModuleInformation(h_proc, h_mod, ctypes.byref(mi), ctypes.sizeof(mi)):
                raise RuntimeError(f"GetModuleInformation failed: {ctypes.get_last_error()}")
            base_addr = ctypes.cast(mi.lpBaseOfDll, ctypes.c_void_p).value
            return base_addr, mi.SizeOfImage
    raise RuntimeError(f"Module {target_mod_name} not found in process")


def launch_helper_target():
    import os
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    candidates = [
        os.path.join(root, "target", "debug", "helper-target.exe"),
        os.path.join(root, "target", "release", "helper-target.exe"),
        os.path.join(root, "target", "x86_64-pc-windows-msvc", "release", "helper-target.exe"),
        os.path.join(root, "dist", "UniversalTrainer-Portable", "helper-target.exe"),
    ]
    exe = next((p for p in candidates if os.path.exists(p)), None)
    if exe is None:
        raise FileNotFoundError("helper-target.exe not found; build helper-target first")

    proc = subprocess.Popen(
        [exe],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        encoding="utf-8",
        errors="replace",
        bufsize=1
    )

    out_lines = []
    for _ in range(6):
        line = proc.stdout.readline()
        if not line:
            break
        out_lines.append(line.strip())
        if "PlayerEntity @" in line:
            break

    match_pid = re.search(r"pid=(\d+)", "".join(out_lines))
    match_entity = re.search(r"PlayerEntity @ 0x([0-9A-Fa-f]+)", "".join(out_lines))

    if not match_pid or not match_entity:
        raise RuntimeError(f"Failed to parse target output: {out_lines}")

    pid = int(match_pid.group(1))
    entity_addr = int(match_entity.group(1), 16)
    return proc, pid, entity_addr, out_lines


def test_live_coordinates_and_restart():
    print("=" * 70)
    print("STEP 1: Launch Helper Target (Instance 1 - PID 1)")
    print("=" * 70)
    proc1, pid1, entity_addr1, lines1 = launch_helper_target()
    print(f"[*] PID 1 = {pid1}, PlayerEntity = 0x{entity_addr1:016X}")
    for l in lines1:
        print("    ", l)

    coord_addr1 = entity_addr1 + 0x10  # X: +0x10, Y: +0x14, Z: +0x18
    h_proc1 = OpenProcess(PROCESS_ALL_ACCESS, False, pid1)
    assert h_proc1, f"Failed to open process PID 1: {ctypes.get_last_error()}"

    try:
        # Read initial coordinates
        buf = (ctypes.c_uint8 * 12)()
        bytes_read = ctypes.c_size_t(0)
        ok = ReadProcessMemory(h_proc1, ctypes.c_void_p(coord_addr1), buf, 12, ctypes.byref(bytes_read))
        assert ok, "Failed to read initial XYZ from PID 1"
        x, y, z = struct.unpack("<fff", bytes(buf))
        print(f"\n[PHASE 1 - 3D HUD INITIAL READ] Read Player XYZ = ({x:.1f}, {y:.1f}, {z:.1f})")
        assert abs(x - 12.5) < 0.01 and abs(y - 25.0) < 0.01 and abs(z - 0.0) < 0.01, f"Unexpected coords: {x}, {y}, {z}"

        # Test movement delta
        print("\n[PHASE 2 - MOVEMENT RADAR] Sending 'move 25.0 -40.0 10.0' to PID 1...")
        proc1.stdin.write("move 25.0 -40.0 10.0\n")
        proc1.stdin.flush()
        time.sleep(0.05)

        ok = ReadProcessMemory(h_proc1, ctypes.c_void_p(coord_addr1), buf, 12, ctypes.byref(bytes_read))
        assert ok, "Failed to read post-move XYZ"
        x, y, z = struct.unpack("<fff", bytes(buf))
        print(f"[PHASE 2 - MOVEMENT RADAR] Read New XYZ = ({x:.1f}, {y:.1f}, {z:.1f})")
        assert abs(x - 37.5) < 0.01 and abs(y - (-15.0)) < 0.01 and abs(z - 10.0) < 0.01

        # Test teleportation directly via memory write
        print("\n[PHASE 3 - INSTANT TELEPORTATION] Writing Teleport Target (800.0, 900.0, 150.0)...")
        new_coords = struct.pack("<fff", 800.0, 900.0, 150.0)
        bytes_written = ctypes.c_size_t(0)
        ok = WriteProcessMemory(h_proc1, ctypes.c_void_p(coord_addr1), new_coords, 12, ctypes.byref(bytes_written))
        assert ok, "Failed to write teleport coordinates"

        ok = ReadProcessMemory(h_proc1, ctypes.c_void_p(coord_addr1), buf, 12, ctypes.byref(bytes_read))
        assert ok, "Failed to read teleported XYZ"
        x, y, z = struct.unpack("<fff", bytes(buf))
        print(f"[PHASE 3 - INSTANT TELEPORTATION VERIFIED] Current XYZ = ({x:.1f}, {y:.1f}, {z:.1f})")
        assert abs(x - 800.0) < 0.01 and abs(y - 900.0) < 0.01 and abs(z - 150.0) < 0.01

        # Pointer Scan: Find static base pointer in helper-target.exe
        print("\n" + "=" * 70)
        print("STEP 2: Reverse Pointer Scan to Module Static Base RVA")
        print("=" * 70)
        mod_base1, mod_size1 = get_process_module_info(h_proc1, "helper-target.exe")
        print(f"[*] PID 1 module 'helper-target.exe' base = 0x{mod_base1:016X}, size = 0x{mod_size1:X}")

        # Scan module memory for a pointer holding `entity_addr1`
        mod_bytes = (ctypes.c_uint8 * mod_size1)()
        ok = ReadProcessMemory(h_proc1, ctypes.c_void_p(mod_base1), mod_bytes, mod_size1, ctypes.byref(bytes_read))
        assert ok, "Failed to snapshot helper-target.exe module memory"

        raw_mod = bytes(mod_bytes[:bytes_read.value])
        target_ptr_bytes = struct.pack("<Q", entity_addr1)

        found_rvas = []
        offset = 0
        while True:
            idx = raw_mod.find(target_ptr_bytes, offset)
            if idx == -1:
                break
            found_rvas.append(idx)
            offset = idx + 1

        print(f"[*] Found {len(found_rvas)} static pointer candidates in module: {[hex(r) for r in found_rvas]}")
        assert len(found_rvas) > 0, "No static pointer to PlayerEntity found in module sections!"

        static_rva = found_rvas[0]
        pointer_path = {
            "module_name": "helper-target.exe",
            "base_rva": static_rva,
            "offsets": [0x10]  # offset to coordinates
        }
        print(f"[POINTER CHAIN CREATED] \"helper-target.exe\"+0x{static_rva:X} -> +0x10 (XYZ Coordinates)")

        # Verify resolution on PID 1
        ptr_buf = (ctypes.c_uint8 * 8)()
        ok = ReadProcessMemory(h_proc1, ctypes.c_void_p(mod_base1 + static_rva), ptr_buf, 8, ctypes.byref(bytes_read))
        assert ok, "Failed to read pointer base on PID 1"
        deref_entity1 = struct.unpack("<Q", bytes(ptr_buf))[0]
        assert deref_entity1 == entity_addr1, f"Dereferenced 0x{deref_entity1:X} != 0x{entity_addr1:X}"
        resolved_coord1 = deref_entity1 + pointer_path["offsets"][0]
        assert resolved_coord1 == coord_addr1, f"Resolved coord {resolved_coord1:X} != {coord_addr1:X}"
        print(f"[VERIFIED ON PID 1] Dynamic pointer path resolved accurately to 0x{resolved_coord1:016X}")

    finally:
        CloseHandle(h_proc1)
        try:
            proc1.stdin.write("quit\n")
            proc1.stdin.flush()
        except Exception:
            pass
        proc1.terminate()
        proc1.wait()

    print("\n" + "=" * 70)
    print("STEP 3: Simulate Game Restart (PID 1 Terminated -> PID 2 Launched)")
    print("=" * 70)
    time.sleep(0.3)
    proc2, pid2, entity_addr2, lines2 = launch_helper_target()
    print(f"[*] PID 2 = {pid2}, New PlayerEntity = 0x{entity_addr2:016X}")
    assert pid2 != pid1, f"PID was not changed! Old: {pid1}, New: {pid2}"

    h_proc2 = OpenProcess(PROCESS_ALL_ACCESS, False, pid2)
    assert h_proc2, f"Failed to open process PID 2: {ctypes.get_last_error()}"

    try:
        mod_base2, mod_size2 = get_process_module_info(h_proc2, "helper-target.exe")
        print(f"[*] PID 2 module 'helper-target.exe' base = 0x{mod_base2:016X}")

        # AUTO-REBIND POINTER PATH AGAINST NEW PROCESS (Simulating rebind_dynamic_watches)
        print("\n[GAME RESTART AUTO-REBIND] Resolving saved pointer path against PID 2...")
        ptr_buf = (ctypes.c_uint8 * 8)()
        bytes_read = ctypes.c_size_t(0)
        ok = ReadProcessMemory(h_proc2, ctypes.c_void_p(mod_base2 + pointer_path["base_rva"]), ptr_buf, 8, ctypes.byref(bytes_read))
        assert ok, "Failed to read pointer base on PID 2 during rebind"
        deref_entity2 = struct.unpack("<Q", bytes(ptr_buf))[0]
        print(f"[*] Resolved PID 2 PlayerEntity = 0x{deref_entity2:016X}")
        assert deref_entity2 == entity_addr2, f"PID 2 dereferenced 0x{deref_entity2:X} does not match entity 0x{entity_addr2:X}"

        resolved_coord2 = deref_entity2 + pointer_path["offsets"][0]
        print(f"[*] Resolved PID 2 XYZ Coordinate Address = 0x{resolved_coord2:016X}")

        # Read PID 2 coordinates
        coord_buf = (ctypes.c_uint8 * 12)()
        ok = ReadProcessMemory(h_proc2, ctypes.c_void_p(resolved_coord2), coord_buf, 12, ctypes.byref(bytes_read))
        assert ok, "Failed to read PID 2 coordinates from rebound address"
        x2, y2, z2 = struct.unpack("<fff", bytes(coord_buf))
        print(f"[REBIND VERIFIED] Successfully read PID 2 initial coords = ({x2:.1f}, {y2:.1f}, {z2:.1f})")
        assert abs(x2 - 12.5) < 0.01 and abs(y2 - 25.0) < 0.01 and abs(z2 - 0.0) < 0.01

        # Perform Teleport / Lock modification on PID 2 without ever needing to re-scan!
        print("\n[MODIFY NEW PROCESS VIA PERSISTENT BASE] Teleporting PID 2 Player to (1234.5, 6789.0, 999.0)...")
        pid2_new_coords = struct.pack("<fff", 1234.5, 6789.0, 999.0)
        bytes_written = ctypes.c_size_t(0)
        ok = WriteProcessMemory(h_proc2, ctypes.c_void_p(resolved_coord2), pid2_new_coords, 12, ctypes.byref(bytes_written))
        assert ok, "Failed to write modified coords to PID 2"

        ok = ReadProcessMemory(h_proc2, ctypes.c_void_p(resolved_coord2), coord_buf, 12, ctypes.byref(bytes_read))
        assert ok, "Failed to read back modified coords on PID 2"
        x2_mod, y2_mod, z2_mod = struct.unpack("<fff", bytes(coord_buf))
        print(f"[SUCCESS] PID 2 Player Coords modified to ({x2_mod:.1f}, {y2_mod:.1f}, {z2_mod:.1f})")
        assert abs(x2_mod - 1234.5) < 0.01 and abs(y2_mod - 6789.0) < 0.01 and abs(z2_mod - 999.0) < 0.01

        print("\n" + "=" * 70)
        print(">>> ALL CHECKS PASSED: 3D COORDINATES, REVERSE POINTER SCAN & GAME RESTART AUTO-REBIND VERIFIED 100%! <<<")
        print("=" * 70)

    finally:
        CloseHandle(h_proc2)
        try:
            proc2.stdin.write("quit\n")
            proc2.stdin.flush()
        except Exception:
            pass
        proc2.terminate()
        proc2.wait()


if __name__ == "__main__":
    test_live_coordinates_and_restart()

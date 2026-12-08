# -*- coding: utf-8 -*-
import subprocess
import time
import re
import ctypes
from ctypes import wintypes

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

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

CloseHandle = kernel32.CloseHandle
CloseHandle.argtypes = [wintypes.HANDLE]
CloseHandle.restype = wintypes.BOOL

def find_helper_target():
    import os
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    candidates = [
        os.path.join(root, "target", "release", "helper-target.exe"),
        os.path.join(root, "target", "debug", "helper-target.exe"),
        os.path.join(root, "target", "x86_64-pc-windows-msvc", "release", "helper-target.exe"),
        os.path.join(root, "dist", "UniversalTrainer-Portable", "helper-target.exe"),
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    raise FileNotFoundError("helper-target.exe not found; build helper-target first")


def run_live_test():
    exe = find_helper_target()
    proc = subprocess.Popen(
        [exe],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1
    )

    try:
        # Read lines from helper-target
        out_lines = []
        for _ in range(5):
            line = proc.stdout.readline()
            if not line:
                break
            out_lines.append(line.strip())
            if "PlayerEntity @" in line:
                break

        print("Helper-target output:")
        for l in out_lines:
            print("  ", l)

        match_pid = re.search(r"pid=(\d+)", "".join(out_lines))
        match_entity = re.search(r"PlayerEntity @ 0x([0-9A-Fa-f]+)", "".join(out_lines))

        assert match_pid, "PID not found in output"
        assert match_entity, "PlayerEntity address not found in output"

        pid = int(match_pid.group(1))
        entity_addr = int(match_entity.group(1), 16)

        print(f"\n[LIVE PROBE] Target PID={pid}, Entity Anchor=0x{entity_addr:016X}")

        h_proc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
        if not h_proc:
            raise RuntimeError(f"OpenProcess failed: err={ctypes.get_last_error()}")

        try:
            # Read [anchor - 0x200 .. anchor + 0x400]
            start_addr = entity_addr - 0x200
            total_size = 0x200 + 0x400
            buf = (ctypes.c_uint8 * total_size)()
            bytes_read = ctypes.c_size_t(0)

            ok = ReadProcessMemory(h_proc, ctypes.c_void_p(start_addr), buf, total_size, ctypes.byref(bytes_read))
            if not ok:
                raise RuntimeError(f"ReadProcessMemory failed: err={ctypes.get_last_error()}")

            raw_bytes = bytes(buf)
            print(f"[LIVE PROBE] Successfully read {bytes_read.value} bytes from target process memory.")

            # Let's inspect fields at known offsets:
            # offset +0x00: Health (i32) = 100
            # offset +0x1C: MoveSpeed (f32) = 600.0
            # offset +0x20: JumpZ (f32) = 420.0
            # offset +0x24: DamageMult (f32) = 1.00
            # offset +0x28: Attack (i32) = 85
            import struct
            offset_anchor = 0x200
            hp = struct.unpack_from("<i", raw_bytes, offset_anchor + 0x00)[0]
            speed = struct.unpack_from("<f", raw_bytes, offset_anchor + 0x1C)[0]
            jump = struct.unpack_from("<f", raw_bytes, offset_anchor + 0x20)[0]
            dmg = struct.unpack_from("<f", raw_bytes, offset_anchor + 0x24)[0]
            atk = struct.unpack_from("<i", raw_bytes, offset_anchor + 0x28)[0]

            print(f"[LIVE DISSECTION] Anchor (Health): {hp}")
            print(f"[LIVE DISSECTION] Offset +0x1C (MoveSpeed): {speed:.1f}")
            print(f"[LIVE DISSECTION] Offset +0x20 (JumpZ): {jump:.1f}")
            print(f"[LIVE DISSECTION] Offset +0x24 (DamageMult): {dmg:.2f}x")
            print(f"[LIVE DISSECTION] Offset +0x28 (Attack): {atk}")

            assert hp == 100, f"Expected HP=100, got {hp}"
            assert abs(speed - 600.0) < 0.01, f"Expected MoveSpeed=600, got {speed}"
            assert abs(jump - 420.0) < 0.01, f"Expected JumpZ=420, got {jump}"
            assert abs(dmg - 1.0) < 0.01, f"Expected DamageMult=1.0, got {dmg}"
            assert atk == 85, f"Expected Attack=85, got {atk}"

            print("\n[VERIFICATION RESULT] ALL LIVE ENTITY MEMBER OFFSETS & VALUES MATCH EXPECTATIONS 100%!")
        finally:
            CloseHandle(h_proc)

    finally:
        try:
            proc.stdin.write("quit\n")
            proc.stdin.flush()
        except Exception:
            pass
        proc.terminate()

if __name__ == "__main__":
    run_live_test()

# -*- coding: utf-8 -*-
import subprocess
import time
import re
import ctypes
from ctypes import wintypes

PROCESS_ALL_ACCESS = 0x1F0FFF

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


def run_differential_test():
    exe = find_helper_target()
    proc = subprocess.Popen(
        [exe],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        encoding="utf-8",
        errors="replace",
        bufsize=1
    )

    try:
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
        speed_addr = entity_addr + 0x1C

        print(f"\n[LIVE PROBE] Target PID={pid}, Speed Address=0x{speed_addr:016X}")

        h_proc = OpenProcess(PROCESS_ALL_ACCESS, False, pid)
        if not h_proc:
            raise RuntimeError(f"OpenProcess failed: err={ctypes.get_last_error()}")

        try:
            import struct
            # Step 1: Read baseline
            buf = (ctypes.c_uint8 * 4)()
            bytes_read = ctypes.c_size_t(0)
            ok = ReadProcessMemory(h_proc, ctypes.c_void_p(speed_addr), buf, 4, ctypes.byref(bytes_read))
            assert ok, "Read baseline failed"
            val_base = struct.unpack("<f", bytes(buf))[0]
            print(f"[STAGE 1 - BASELINE] Read MoveSpeed = {val_base:.1f}f")
            assert abs(val_base - 600.0) < 0.01

            # Step 2: Trigger sprint
            proc.stdin.write("sprint\n")
            proc.stdin.flush()
            time.sleep(0.05)

            ok = ReadProcessMemory(h_proc, ctypes.c_void_p(speed_addr), buf, 4, ctypes.byref(bytes_read))
            assert ok, "Read active failed"
            val_active = struct.unpack("<f", bytes(buf))[0]
            print(f"[STAGE 2 - ACTIVE SPRINT] Read MoveSpeed = {val_active:.1f}f (Delta: +{val_active - val_base:.1f}f)")
            assert abs(val_active - 900.0) < 0.01

            # Step 3: Trigger walk (restore)
            proc.stdin.write("walk\n")
            proc.stdin.flush()
            time.sleep(0.05)

            ok = ReadProcessMemory(h_proc, ctypes.c_void_p(speed_addr), buf, 4, ctypes.byref(bytes_read))
            assert ok, "Read restored failed"
            val_restored = struct.unpack("<f", bytes(buf))[0]
            print(f"[STAGE 3 - RESTORED STOP] Read MoveSpeed = {val_restored:.1f}f (Restored to Baseline)")
            assert abs(val_restored - 600.0) < 0.01

            # Step 4: Write test hack value (e.g. 1200.0f)
            write_val = 1200.0
            write_buf = struct.pack("<f", write_val)
            bytes_written = ctypes.c_size_t(0)
            ok = WriteProcessMemory(h_proc, ctypes.c_void_p(speed_addr), write_buf, 4, ctypes.byref(bytes_written))
            assert ok, "Write hack failed"

            # Verify in target by reading memory directly
            ok = ReadProcessMemory(h_proc, ctypes.c_void_p(speed_addr), buf, 4, ctypes.byref(bytes_read))
            assert ok, "Read back hack failed"
            val_hacked = struct.unpack("<f", bytes(buf))[0]
            print(f"[STAGE 4 - HACK WRITE VERIFIED] Read back hacked MoveSpeed = {val_hacked:.1f}f")
            assert abs(val_hacked - 1200.0) < 0.01

            print("\n[VERIFICATION SUCCESS] ZERO-INPUT DIFFERENTIAL TRANSITION & HACK WRITE PASSED 100%!")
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
    run_differential_test()

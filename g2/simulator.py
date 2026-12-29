"""ZeroLock - Phase 4 Controlled Simulation & Sandbox Reset Suite (Windows / Python 3).

Provides three strictly scoped routines operating inside .\\monitored_workspace\\:
  1. run_benign_bulk_operation(): creates and batch-renames 20 ordinary .txt/.csv files
     inside .\\monitored_workspace\\bulk_exports\\ without touching canary files.
  2. run_ransomware_simulation(): overwrites workspace files (including a canary decoy)
     with os.urandom() high-entropy bytes and renames them to .locked every 0.3s,
     halting immediately when recovery.STOP_SIMULATION_EVENT is set.
  3. reset_sandbox(): stops any active simulation, cleans .\\monitored_workspace\\,
     re-initializes clean baselines via setup_vault.py, clears incidents, and reports
     system status PROTECTED.
"""

from __future__ import annotations

import ctypes
import os
import shutil
import sqlite3
import stat
import sys
import time
from typing import Any, Callable, Optional

import setup_vault
from recovery import RANSOM_EXTENSIONS, RANSOM_NOTE_NAMES, STOP_SIMULATION_EVENT

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WORKSPACE_DIR = os.path.join(BASE_DIR, "monitored_workspace")
VAULT_DIR = os.path.join(BASE_DIR, ".aegis_vault")
DB_PATH = os.path.join(BASE_DIR, "vault.db")

BULK_EXPORTS_DIRNAME = "bulk_exports"
SIM_STEP_DELAY_SECONDS = 0.3
MIN_CIPHERTEXT_BYTES = 2048
FILE_ATTRIBUTE_HIDDEN = 0x02
FILE_ATTRIBUTE_READONLY = 0x01


def _ensure_inside_workspace(target_path: str, workspace_dir: str) -> str:
    """Guardrail guaranteeing simulator never touches files outside workspace_dir."""
    abs_workspace = os.path.abspath(workspace_dir)
    abs_target = os.path.abspath(target_path)
    if os.path.commonpath([abs_workspace, abs_target]) != abs_workspace:
        raise ValueError(f"Refusing to operate outside monitored workspace: {abs_target}")
    return abs_target


def _force_remove_readonly(func: Callable[..., Any], path: str, exc_info: Any) -> None:
    """shutil.rmtree helper for clearing Windows Read-Only flags before deletion."""
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        func(path)
    except OSError:
        pass


def _make_writable(path: str) -> None:
    if os.path.exists(path):
        try:
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        if os.name == "nt":
            try:
                attrs = ctypes.windll.kernel32.GetFileAttributesW(path)
                if attrs != -1:
                    cleared = attrs & ~(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_READONLY)
                    if cleared != attrs:
                        ctypes.windll.kernel32.SetFileAttributesW(path, cleared)
            except Exception:
                pass


def _is_already_encrypted(file_name: str) -> bool:
    lower = file_name.lower()
    if lower in RANSOM_NOTE_NAMES:
        return True
    _, ext = os.path.splitext(lower)
    return ext in RANSOM_EXTENSIONS


def run_benign_bulk_operation(
    workspace_dir: str = WORKSPACE_DIR,
    suppress_fn: Optional[Callable[[str, float], None]] = None,
) -> dict[str, Any]:
    """Create and batch-rename 20 ordinary .txt/.csv report files inside bulk_exports\\.

    Designed to exercise I/O burst tolerance (>15 events / 5s) while staying <= 35
    (BENIGN_BULK) with 0 false positives and never touching canary decoy files.
    """
    t_start = time.perf_counter()
    workspace_dir = os.path.abspath(workspace_dir)
    bulk_dir = _ensure_inside_workspace(
        os.path.join(workspace_dir, BULK_EXPORTS_DIRNAME), workspace_dir
    )
    os.makedirs(bulk_dir, exist_ok=True)

    print(
        f"[ZeroLock][SIM:BENIGN] Starting benign bulk operation in: {bulk_dir}",
        flush=True,
    )

    created_paths: list[str] = []
    renamed_paths: list[str] = []

    # 1. Rapidly create 20 low-entropy report files (10 .txt + 10 .csv)
    for idx in range(1, 21):
        if idx % 2 == 1:
            filename = f"weekly_ops_report_{idx:02d}.txt"
            content = (
                f"Weekly Operations Summary - Batch {idx:02d}\n"
                "Region: North America | Status: Normal | SLA Compliance: 99.98%\n"
                "All scheduled maintenance windows completed without incident.\n"
                "Service latency, queue depth, and disk throughput remain nominal.\n"
            ) * 3
        else:
            filename = f"department_metrics_{idx:02d}.csv"
            lines = ["Quarter,Department,Tickets_Closed,Avg_Response_Min,Status"]
            for row in range(1, 9):
                lines.append(f"2026-Q4,Team_{row},{100 + idx + row},{12 + row},Healthy")
            content = "\n".join(lines) + "\n"

        dest = _ensure_inside_workspace(os.path.join(bulk_dir, filename), workspace_dir)
        if suppress_fn is not None:
            suppress_fn(os.path.join(BULK_EXPORTS_DIRNAME, filename).replace("\\", "/"), 0.0)
        with open(dest, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        created_paths.append(dest)

    # 2. Batch-rename all 20 ordinary files (still .txt / .csv)
    for src in created_paths:
        base_name = os.path.basename(src)
        stem, ext = os.path.splitext(base_name)
        new_name = f"{stem}_verified{ext}"
        dst = _ensure_inside_workspace(os.path.join(bulk_dir, new_name), workspace_dir)
        if os.path.exists(dst):
            _make_writable(dst)
            os.remove(dst)
        os.rename(src, dst)
        renamed_paths.append(dst)

    duration_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
    print(
        f"[ZeroLock][SIM:BENIGN] Completed: created={len(created_paths)} | "
        f"renamed={len(renamed_paths)} | canaries_touched=0 | duration_ms={duration_ms:.2f}",
        flush=True,
    )
    return {
        "operation": "BENIGN_BULK",
        "directory": bulk_dir,
        "files_created": len(created_paths),
        "files_renamed": len(renamed_paths),
        "canaries_touched": 0,
        "duration_ms": duration_ms,
    }


def run_ransomware_simulation(
    workspace_dir: str = WORKSPACE_DIR,
    step_delay: float = SIM_STEP_DELAY_SECONDS,
) -> dict[str, Any]:
    """Simulate a ransomware encryption attack strictly inside .\\monitored_workspace\\.

    Clears STOP_SIMULATION_EVENT, overwrites target files (including a canary decoy)
    with os.urandom() high-entropy bytes, and renames them to .locked every 0.3s.
    Checks STOP_SIMULATION_EVENT.is_set() on every step so recovery.py halts it mid-attack.
    """
    t_start = time.perf_counter()
    workspace_dir = os.path.abspath(workspace_dir)
    STOP_SIMULATION_EVENT.clear()

    if not os.path.isdir(workspace_dir):
        raise FileNotFoundError(f"Monitored workspace not found: {workspace_dir}")

    # Collect target files inside workspace (include canary early to trigger tripwire).
    normal_targets: list[str] = []
    canary_targets: list[str] = []
    for root, dirs, files in os.walk(workspace_dir):
        dirs.sort()
        for file_name in sorted(files):
            if _is_already_encrypted(file_name):
                continue
            full_path = _ensure_inside_workspace(os.path.join(root, file_name), workspace_dir)
            if not os.path.isfile(full_path):
                continue
            if file_name.startswith(".") or "canary" in file_name.lower():
                canary_targets.append(full_path)
            else:
                normal_targets.append(full_path)

    # Order: 1 normal file -> canary decoy -> remaining files (demonstrates mid-attack halt).
    targets: list[str] = []
    if normal_targets:
        targets.append(normal_targets[0])
    targets.extend(canary_targets)
    targets.extend(normal_targets[1:])

    print(
        f"[ZeroLock][SIM:ATTACK] Starting controlled ransomware simulation on "
        f"{len(targets)} file(s) inside {workspace_dir} (step_delay={step_delay}s)",
        flush=True,
    )

    encrypted_files: list[str] = []
    halted_by_containment = False

    for target_path in targets:
        if STOP_SIMULATION_EVENT.is_set():
            halted_by_containment = True
            print(
                "[ZeroLock][SIM:ATTACK] HALTED — STOP_SIMULATION_EVENT detected before next target!",
                flush=True,
            )
            break

        if not os.path.isfile(target_path):
            continue

        rel_name = os.path.relpath(target_path, workspace_dir).replace("\\", "/")
        try:
            _make_writable(target_path)
            orig_size = os.path.getsize(target_path)
            cipher_bytes = os.urandom(max(orig_size, MIN_CIPHERTEXT_BYTES))
            with open(target_path, "wb") as f:
                f.write(cipher_bytes)

            if STOP_SIMULATION_EVENT.is_set():
                halted_by_containment = True
                print(
                    f"[ZeroLock][SIM:ATTACK] HALTED mid-step after encrypting {rel_name}!",
                    flush=True,
                )
                break

            locked_path = _ensure_inside_workspace(f"{target_path}.locked", workspace_dir)
            if os.path.exists(locked_path):
                _make_writable(locked_path)
                os.remove(locked_path)
            os.rename(target_path, locked_path)
            encrypted_files.append(f"{rel_name}.locked")
            print(
                f"[ZeroLock][SIM:ATTACK] Encrypted & locked: {rel_name} -> {rel_name}.locked",
                flush=True,
            )
        except OSError as exc:
            # File may have just been locked/restored concurrently by recovery.py.
            if STOP_SIMULATION_EVENT.is_set():
                halted_by_containment = True
                break
            print(
                f"[ZeroLock][SIM:ATTACK] Skipping {rel_name} (OS error: {exc})",
                flush=True,
            )

        # Wake immediately if STOP_SIMULATION_EVENT is set during the 0.3s interval.
        if STOP_SIMULATION_EVENT.wait(timeout=step_delay):
            halted_by_containment = True
            print(
                "[ZeroLock][SIM:ATTACK] HALTED — containment interrupted simulation mid-attack!",
                flush=True,
            )
            break

    duration_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
    print(
        f"[ZeroLock][SIM:ATTACK] Finished: encrypted={len(encrypted_files)}/{len(targets)} | "
        f"halted_by_containment={halted_by_containment} | duration_ms={duration_ms:.2f}",
        flush=True,
    )
    return {
        "operation": "RANSOMWARE_SIMULATION",
        "total_targets": len(targets),
        "encrypted_count": len(encrypted_files),
        "encrypted_files": encrypted_files,
        "halted_by_containment": halted_by_containment,
        "duration_ms": duration_ms,
    }


def reset_sandbox(
    workspace_dir: str = WORKSPACE_DIR,
    vault_dir: str = VAULT_DIR,
    db_path: str = DB_PATH,
) -> dict[str, Any]:
    """Stop active simulation, clean workspace, rebuild baselines, clear incidents, set PROTECTED."""
    t_start = time.perf_counter()
    workspace_dir = os.path.abspath(workspace_dir)
    vault_dir = os.path.abspath(vault_dir)
    db_path = os.path.abspath(db_path)

    print("[ZeroLock][RESET] Stopping any running simulation and resetting sandbox...", flush=True)
    # 1. Signal any running simulation to stop immediately.
    STOP_SIMULATION_EVENT.set()
    time.sleep(0.1)

    # 2. Clean .\monitored_workspace\ (removes bulk_exports\, .locked remnants, and corrupted files).
    os.makedirs(workspace_dir, exist_ok=True)
    removed_entries = 0
    for entry in os.listdir(workspace_dir):
        entry_path = _ensure_inside_workspace(os.path.join(workspace_dir, entry), workspace_dir)
        if os.path.isdir(entry_path) and not os.path.islink(entry_path):
            shutil.rmtree(entry_path, onerror=_force_remove_readonly)
            removed_entries += 1
        else:
            _make_writable(entry_path)
            try:
                os.remove(entry_path)
                removed_entries += 1
            except FileNotFoundError:
                pass

    # 3. Clean stale files inside .\.aegis_vault\ so vault matches the fresh baseline.
    os.makedirs(vault_dir, exist_ok=True)
    for entry in os.listdir(vault_dir):
        entry_path = os.path.join(vault_dir, entry)
        if os.path.isdir(entry_path) and not os.path.islink(entry_path):
            shutil.rmtree(entry_path, onerror=_force_remove_readonly)
        else:
            _make_writable(entry_path)
            try:
                os.remove(entry_path)
            except FileNotFoundError:
                pass

    # 4. Re-run setup_vault.py baseline initialization and clear old incidents / stale rows.
    created_samples = setup_vault.populate_workspace(workspace_dir)
    conn = setup_vault.init_db(db_path)
    try:
        conn.execute("DELETE FROM files;")
        conn.execute("DELETE FROM incidents;")
        conn.commit()
        records = setup_vault.scan_and_vault(workspace_dir, vault_dir, conn)
    finally:
        conn.close()

    # 5. Reset containment event so future runs start clean under PROTECTED status.
    STOP_SIMULATION_EVENT.clear()

    duration_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
    print(
        f"[ZeroLock][RESET] Sandbox reset complete | removed_entries={removed_entries} | "
        f"baselines_restored={len(records)} | incidents_cleared=True | "
        f"status=PROTECTED | duration_ms={duration_ms:.2f}",
        flush=True,
    )
    return {
        "operation": "RESET_SANDBOX",
        "removed_entries": removed_entries,
        "samples_created": len(created_samples),
        "baselines_restored": len(records),
        "incidents_cleared": True,
        "status": "PROTECTED",
        "duration_ms": duration_ms,
    }


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python simulator.py [benign | attack | reset]")
        sys.exit(1)

    mode = sys.argv[1].strip().lower()
    if mode == "benign":
        run_benign_bulk_operation()
    elif mode == "attack":
        run_ransomware_simulation()
    elif mode == "reset":
        reset_sandbox()
    else:
        print(f"Unknown mode '{mode}'. Use: benign | attack | reset")
        sys.exit(1)


if __name__ == "__main__":
    main()

"""ZeroLock - Phase 3 Containment & Tamper-Proof Recovery Engine (Windows / Python 3).

Provides `trigger_containment_and_recovery(trigger_reason, threat_score)` which:
  1. Sets global STOP_SIMULATION_EVENT immediately to halt active attack scripts and
     logs the containment event in vault.db's `incidents` table.
  2. Performs a blast-radius assessment across vault.db and .\\monitored_workspace\\
     (missing/deleted files, .locked/.enc/.crypt/.encrypted files, ransom notes, and
     SHA-256 hash mismatches).
  3. Removes encrypted/corrupted artifacts, restores clean originals from Read-Only
     .\\.aegis_vault\\ (clearing Windows Read-Only flags on destinations if needed),
     asserts restored_sha256 == baseline_sha256, updates vault.db status to
     'RESTORED & VERIFIED', and prints verification logs.
"""

from __future__ import annotations

import collections
import ctypes
import datetime
import hashlib
import math
import os
import shutil
import sqlite3
import stat
import threading
import time
from typing import Any, Callable, Optional

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WORKSPACE_DIR = os.path.join(BASE_DIR, "monitored_workspace")
VAULT_DIR = os.path.join(BASE_DIR, ".aegis_vault")
DB_PATH = os.path.join(BASE_DIR, "vault.db")

CHUNK_SIZE = 65536
FILE_ATTRIBUTE_HIDDEN = 0x02
LOCK_RETRIES = 4
LOCK_RETRY_DELAY = 0.05

RANSOM_EXTENSIONS = frozenset({".locked", ".enc", ".crypt", ".encrypted"})
RANSOM_NOTE_NAMES = frozenset({"readme_decrypt.txt"})

# Global event checked by simulation scripts / workers to halt immediately on containment
STOP_SIMULATION_EVENT = threading.Event()

# Serialize recovery runs to prevent overlapping restorations during burst attacks
_recovery_lock = threading.Lock()


def _normalize_rel_path(full_path: str, root_dir: str) -> str:
    """Normalize relative paths consistently using forward slashes."""
    rel = os.path.relpath(full_path, root_dir)
    return os.path.normpath(rel).replace("\\", "/")


def _set_windows_hidden(file_path: str) -> None:
    """Restore the Windows Hidden attribute on dot-prefixed canary decoy files."""
    if os.name != "nt":
        return
    try:
        attrs = ctypes.windll.kernel32.GetFileAttributesW(file_path)
        if attrs != -1 and not (attrs & FILE_ATTRIBUTE_HIDDEN):
            ctypes.windll.kernel32.SetFileAttributesW(file_path, attrs | FILE_ATTRIBUTE_HIDDEN)
    except Exception:
        pass


def _make_writable(file_path: str) -> None:
    """Clear Windows Read-Only & Hidden flags so destinations can be overwritten cleanly."""
    if os.path.exists(file_path):
        try:
            os.chmod(file_path, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        if os.name == "nt":
            try:
                attrs = ctypes.windll.kernel32.GetFileAttributesW(file_path)
                if attrs != -1:
                    cleared = attrs & ~(FILE_ATTRIBUTE_HIDDEN | 0x01)
                    if cleared != attrs:
                        ctypes.windll.kernel32.SetFileAttributesW(file_path, cleared)
            except Exception:
                pass


def _remove_file_safely(file_path: str) -> bool:
    """Remove an encrypted/malicious file, retrying briefly on transient Windows locks."""
    for attempt in range(LOCK_RETRIES):
        try:
            if not os.path.exists(file_path):
                return True
            _make_writable(file_path)
            os.remove(file_path)
            return True
        except FileNotFoundError:
            return True
        except (PermissionError, OSError):
            if attempt < LOCK_RETRIES - 1:
                time.sleep(LOCK_RETRY_DELAY)
                continue
            return False
    return False


def _compute_sha256_and_entropy(file_path: str) -> tuple[str, float]:
    """Compute SHA-256 hex digest and byte-level Shannon entropy with transient-lock retry."""
    for attempt in range(LOCK_RETRIES):
        try:
            sha256 = hashlib.sha256()
            counts: collections.Counter[int] = collections.Counter()
            total_bytes = 0
            with open(file_path, "rb") as f:
                while True:
                    chunk = f.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    sha256.update(chunk)
                    counts.update(chunk)
                    total_bytes += len(chunk)

            if total_bytes == 0:
                return sha256.hexdigest(), 0.0

            entropy = -sum(
                (count / total_bytes) * math.log2(count / total_bytes)
                for count in counts.values()
            )
            return sha256.hexdigest(), round(entropy, 4)
        except (PermissionError, OSError):
            if attempt < LOCK_RETRIES - 1:
                time.sleep(LOCK_RETRY_DELAY)
                continue
            raise
    raise OSError(f"Unable to read file after {LOCK_RETRIES} retries: {file_path}")


def _copy_from_vault_safely(vault_path: str, dest_path: str) -> None:
    """Copy a clean file from Read-Only vault to workspace without carrying Read-Only bit."""
    os.makedirs(os.path.dirname(dest_path), exist_ok=True)
    for attempt in range(LOCK_RETRIES):
        try:
            if os.path.exists(dest_path):
                _make_writable(dest_path)
            # shutil.copyfile writes raw bytes (doesn't inherit vault's stat.S_IREAD bit).
            shutil.copyfile(vault_path, dest_path)
            _make_writable(dest_path)
            if os.path.basename(dest_path).startswith("."):
                _set_windows_hidden(dest_path)
            return
        except (PermissionError, OSError):
            if attempt < LOCK_RETRIES - 1:
                time.sleep(LOCK_RETRY_DELAY)
                continue
            raise


def _is_malicious_artifact(file_name: str) -> bool:
    """Return True for files with ransomware extensions or ransom note filenames."""
    lower = file_name.lower()
    if lower in RANSOM_NOTE_NAMES:
        return True
    _, ext = os.path.splitext(lower)
    return ext in RANSOM_EXTENSIONS


def _connect_db(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=5.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def _log_incident(
    conn: sqlite3.Connection,
    event_type: str,
    file_path: str,
    entropy: Optional[float],
    threat_score: int,
    action_taken: str,
) -> None:
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO incidents (
            timestamp, event_type, file_path, entropy, threat_score, action_taken
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        (now_iso, event_type, file_path, entropy, threat_score, action_taken),
    )
    conn.commit()


def trigger_containment_and_recovery(
    trigger_reason: str,
    threat_score: int,
    *,
    workspace_dir: str = WORKSPACE_DIR,
    vault_dir: str = VAULT_DIR,
    db_path: str = DB_PATH,
    suppress_fn: Optional[Callable[[str, float], None]] = None,
    detection_latency_ms: Optional[float] = None,
    on_recovery_success: Optional[Callable[..., Any]] = None,
    cooldown_seconds: float = 5.0,
) -> dict[str, Any]:
    """Execute containment, blast-radius assessment, and verified vault recovery.

    Returns a summary dictionary with `restored`, `removed`, `failed`, and `duration_ms`.
    """
    t_start = time.perf_counter()

    # 1. Containment: halt active simulation/attack immediately (even before lock acquisition).
    STOP_SIMULATION_EVENT.set()

    workspace_dir = os.path.abspath(workspace_dir)
    vault_dir = os.path.abspath(vault_dir)
    db_path = os.path.abspath(db_path)

    print(
        "\n" + "=" * 78 + "\n"
        f"[ZeroLock][CONTAINMENT] STOP_SIMULATION_EVENT SET | "
        f"score={threat_score} | reason={trigger_reason}\n"
        + "=" * 78,
        flush=True,
    )

    with _recovery_lock:
        conn = _connect_db(db_path)
        restored_files: list[dict[str, Any]] = []
        removed_artifacts: list[str] = []
        failed_files: list[dict[str, str]] = []

        try:
            latency_note = (
                f" | detection_latency_ms={detection_latency_ms:.2f}"
                if detection_latency_ms is not None
                else ""
            )
            _log_incident(
                conn=conn,
                event_type="CONTAINMENT",
                file_path="*workspace*",
                entropy=None,
                threat_score=threat_score,
                action_taken=(
                    f"STOP_SIMULATION_EVENT_SET | trigger={trigger_reason}{latency_note}"
                ),
            )

            # 2. Blast-Radius Assessment
            baseline_rows = conn.execute(
                "SELECT file_path, baseline_sha256, current_sha256, entropy, is_canary, status "
                "FROM files"
            ).fetchall()

            malicious_to_remove: list[tuple[str, str]] = []
            for root, dirs, files in os.walk(workspace_dir):
                dirs.sort()
                for file_name in sorted(files):
                    if _is_malicious_artifact(file_name):
                        full_path = os.path.join(root, file_name)
                        rel_path = _normalize_rel_path(full_path, workspace_dir)
                        malicious_to_remove.append((rel_path, full_path))

            damaged_baselines: list[tuple[str, str, str]] = []
            for rel_path, baseline_sha256, current_sha256, _, _, _ in baseline_rows:
                ws_path = os.path.join(workspace_dir, rel_path.replace("/", os.sep))
                if not baseline_sha256:
                    continue

                if not os.path.isfile(ws_path):
                    damaged_baselines.append((rel_path, baseline_sha256, "MISSING_OR_DELETED"))
                    continue

                try:
                    live_sha256, _ = _compute_sha256_and_entropy(ws_path)
                except OSError:
                    damaged_baselines.append((rel_path, baseline_sha256, "UNREADABLE"))
                    continue

                if live_sha256 != baseline_sha256 or (
                    current_sha256 is not None and current_sha256 != baseline_sha256
                ):
                    damaged_baselines.append((rel_path, baseline_sha256, "HASH_MISMATCH"))

            print(
                f"[ZeroLock][ASSESSMENT] Damaged baseline files: {len(damaged_baselines)} | "
                f"Corrupted/encrypted artifacts to remove: {len(malicious_to_remove)}",
                flush=True,
            )

            # 3a. Remove corrupted/encrypted .locked/.enc/.crypt/.encrypted & ransom notes
            for rel_path, full_path in malicious_to_remove:
                if suppress_fn is not None:
                    suppress_fn(rel_path, 2.0)
                if _remove_file_safely(full_path):
                    removed_artifacts.append(rel_path)
                    print(f"[ZeroLock][CLEANUP] Removed artifact: {rel_path}", flush=True)
                else:
                    failed_files.append({"file_path": rel_path, "error": "REMOVE_FAILED"})
                    print(
                        f"[ZeroLock][ERROR] Failed to remove artifact: {rel_path}",
                        flush=True,
                    )

            # 3b. Restore clean originals from Read-Only .\.aegis_vault\ and verify SHA-256
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            for rel_path, baseline_sha256, damage_reason in damaged_baselines:
                vault_path = os.path.join(vault_dir, rel_path.replace("/", os.sep))
                dest_path = os.path.join(workspace_dir, rel_path.replace("/", os.sep))

                if not os.path.isfile(vault_path):
                    # Transient benign bulk_exports/ files have no Read-Only vault baseline.
                    # Clean up orphaned DB entries instead of failing recovery & blocking cooldown.
                    if rel_path.lower().startswith("bulk_exports/"):
                        if damage_reason == "MISSING_OR_DELETED":
                            conn.execute("DELETE FROM files WHERE file_path = ?", (rel_path,))
                        print(
                            f"[ZeroLock][SKIP] Non-vaulted transient file (no snapshot): {rel_path}",
                            flush=True,
                        )
                        continue
                    failed_files.append({"file_path": rel_path, "error": "VAULT_SNAPSHOT_MISSING"})
                    print(
                        f"[ZeroLock][ERROR] Missing vault snapshot for {rel_path}",
                        flush=True,
                    )
                    continue

                if suppress_fn is not None:
                    suppress_fn(rel_path, 2.0)

                try:
                    _copy_from_vault_safely(vault_path, dest_path)
                    restored_sha256, restored_entropy = _compute_sha256_and_entropy(dest_path)

                    assert restored_sha256 == baseline_sha256, (
                        f"Integrity check failed for {rel_path}: "
                        f"expected {baseline_sha256}, got {restored_sha256}"
                    )

                    conn.execute(
                        """
                        UPDATE files
                        SET current_sha256 = ?,
                            entropy = ?,
                            status = 'RESTORED & VERIFIED',
                            last_updated = ?
                        WHERE file_path = ?
                        """,
                        (restored_sha256, restored_entropy, now_iso, rel_path),
                    )
                    restored_files.append(
                        {
                            "file_path": rel_path,
                            "reason": damage_reason,
                            "baseline_sha256": baseline_sha256,
                            "restored_sha256": restored_sha256,
                            "entropy": restored_entropy,
                        }
                    )

                    # 4. Clear terminal verification log
                    print(
                        f"[ZeroLock][VERIFIED] {rel_path} ({damage_reason}) | "
                        f"Original SHA-256 == Restored SHA-256 (MATCH VERIFIED) | "
                        f"sha256={restored_sha256} | entropy={restored_entropy:.4f}",
                        flush=True,
                    )
                except Exception as exc:
                    failed_files.append({"file_path": rel_path, "error": str(exc)})
                    print(
                        f"[ZeroLock][ERROR] Failed restoring {rel_path}: {exc}",
                        flush=True,
                    )

            conn.commit()
        finally:
            conn.close()

    duration_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
    print(
        f"[ZeroLock][RECOVERY_COMPLETE] restored={len(restored_files)} | "
        f"removed={len(removed_artifacts)} | failed={len(failed_files)} | "
        f"duration_ms={duration_ms:.2f}\n"
        + "=" * 78 + "\n",
        flush=True,
    )

    # Schedule 5s post-recovery cooldown reset when auto-recovery succeeds (failed == 0).
    # Keeps RESTORED & VERIFIED file statuses and Forensic Incident Timeline intact.
    cooldown_scheduled = False
    if len(failed_files) == 0:
        cooldown_scheduled = True
        if on_recovery_success is not None:
            on_recovery_success(cooldown_seconds)
        else:
            try:
                import detector as _detector  # lazy import prevents circular dependency

                _detector.schedule_post_recovery_reset(cooldown_seconds)
            except Exception:
                cooldown_scheduled = False

    return {
        "containment_set": STOP_SIMULATION_EVENT.is_set(),
        "restored": restored_files,
        "removed": removed_artifacts,
        "failed": failed_files,
        "duration_ms": duration_ms,
        "cooldown_scheduled": cooldown_scheduled,
    }


def execute_auto_recovery(
    trigger_reason: str,
    threat_score: int,
    **kwargs: Any,
) -> dict[str, Any]:
    """Alias for trigger_containment_and_recovery with automatic 5s post-recovery cooldown."""
    return trigger_containment_and_recovery(trigger_reason, threat_score, **kwargs)


def main() -> None:
    """Allow manual standalone verification/execution of Phase 3 recovery."""
    summary = trigger_containment_and_recovery(
        trigger_reason="MANUAL_RECOVERY_INVOCATION",
        threat_score=100,
    )
    print(
        f"Summary: restored={len(summary['restored'])}, "
        f"removed={len(summary['removed'])}, failed={len(summary['failed'])}, "
        f"duration_ms={summary['duration_ms']:.2f}"
    )


if __name__ == "__main__":
    main()


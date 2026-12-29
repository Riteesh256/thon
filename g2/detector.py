"""ZeroLock - Phase 2 Real-Time Ransomware Detector (Windows / Python 3).

Monitors .\\monitored_workspace\\ recursively using watchdog, computes Windows-safe
Shannon entropy and SHA-256 hashes, evaluates a weighted threat score (0-100) using:
  - Canary Tripwire (+55 pts)
  - High Shannon Entropy (+40 pts: > 7.2 bits/byte or jump > 2.5 over baseline)
  - Extension Mutation (+30 pts: .locked/.enc/.crypt/.encrypted or README_DECRYPT.txt)
  - I/O Velocity Burst (+20 pts: > 15 events in a 5-second sliding deque window)

Classifications:
  - 0-35:   BENIGN_BULK (registers newly created normal files in vault.db)
  - 36-69:  SUSPICIOUS (logs warning in incidents table)
  - 70+:    CRITICAL_RANSOMWARE (invokes Phase 3 recovery & logs detection latency in ms)
"""

from __future__ import annotations

import collections
import datetime
import hashlib
import math
import os
import sqlite3
import threading
import time
from typing import Callable, Optional

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from recovery import STOP_SIMULATION_EVENT, VAULT_DIR, trigger_containment_and_recovery

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WORKSPACE_DIR = os.path.join(BASE_DIR, "monitored_workspace")
DB_PATH = os.path.join(BASE_DIR, "vault.db")

CHUNK_SIZE = 65536
ENTROPY_RETRIES = 3
ENTROPY_RETRY_DELAY = 0.05

# Detection policy constants
CANARY_FILENAMES = frozenset({".sys_canary_keys.xlsx", ".vault_credentials.docx"})
SUSPICIOUS_EXTENSIONS = frozenset({".locked", ".enc", ".crypt", ".encrypted"})
RANSOM_NOTE_NAMES = frozenset({"readme_decrypt.txt"})

SCORE_CANARY = 55
SCORE_ENTROPY = 40
SCORE_EXTENSION = 30
SCORE_VELOCITY = 20

HIGH_ENTROPY_THRESHOLD = 7.2
ENTROPY_JUMP_THRESHOLD = 2.5
VELOCITY_WINDOW_SECONDS = 5.0
VELOCITY_EVENT_THRESHOLD = 15
RECOVERY_COOLDOWN_SECONDS = 5.0

TEMP_SUFFIXES = (".tmp", ".temp", ".part", ".crdownload", ".swp", ".swo", ".bak~")
TEMP_EXACT_NAMES = frozenset({"desktop.ini", "thumbs.db", ".ds_store"})

# Thread-safe live threat score & active signal flags (reset 5s after clean recovery)
_live_state_lock = threading.Lock()
_live_threat_score: int = 0
_active_signals: set[str] = set()
_cooldown_timer: Optional[threading.Timer] = None
_cooldown_active: bool = False


def record_threat_state(score: int, signal_keys: list[str]) -> None:
    """Update live threat score and active signals; cancels any pending cooldown reset."""
    global _live_threat_score, _cooldown_timer, _cooldown_active
    with _live_state_lock:
        if _cooldown_timer is not None:
            _cooldown_timer.cancel()
            _cooldown_timer = None
        _cooldown_active = False
        _live_threat_score = max(_live_threat_score, min(100, int(score)))
        for key in signal_keys:
            if key:
                _active_signals.add(key)


def reset_threat_state() -> None:
    """Reset live threat_score to 0 and clear active signal flags (leaves DB history intact)."""
    global _live_threat_score, _cooldown_timer, _cooldown_active
    with _live_state_lock:
        if _cooldown_timer is not None:
            _cooldown_timer.cancel()
            _cooldown_timer = None
        _live_threat_score = 0
        _active_signals.clear()
        _cooldown_active = False
    print(
        "[ZeroLock][COOLDOWN] Live threat_score reset to 0 and active signal flags cleared "
        "(RESTORED & VERIFIED badge and incident timeline preserved).",
        flush=True,
    )


def schedule_post_recovery_reset(delay_seconds: float = RECOVERY_COOLDOWN_SECONDS) -> threading.Timer:
    """Schedule a background timer to reset live threat_score and signal flags after recovery."""
    global _cooldown_timer, _cooldown_active
    with _live_state_lock:
        if _cooldown_timer is not None:
            _cooldown_timer.cancel()
        _cooldown_active = True
        timer = threading.Timer(delay_seconds, reset_threat_state)
        timer.daemon = True
        timer.name = "zerolock-post-recovery-cooldown"
        _cooldown_timer = timer
        timer.start()
    print(
        f"[ZeroLock][COOLDOWN] Auto-recovery succeeded (failed=0). "
        f"Resetting live threat_score & active signals in {delay_seconds:.1f}s...",
        flush=True,
    )
    return timer


def get_live_threat_state() -> dict[str, object]:
    """Return current live threat score, active signal flags, and cooldown state."""
    with _live_state_lock:
        return {
            "threat_score": _live_threat_score,
            "active_signals": sorted(_active_signals),
            "cooldown_active": _cooldown_active,
        }

# Thread-safe suppression map so Phase 3 restoration writes don't re-trigger detection
_suppressed_paths: dict[str, float] = {}
_suppressed_lock = threading.Lock()


def suppress_path(rel_path: str, duration_seconds: float = 1.5) -> None:
    """Temporarily ignore watchdog events for a path being restored by Phase 3."""
    normalized = rel_path.replace("\\", "/")
    with _suppressed_lock:
        _suppressed_paths[normalized] = time.monotonic() + duration_seconds


def _is_suppressed(rel_path: str) -> bool:
    now = time.monotonic()
    with _suppressed_lock:
        expiry = _suppressed_paths.get(rel_path)
        if expiry is None:
            return False
        if now >= expiry:
            del _suppressed_paths[rel_path]
            return False
        return True


def normalize_relative_path(full_path: str, root_dir: str) -> str:
    """Normalize paths to forward-slash relative strings matching setup_vault.py."""
    rel = os.path.relpath(full_path, root_dir)
    return os.path.normpath(rel).replace("\\", "/")


def is_canary_name(file_path: str) -> bool:
    """Return True if basename matches known canary decoys or hidden canary convention."""
    name = os.path.basename(file_path).lower()
    return name in CANARY_FILENAMES or name.startswith(".") and "canary" in name


def is_temp_swap_file(file_path: str) -> bool:
    """Return True for temporary OS/Office/editor swap files (never ignoring canaries)."""
    name = os.path.basename(file_path).lower()
    if is_canary_name(name):
        return False
    if name in TEMP_EXACT_NAMES:
        return True
    if name.startswith("~$") or name.startswith(".~lock."):
        return True
    if name.endswith(TEMP_SUFFIXES) or name.endswith("~"):
        return True
    return False


def has_extension_mutation(file_path: str) -> bool:
    """Return True if file uses a ransomware extension or known ransom note name."""
    name = os.path.basename(file_path).lower()
    if name in RANSOM_NOTE_NAMES:
        return True
    _, ext = os.path.splitext(name)
    return ext in SUSPICIOUS_EXTENSIONS


def calculate_shannon_entropy(
    file_path: str,
    retries: int = ENTROPY_RETRIES,
    delay: float = ENTROPY_RETRY_DELAY,
) -> Optional[float]:
    """Compute byte-level Shannon entropy (H = -sum(p_i * log2(p_i))).

    Retries briefly on Windows PermissionError/OSError while another process holds a
    transient write lock. Returns None if the file disappears or remains unreadable.
    """
    for attempt in range(retries + 1):
        try:
            counts: collections.Counter[int] = collections.Counter()
            total_bytes = 0
            with open(file_path, "rb") as f:
                while True:
                    chunk = f.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    counts.update(chunk)
                    total_bytes += len(chunk)

            if total_bytes == 0:
                return 0.0

            entropy = -sum(
                (count / total_bytes) * math.log2(count / total_bytes)
                for count in counts.values()
            )
            return round(entropy, 4)
        except FileNotFoundError:
            return None
        except (PermissionError, OSError):
            if attempt < retries:
                time.sleep(delay)
                continue
            return None
    return None


def calculate_sha256(
    file_path: str,
    retries: int = ENTROPY_RETRIES,
    delay: float = ENTROPY_RETRY_DELAY,
) -> Optional[str]:
    """Compute a file's SHA-256 hex digest with Windows transient-lock retries."""
    for attempt in range(retries + 1):
        try:
            sha256 = hashlib.sha256()
            with open(file_path, "rb") as f:
                while True:
                    chunk = f.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    sha256.update(chunk)
            return sha256.hexdigest()
        except FileNotFoundError:
            return None
        except (PermissionError, OSError):
            if attempt < retries:
                time.sleep(delay)
                continue
            return None
    return None


def default_recovery_hook(
    file_path: str,
    rel_path: str,
    event_type: str,
    entropy: Optional[float],
    threat_score: int,
    detection_latency_ms: float,
    workspace_dir: str = WORKSPACE_DIR,
    vault_dir: str = VAULT_DIR,
    db_path: str = DB_PATH,
) -> str:
    """Invoke Phase 3 containment and verified recovery."""
    trigger_reason = f"{event_type} on {rel_path} (score={threat_score})"
    try:
        summary = trigger_containment_and_recovery(
            trigger_reason=trigger_reason,
            threat_score=threat_score,
            workspace_dir=workspace_dir,
            vault_dir=vault_dir,
            db_path=db_path,
            suppress_fn=suppress_path,
            detection_latency_ms=detection_latency_ms,
            on_recovery_success=schedule_post_recovery_reset,
        )
        return (
            f"RESTORED={len(summary['restored'])}, "
            f"REMOVED={len(summary['removed'])}, "
            f"FAILED={len(summary['failed'])}, "
            f"DURATION={summary['duration_ms']:.2f}ms"
        )
    except Exception as exc:
        return f"RECOVERY_ERROR: {exc}"


def classify_score(score: int) -> str:
    """Map weighted threat score (0-100) to ZeroLock behavioral classification."""
    if score >= 70:
        return "CRITICAL_RANSOMWARE"
    if score >= 36:
        return "SUSPICIOUS"
    return "BENIGN_BULK"


class ZeroLockEventHandler(FileSystemEventHandler):
    """Real-time watchdog handler evaluating filesystem events against ZeroLock heuristics."""

    def __init__(
        self,
        workspace_dir: str = WORKSPACE_DIR,
        db_path: str = DB_PATH,
        vault_dir: str = VAULT_DIR,
        recovery_callback: Optional[Callable[..., str]] = None,
    ) -> None:
        super().__init__()
        self.workspace_dir = os.path.abspath(workspace_dir)
        self.db_path = os.path.abspath(db_path)
        self.vault_dir = os.path.abspath(vault_dir)
        self.recovery_callback = recovery_callback or default_recovery_hook

        self._event_times: collections.deque[float] = collections.deque()
        self._velocity_lock = threading.Lock()
        self._db_lock = threading.Lock()

    def _connect_db(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _record_velocity(self) -> int:
        """Append event timestamp and return count within the 5-second sliding window."""
        now = time.monotonic()
        cutoff = now - VELOCITY_WINDOW_SECONDS
        with self._velocity_lock:
            self._event_times.append(now)
            while self._event_times and self._event_times[0] < cutoff:
                self._event_times.popleft()
            return len(self._event_times)

    def _get_baseline(self, rel_path: str) -> Optional[tuple[Optional[str], Optional[float], int, str]]:
        """Look up (baseline_sha256, entropy, is_canary, status) from vault.db."""
        with self._db_lock:
            conn = self._connect_db()
            try:
                row = conn.execute(
                    "SELECT baseline_sha256, entropy, is_canary, status FROM files WHERE file_path = ?",
                    (rel_path,),
                ).fetchone()
                return row
            finally:
                conn.close()

    def _upsert_benign_file(
        self,
        rel_path: str,
        sha256_hex: Optional[str],
        entropy: Optional[float],
        exists_in_db: bool,
    ) -> None:
        """Register new benign files or refresh current hash/entropy without clobbering baselines."""
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self._db_lock:
            conn = self._connect_db()
            try:
                if not exists_in_db:
                    conn.execute(
                        """
                        INSERT INTO files (
                            file_path, baseline_sha256, current_sha256,
                            entropy, is_canary, status, last_updated
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(file_path) DO NOTHING
                        """,
                        (rel_path, sha256_hex, sha256_hex, entropy, 0, "CLEAN", now_iso),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE files
                        SET current_sha256 = ?, entropy = ?, last_updated = ?
                        WHERE file_path = ? AND status = 'CLEAN'
                        """,
                        (sha256_hex, entropy, now_iso, rel_path),
                    )
                conn.commit()
            finally:
                conn.close()

    def _update_file_status(
        self,
        rel_path: str,
        sha256_hex: Optional[str],
        entropy: Optional[float],
        status: str,
    ) -> None:
        """Update status/telemetry for an existing tracked file in vault.db."""
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self._db_lock:
            conn = self._connect_db()
            try:
                conn.execute(
                    """
                    UPDATE files
                    SET current_sha256 = COALESCE(?, current_sha256),
                        entropy = COALESCE(?, entropy),
                        status = ?,
                        last_updated = ?
                    WHERE file_path = ?
                    """,
                    (sha256_hex, entropy, status, now_iso, rel_path),
                )
                conn.commit()
            finally:
                conn.close()

    def _log_incident(
        self,
        event_type: str,
        rel_path: str,
        entropy: Optional[float],
        threat_score: int,
        action_taken: str,
    ) -> None:
        """Insert a SUSPICIOUS or CRITICAL_RANSOMWARE record into the incidents table."""
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self._db_lock:
            conn = self._connect_db()
            try:
                conn.execute(
                    """
                    INSERT INTO incidents (
                        timestamp, event_type, file_path, entropy, threat_score, action_taken
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (now_iso, event_type, rel_path, entropy, threat_score, action_taken),
                )
                conn.commit()
            finally:
                conn.close()

    def _process_event(
        self,
        event_type: str,
        src_path: str,
        dest_path: Optional[str] = None,
    ) -> None:
        t_start = time.perf_counter()

        active_path = dest_path or src_path
        src_rel = normalize_relative_path(src_path, self.workspace_dir)
        active_rel = normalize_relative_path(active_path, self.workspace_dir)

        if _is_suppressed(active_rel) or _is_suppressed(src_rel):
            return

        # Check temp/swap filtering BEFORE scoring (canaries are never ignored).
        if is_temp_swap_file(active_path) and (dest_path is None or is_temp_swap_file(src_path)):
            return

        # Look up baseline (prefer src_rel on rename/move so entropy jumps are caught).
        baseline_row = self._get_baseline(src_rel)
        if baseline_row is None and dest_path is not None:
            baseline_row = self._get_baseline(active_rel)

        baseline_exists = baseline_row is not None
        baseline_entropy = baseline_row[1] if baseline_row is not None else None
        baseline_is_canary = bool(baseline_row[2]) if baseline_row is not None else False

        # Compute live entropy & SHA-256 when the target file exists.
        live_entropy: Optional[float] = None
        live_sha256: Optional[str] = None
        if event_type != "DELETED" and os.path.isfile(active_path):
            live_entropy = calculate_shannon_entropy(active_path)
            live_sha256 = calculate_sha256(active_path)

        # Sliding-window velocity count
        velocity_count = self._record_velocity()

        # Calculate weighted threat score (0-100)
        score = 0
        signals: list[str] = []
        signal_keys: list[str] = []

        # 1. Canary Tripwire (+55 pts)
        canary_hit = (
            is_canary_name(src_path)
            or (dest_path is not None and is_canary_name(dest_path))
            or baseline_is_canary
        )
        if canary_hit:
            score += SCORE_CANARY
            signals.append(f"CANARY_TRIPWIRE(+{SCORE_CANARY})")
            signal_keys.append("CANARY_TRIPWIRE")

        # 2. High Shannon Entropy (+40 pts)
        if live_entropy is not None:
            high_abs = live_entropy > HIGH_ENTROPY_THRESHOLD
            entropy_jump = (
                baseline_entropy is not None
                and (live_entropy - baseline_entropy) > ENTROPY_JUMP_THRESHOLD
            )
            if high_abs or entropy_jump:
                score += SCORE_ENTROPY
                reason = (
                    f"{live_entropy:.4f}>{HIGH_ENTROPY_THRESHOLD}"
                    if high_abs
                    else f"delta={live_entropy - baseline_entropy:+.4f}"
                )
                signals.append(f"HIGH_ENTROPY(+{SCORE_ENTROPY}:{reason})")
                signal_keys.append("HIGH_ENTROPY")

        # 3. Extension Mutation (+30 pts)
        if has_extension_mutation(active_path):
            score += SCORE_EXTENSION
            signals.append(f"EXT_MUTATION(+{SCORE_EXTENSION})")
            signal_keys.append("EXT_MUTATION")

        # 4. I/O Velocity Burst (+20 pts)
        if velocity_count > VELOCITY_EVENT_THRESHOLD:
            score += SCORE_VELOCITY
            signals.append(f"IO_BURST(+{SCORE_VELOCITY}:{velocity_count}/5s)")
            signal_keys.append("IO_BURST")

        threat_score = min(100, score)
        classification = classify_score(threat_score)
        entropy_display = f"{live_entropy:.4f}" if live_entropy is not None else "N/A"
        signals_display = ", ".join(signals) if signals else "NONE"
        path_display = f"{src_rel} -> {active_rel}" if dest_path else active_rel

        if classification == "BENIGN_BULK":
            if event_type in ("CREATED", "MODIFIED", "MOVED") and live_sha256 is not None:
                self._upsert_benign_file(
                    rel_path=active_rel,
                    sha256_hex=live_sha256,
                    entropy=live_entropy,
                    exists_in_db=self._get_baseline(active_rel) is not None,
                )
            print(
                f"[ZeroLock] {event_type:<8} | path={path_display} | "
                f"entropy={entropy_display} | score={threat_score:3d} | "
                f"class={classification} | signals=[{signals_display}]",
                flush=True,
            )

        elif classification == "SUSPICIOUS":
            record_threat_state(threat_score, signal_keys)
            action_taken = f"WARNING_LOGGED | signals={signals_display}"
            self._log_incident(event_type, path_display, live_entropy, threat_score, action_taken)
            if baseline_exists:
                self._update_file_status(src_rel, live_sha256, live_entropy, "SUSPICIOUS")
            print(
                f"[ZeroLock][WARN] {event_type:<8} | path={path_display} | "
                f"entropy={entropy_display} | score={threat_score:3d} | "
                f"class={classification} | signals=[{signals_display}]",
                flush=True,
            )

        else:  # CRITICAL_RANSOMWARE (70+)
            detection_latency_ms = (time.perf_counter() - t_start) * 1000.0
            record_threat_state(threat_score, signal_keys)
            print(
                f"[ZeroLock][CRITICAL] {event_type:<8} | path={path_display} | "
                f"entropy={entropy_display} | score={threat_score:3d} | "
                f"class={classification} | latency_ms={detection_latency_ms:.2f} | "
                f"signals=[{signals_display}]",
                flush=True,
            )
            if baseline_exists:
                self._update_file_status(src_rel, live_sha256, live_entropy, "COMPROMISED")

            if self.recovery_callback is default_recovery_hook:
                recovery_status = self.recovery_callback(
                    file_path=src_path if dest_path else active_path,
                    rel_path=src_rel if baseline_exists else active_rel,
                    event_type=event_type,
                    entropy=live_entropy,
                    threat_score=threat_score,
                    detection_latency_ms=detection_latency_ms,
                    workspace_dir=self.workspace_dir,
                    vault_dir=self.vault_dir,
                    db_path=self.db_path,
                )
            else:
                recovery_status = self.recovery_callback(
                    file_path=src_path if dest_path else active_path,
                    rel_path=src_rel if baseline_exists else active_rel,
                    event_type=event_type,
                    entropy=live_entropy,
                    threat_score=threat_score,
                    detection_latency_ms=detection_latency_ms,
                )
            action_taken = (
                f"RECOVERY_TRIGGERED ({recovery_status}) | "
                f"latency_ms={detection_latency_ms:.2f} | signals={signals_display}"
            )
            self._log_incident(event_type, path_display, live_entropy, threat_score, action_taken)

    def on_created(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._process_event("CREATED", event.src_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._process_event("MODIFIED", event.src_path)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._process_event("DELETED", event.src_path)

    def on_moved(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._process_event("MOVED", event.src_path, event.dest_path)


def start_monitor(
    workspace_dir: str = WORKSPACE_DIR,
    db_path: str = DB_PATH,
    vault_dir: str = VAULT_DIR,
    recovery_callback: Optional[Callable[..., str]] = None,
) -> tuple[Observer, ZeroLockEventHandler]:
    """Create and start a recursive watchdog Observer on workspace_dir."""
    os.makedirs(workspace_dir, exist_ok=True)
    handler = ZeroLockEventHandler(
        workspace_dir=workspace_dir,
        db_path=db_path,
        vault_dir=vault_dir,
        recovery_callback=recovery_callback,
    )
    observer = Observer()
    observer.schedule(handler, workspace_dir, recursive=True)
    observer.start()
    return observer, handler


def main() -> None:
    if not os.path.exists(DB_PATH):
        print(
            f"[ZeroLock] Warning: {DB_PATH} not found. Run 'python setup_vault.py' first.",
            flush=True,
        )

    observer, _ = start_monitor(WORKSPACE_DIR, DB_PATH, VAULT_DIR)
    print(f"[ZeroLock] Real-time detector started on: {WORKSPACE_DIR} (recursive=True)", flush=True)
    print(f"[ZeroLock] Vault:    {VAULT_DIR}", flush=True)
    print(f"[ZeroLock] Database: {DB_PATH}", flush=True)
    print("[ZeroLock] Phase 3 hook: CONNECTED (recovery.trigger_containment_and_recovery)", flush=True)
    print("[ZeroLock] Press Ctrl+C to stop.\n", flush=True)

    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n[ZeroLock] Stopping detector...", flush=True)
        observer.stop()
    observer.join()
    print("[ZeroLock] Detector stopped cleanly.", flush=True)


if __name__ == "__main__":
    main()


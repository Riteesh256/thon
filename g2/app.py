"""ZeroLock - Phase 5 FastAPI Backend & Real-Time Command Center (Windows / Python 3).

Starts the vault baseline initializer and recursive watchdog Observer automatically
inside FastAPI's lifespan handler, exposes REST endpoints for live telemetry and
controlled simulation, and serves the single-screen dark-mode dashboard at '/'.
"""

from __future__ import annotations

import os
import re
import sqlite3
import threading
import time
from contextlib import asynccontextmanager
from typing import Any, Optional

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

import detector
import recovery
import setup_vault
import simulator

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WORKSPACE_DIR = os.path.join(BASE_DIR, "monitored_workspace")
VAULT_DIR = os.path.join(BASE_DIR, ".aegis_vault")
DB_PATH = os.path.join(BASE_DIR, "vault.db")
STATIC_DIR = os.path.join(BASE_DIR, "static")
INDEX_HTML = os.path.join(STATIC_DIR, "index.html")

LATENCY_PATTERN = re.compile(r"(?:detection_latency_ms|latency_ms)=([0-9]+(?:\.[0-9]+)?)")

# Runtime server state guarded by locks
_state_lock = threading.Lock()
_observer = None
_handler: Optional[detector.ZeroLockEventHandler] = None
_sim_thread: Optional[threading.Thread] = None
_sim_kind: Optional[str] = None
_last_action_message: str = "System initialized and actively monitoring."


def _connect_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def _reset_detector_velocity() -> None:
    """Clear the detector's sliding velocity window after a sandbox reset."""
    if _handler is not None:
        with _handler._velocity_lock:
            _handler._event_times.clear()


def _parse_latency_ms(action_taken: Optional[str]) -> Optional[float]:
    if not action_taken:
        return None
    match = LATENCY_PATTERN.search(action_taken)
    if not match:
        return None
    try:
        return round(float(match.group(1)), 2)
    except ValueError:
        return None


def _is_false_positive_incident(row: sqlite3.Row) -> bool:
    """Flag any warning/critical alert fired solely on benign bulk_exports activity."""
    file_path = (row["file_path"] or "").lower()
    entropy = row["entropy"]
    action = (row["action_taken"] or "").upper()
    if not file_path.startswith("bulk_exports/"):
        return False
    if "CANARY_TRIPWIRE" in action or "EXT_MUTATION" in action:
        return False
    if entropy is not None and entropy > detector.HIGH_ENTROPY_THRESHOLD:
        return False
    return True


def _is_simulation_running() -> bool:
    return _sim_thread is not None and _sim_thread.is_alive()


def _start_background_task(kind: str, target_fn: Any) -> tuple[bool, str]:
    global _sim_thread, _sim_kind, _last_action_message
    with _state_lock:
        if _is_simulation_running():
            return False, f"A simulation ({_sim_kind}) is already running."

        def _runner() -> None:
            global _sim_kind, _last_action_message
            try:
                summary = target_fn()
                if kind == "benign":
                    _last_action_message = (
                        f"Benign bulk test completed: {summary.get('files_created', 0)} created, "
                        f"{summary.get('files_renamed', 0)} renamed."
                    )
                elif kind == "ransomware":
                    _last_action_message = (
                        f"Ransomware simulation ended: encrypted="
                        f"{summary.get('encrypted_count', 0)}/{summary.get('total_targets', 0)}, "
                        f"halted={summary.get('halted_by_containment', False)}."
                    )
            except Exception as exc:
                _last_action_message = f"Simulation '{kind}' error: {exc}"
            finally:
                with _state_lock:
                    _sim_kind = None

        _sim_kind = kind
        _last_action_message = f"Running {kind} simulation..."
        _sim_thread = threading.Thread(target=_runner, name=f"zerolock-sim-{kind}", daemon=True)
        _sim_thread.start()
        return True, f"Started {kind} simulation."


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize vault baselines and start the watchdog Observer automatically on boot."""
    global _observer, _handler, _last_action_message

    print("[ZeroLock][SERVER] Booting FastAPI backend & real-time monitor...", flush=True)
    os.makedirs(STATIC_DIR, exist_ok=True)
    os.makedirs(WORKSPACE_DIR, exist_ok=True)
    os.makedirs(VAULT_DIR, exist_ok=True)

    # Run setup_vault.py initialization (creates missing samples, ensures WAL DB & Read-Only vault)
    setup_vault.populate_workspace(WORKSPACE_DIR)
    conn = setup_vault.init_db(DB_PATH)
    try:
        setup_vault.scan_and_vault(WORKSPACE_DIR, VAULT_DIR, conn)
    finally:
        conn.close()

    recovery.STOP_SIMULATION_EVENT.clear()
    _observer, _handler = detector.start_monitor(WORKSPACE_DIR, DB_PATH, VAULT_DIR)
    _last_action_message = "ZeroLock initialized. Real-time watchdog active."
    print(f"[ZeroLock][SERVER] Watching {WORKSPACE_DIR} (recursive=True)", flush=True)

    try:
        yield
    finally:
        print("[ZeroLock][SERVER] Shutting down watchdog Observer...", flush=True)
        recovery.STOP_SIMULATION_EVENT.set()
        if _observer is not None:
            _observer.stop()
            _observer.join(timeout=5.0)
            _observer = None
        _handler = None
        print("[ZeroLock][SERVER] Shutdown complete.", flush=True)


app = FastAPI(title="ZeroLock Ransomware Defense API", version="1.0.0", lifespan=lifespan)
if os.path.isdir(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", include_in_schema=False)
def serve_dashboard() -> FileResponse:
    """Serve the ZeroLock dark/light cyber defense dashboard."""
    return FileResponse(INDEX_HTML)


@app.get("/api/status")
def get_status() -> JSONResponse:
    """Return live system state, threat telemetry, tracked files, and recent incidents."""
    conn = _connect_db()
    try:
        file_rows = conn.execute(
            """
            SELECT file_path, baseline_sha256, current_sha256, entropy, is_canary, status, last_updated
            FROM files
            ORDER BY is_canary DESC, file_path ASC
            """
        ).fetchall()

        incident_rows = conn.execute(
            """
            SELECT id, timestamp, event_type, file_path, entropy, threat_score, action_taken
            FROM incidents
            ORDER BY id DESC
            LIMIT 50
            """
        ).fetchall()
    finally:
        conn.close()

    files_payload: list[dict[str, Any]] = []
    matching_count = 0
    compromised_count = 0
    restored_count = 0
    suspicious_count = 0
    canaries_count = 0

    for row in file_rows:
        base_hash = row["baseline_sha256"]
        curr_hash = row["current_sha256"]
        sha_match = bool(base_hash and curr_hash and base_hash == curr_hash)
        if sha_match:
            matching_count += 1
        status = row["status"] or "CLEAN"
        if status == "COMPROMISED":
            compromised_count += 1
        elif status == "RESTORED & VERIFIED":
            restored_count += 1
        elif status == "SUSPICIOUS":
            suspicious_count += 1
        if row["is_canary"]:
            canaries_count += 1

        files_payload.append(
            {
                "file_path": row["file_path"],
                "baseline_sha256": base_hash,
                "current_sha256": curr_hash,
                "sha256_match": sha_match,
                "entropy": row["entropy"],
                "is_canary": bool(row["is_canary"]),
                "status": status,
                "last_updated": row["last_updated"],
            }
        )

    incidents_payload: list[dict[str, Any]] = []
    latest_latency_ms: Optional[float] = None
    peak_incident_score = 0
    has_containment_incident = False
    false_positives = 0

    for row in incident_rows:
        score = int(row["threat_score"] or 0)
        if score > peak_incident_score:
            peak_incident_score = score
        if row["event_type"] == "CONTAINMENT":
            has_containment_incident = True
        if latest_latency_ms is None:
            parsed = _parse_latency_ms(row["action_taken"])
            if parsed is not None:
                latest_latency_ms = parsed
        if _is_false_positive_incident(row):
            false_positives += 1

        incidents_payload.append(
            {
                "id": row["id"],
                "timestamp": row["timestamp"],
                "event_type": row["event_type"],
                "file_path": row["file_path"],
                "entropy": row["entropy"],
                "threat_score": score,
                "action_taken": row["action_taken"],
            }
        )

    total_files = len(files_payload)
    integrity_pct = round((matching_count / total_files) * 100.0, 1) if total_files else 100.0

    # Derive live velocity burst score (0-20) even when no incident occurred
    live_velocity_count = 0
    if _handler is not None:
        now = time.monotonic()
        cutoff = now - detector.VELOCITY_WINDOW_SECONDS
        with _handler._velocity_lock:
            while _handler._event_times and _handler._event_times[0] < cutoff:
                _handler._event_times.popleft()
            live_velocity_count = len(_handler._event_times)

    velocity_score = (
        detector.SCORE_VELOCITY
        if live_velocity_count > detector.VELOCITY_EVENT_THRESHOLD
        else 0
    )
    live_state = detector.get_live_threat_state()
    live_threat_score = int(live_state["threat_score"])
    active_signals = list(live_state["active_signals"])
    cooldown_active = bool(live_state["cooldown_active"])
    threat_score = min(100, max(live_threat_score, velocity_score))

    # Determine unified system state badge
    containment_set = recovery.STOP_SIMULATION_EVENT.is_set()
    if compromised_count > 0 or (containment_set and (integrity_pct < 100.0 or _is_simulation_running())):
        system_state = "ATTACK CONTAINED"
        state_badge = "CONTAINED"
    elif restored_count > 0 or (has_containment_incident and integrity_pct == 100.0):
        system_state = "RESTORED & VERIFIED"
        state_badge = "VERIFIED"
    elif containment_set:
        system_state = "ATTACK CONTAINED"
        state_badge = "CONTAINED"
    else:
        system_state = "PROTECTED"
        state_badge = "PROTECTED"

    return JSONResponse(
        {
            "system_state": system_state,
            "state_badge": state_badge,
            "containment_active": containment_set,
            "threat_score": threat_score,
            "active_signals": active_signals,
            "cooldown_active": cooldown_active,
            "detection_latency_ms": latest_latency_ms,
            "false_positives": false_positives,
            "recovery_integrity_pct": integrity_pct,
            "metrics": {
                "files_protected": total_files,
                "canaries_active": canaries_count,
                "compromised_files": compromised_count,
                "suspicious_files": suspicious_count,
                "restored_files": restored_count,
                "total_incidents": len(incidents_payload),
                "velocity_events_5s": live_velocity_count,
                "simulation_running": _is_simulation_running(),
                "simulation_kind": _sim_kind,
            },
            "last_action_message": _last_action_message,
            "files": files_payload,
            "incidents": incidents_payload,
        }
    )


@app.post("/api/simulate/benign")
def simulate_benign() -> JSONResponse:
    """Trigger benign bulk report creation/renaming inside a background thread."""
    started, message = _start_background_task(
        "benign",
        lambda: simulator.run_benign_bulk_operation(workspace_dir=WORKSPACE_DIR),
    )
    status_code = 202 if started else 409
    return JSONResponse({"started": started, "message": message}, status_code=status_code)


@app.post("/api/simulate/ransomware")
def simulate_ransomware() -> JSONResponse:
    """Trigger controlled ransomware simulation inside a background thread."""
    started, message = _start_background_task(
        "ransomware",
        lambda: simulator.run_ransomware_simulation(workspace_dir=WORKSPACE_DIR),
    )
    status_code = 202 if started else 409
    return JSONResponse({"started": started, "message": message}, status_code=status_code)


@app.post("/api/reset")
def reset() -> JSONResponse:
    """Stop any running simulation, rebuild clean baselines, clear incidents, and reset state."""
    global _last_action_message
    recovery.STOP_SIMULATION_EVENT.set()

    # Wait briefly if a simulation thread is winding down
    if _sim_thread is not None and _sim_thread.is_alive():
        _sim_thread.join(timeout=2.0)

    summary = simulator.reset_sandbox(
        workspace_dir=WORKSPACE_DIR,
        vault_dir=VAULT_DIR,
        db_path=DB_PATH,
    )
    _reset_detector_velocity()
    detector.reset_threat_state()
    _last_action_message = (
        f"Sandbox reset: {summary['baselines_restored']} baseline file(s) restored, "
        "incidents cleared, status PROTECTED."
    )
    return JSONResponse({"ok": True, "message": _last_action_message, "summary": summary})


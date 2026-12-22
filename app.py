"""Lightweight local dashboard/API for Link Inspector.

Live packet discovery is intentionally not implemented yet. Use PNI_DEMO_MODE=1
for clearly marked UI development fixtures; production defaults to empty/unknown.
"""
from __future__ import annotations

import csv
import hmac
import io
import json
import os
import secrets
import sqlite3
import time
import tempfile
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, render_template, request, session

ROOT = Path(__file__).resolve().parent
INSTANCE_DIR = Path(os.environ.get("PNI_INSTANCE_DIR", ROOT / "instance"))
DB_PATH = Path(os.environ.get("PNI_DB_PATH", INSTANCE_DIR / "pni.sqlite3"))
BIND_ADDRESS = os.environ.get("PNI_BIND", "127.0.0.1")
PORT = int(os.environ.get("PNI_PORT", "8080"))
DEMO_MODE = os.environ.get("PNI_DEMO_MODE", "0") == "1"
CAPTURE_HEARTBEAT_MAX_AGE_SECONDS = 15
LIVE_STATE_PATH = Path(os.environ.get("PNI_LIVE_STATE_PATH", "/var/lib/pi-network-inspector/live/state.json"))
RESET_PATH = Path(os.environ.get("PNI_RESET_PATH", "/var/lib/pi-network-inspector/live/reset.request"))
WRITE_PASSWORD = os.environ.get("PNI_PASSWORD", "")
STARTED_MONOTONIC = time.monotonic()

if BIND_ADDRESS in {"0.0.0.0", "::", ""}:
    raise RuntimeError("Refusing wildcard bind. Bind only to loopback or the dedicated management IP.")

app = Flask(__name__, instance_path=str(INSTANCE_DIR))
app.config.update(
    SECRET_KEY=os.environ.get("PNI_SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("PNI_HTTPS", "0") == "1",
    MAX_CONTENT_LENGTH=64 * 1024,
)
INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH.parent.mkdir(parents=True, exist_ok=True)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@contextmanager
def db_connect():
    connection = sqlite3.connect(DB_PATH, timeout=5)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def init_db() -> None:
    with db_connect() as db:
        db.execute("PRAGMA journal_mode = WAL")
        db.execute(
            """CREATE TABLE IF NOT EXISTS records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                schema_version INTEGER NOT NULL,
                session_id TEXT NOT NULL,
                saved_at_utc TEXT NOT NULL,
                rack TEXT NOT NULL DEFAULT '',
                patch_panel TEXT NOT NULL DEFAULT '',
                patch_port TEXT NOT NULL DEFAULT '',
                room_socket TEXT NOT NULL DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                evidence_json TEXT NOT NULL
            )"""
        )
    try:
        DB_PATH.chmod(0o600)
    except OSError:
        pass


init_db()

LIVE_STATE: dict[str, Any] = {
    "session_id": str(uuid.uuid4()),
    "started_at_utc": utc_now(),
    "last_updated_utc": None,
    "bridge_state": "down",
    "capture": {"ready": False, "interfaces": {"switch0": None, "edge0": None}, "last_packet_utc": None},
    "switch": {"name": None, "vendor": None, "model": None, "chassis_id": None,
               "port_id": None, "port_description": None, "management_ip": None,
               "vlan": None, "protocol": None, "confidence": "unknown", "evidence": []},
    "links": {
        "switch_side": {"interface": "switch0", "carrier": "unknown", "speed_mbps": None,
                         "duplex": None, "rx_bytes": None, "tx_bytes": None, "rx_errors": None, "tx_errors": None},
        "edge_side": {"interface": "edge0", "carrier": "unknown", "speed_mbps": None,
                       "duplex": None, "rx_bytes": None, "tx_bytes": None, "rx_errors": None, "tx_errors": None},
    },
    "endpoints": [],
    "warnings": ["Capture service has not published live state."],
}

DEMO_STATE: dict[str, Any] = {
    "session_id": "DEMO-SESSION-001",
    "started_at_utc": "2026-01-15T10:00:00Z",
    "last_updated_utc": "2026-01-15T10:00:12Z",
    "switch": {"name": "LAB-SWITCH-DEMO", "vendor": "Example vendor (fixture)", "model": "Demo 24-port switch",
               "chassis_id": "02:00:00:00:00:01", "port_id": "Port 7", "port_description": "Lab endpoint",
               "management_ip": "192.0.2.1", "vlan": None, "protocol": "LLDP", "confidence": "demo",
               "evidence": [{"source": "synthetic fixture", "field": "switch.name", "observed_at_utc": "2026-01-15T10:00:12Z"}]},
    "links": {
        "switch_side": {"interface": "switch0", "carrier": "up", "speed_mbps": 1000, "duplex": "full",
                         "rx_bytes": 1824000, "tx_bytes": 961000, "rx_errors": 0, "tx_errors": 0},
        "edge_side": {"interface": "edge0", "carrier": "up", "speed_mbps": 1000, "duplex": "full",
                       "rx_bytes": 1422000, "tx_bytes": 1861000, "rx_errors": 0, "tx_errors": 0},
    },
    "endpoints": [{"mac": "02:00:00:00:00:10", "ipv4": ["192.0.2.10"], "ipv6": [],
                    "hostnames": ["demo-workstation.example.invalid"], "vendor_hint": "Demo fixture (not a lookup)",
                    "device_type_hint": None, "first_seen_utc": "2026-01-15T10:00:02Z",
                    "last_seen_utc": "2026-01-15T10:00:12Z", "confidence": "demo",
                    "evidence": [{"source": "synthetic fixture", "protocol": "DHCP", "field": "hostname"}]}],
    "warnings": ["DEMO DATA — synthetic example only; not live network observations."],
}


def current_state() -> dict[str, Any]:
    if DEMO_MODE:
        return json.loads(json.dumps(DEMO_STATE))
    try:
        if LIVE_STATE_PATH.stat().st_size > 1_000_000:
            raise ValueError("capture state exceeds size limit")
        with LIVE_STATE_PATH.open("r", encoding="utf-8") as handle:
            state = json.load(handle)
        if not isinstance(state, dict) or not isinstance(state.get("endpoints"), list) or not isinstance(state.get("switch"), dict):
            raise ValueError("capture state has invalid structure")
        capture = state.get("capture")
        if isinstance(capture, dict) and capture.get("ready"):
            heartbeat = capture.get("last_heartbeat_utc")
            try:
                heartbeat_at = datetime.fromisoformat(heartbeat.replace("Z", "+00:00"))
                age = (datetime.now(timezone.utc) - heartbeat_at).total_seconds()
                if heartbeat_at.tzinfo is None or age < -5 or age > CAPTURE_HEARTBEAT_MAX_AGE_SECONDS:
                    raise ValueError("stale heartbeat")
            except (AttributeError, TypeError, ValueError):
                capture["ready"] = False
                warnings = state.setdefault("warnings", [])
                if not isinstance(warnings, list):
                    warnings = state["warnings"] = []
                warnings.append("Capture heartbeat is missing or stale; discovery is marked unavailable.")
        return state
    except (OSError, ValueError, json.JSONDecodeError):
        return json.loads(json.dumps(LIVE_STATE))


def write_reset_request(request_id: str) -> None:
    RESET_PATH.parent.mkdir(parents=True, exist_ok=True)
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="ascii", dir=RESET_PATH.parent,
                                         prefix=f".{RESET_PATH.name}.", suffix=".tmp", delete=False) as handle:
            temp_name = handle.name
            handle.write(request_id)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_name, 0o640)
        os.replace(temp_name, RESET_PATH)
    finally:
        if temp_name and os.path.exists(temp_name):
            os.unlink(temp_name)


def csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def check_write_access():
    if not WRITE_PASSWORD:
        return jsonify(error="Writes are disabled: set PNI_PASSWORD in the local service environment."), 503
    if not session.get("authenticated"):
        return jsonify(error="Log in before saving or changing records."), 401
    provided = request.headers.get("X-CSRF-Token", "")
    expected = session.get("csrf_token", "")
    if not provided or not expected or not hmac.compare_digest(provided, expected):
        return jsonify(error="Invalid or missing CSRF token."), 403
    return None


def bounded_text(payload: dict[str, Any], key: str, limit: int, required: bool = False) -> str:
    value = payload.get(key, "")
    if not isinstance(value, str):
        raise ValueError(f"{key} must be text")
    value = value.strip()
    if len(value) > limit:
        raise ValueError(f"{key} exceeds {limit} characters")
    if required and not value:
        raise ValueError(f"{key} is required")
    return value


def record_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    result = dict(row)
    result["evidence"] = json.loads(result.pop("evidence_json"))
    return result


@app.after_request
def add_security_headers(response: Response) -> Response:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/")
def index():
    return render_template("index.html", demo_mode=DEMO_MODE)


@app.get("/api/session")
def api_session():
    return jsonify(authenticated=bool(session.get("authenticated")), csrf_token=csrf_token(),
                   writes_configured=bool(WRITE_PASSWORD), demo_mode=DEMO_MODE)


@app.post("/api/login")
def api_login():
    provided_csrf = request.headers.get("X-CSRF-Token", "")
    expected_csrf = session.get("csrf_token", "")
    if not provided_csrf or not expected_csrf or not hmac.compare_digest(provided_csrf, expected_csrf):
        return jsonify(error="Invalid or missing CSRF token."), 403
    if not WRITE_PASSWORD:
        return jsonify(error="Writes are disabled until PNI_PASSWORD is configured."), 503
    payload = request.get_json(silent=True) or {}
    password = payload.get("password", "")
    if not isinstance(password, str) or not hmac.compare_digest(password, WRITE_PASSWORD):
        return jsonify(error="Invalid password."), 401
    session.clear()
    session["authenticated"] = True
    session["csrf_token"] = secrets.token_urlsafe(32)
    return jsonify(authenticated=True, csrf_token=session["csrf_token"])


@app.post("/api/logout")
def api_logout():
    error = check_write_access()
    if error:
        return error
    session.clear()
    return jsonify(authenticated=False)


@app.get("/api/status")
def api_status():
    state = current_state()
    uptime = int(time.monotonic() - STARTED_MONOTONIC)
    temperature = None
    thermal_path = Path("/sys/class/thermal/thermal_zone0/temp")
    if thermal_path.exists():
        try:
            temperature = round(int(thermal_path.read_text().strip()) / 1000, 1)
        except (OSError, ValueError):
            pass
    return jsonify({"bridge_state": state.get("bridge_state", "unknown") if not DEMO_MODE else "up (demo)",
                    "links": state["links"], "uptime_seconds": uptime,
                    "temperature_c": temperature, "errors": [], "demo_mode": DEMO_MODE,
                    "discovery_connected": bool(state.get("capture", {}).get("ready"))})


@app.get("/api/discovery")
def api_discovery():
    return jsonify(current_state())


@app.post("/api/session/reset")
def api_reset_session():
    error = check_write_access()
    if error:
        return error
    request_id = str(uuid.uuid4())
    try:
        write_reset_request(request_id)
    except OSError:
        return jsonify(error="Could not request a discovery-session reset."), 503
    return jsonify(reset_requested=True, request_id=request_id), 202


@app.get("/api/records")
def api_records():
    with db_connect() as db:
        rows = db.execute("SELECT * FROM records ORDER BY saved_at_utc DESC, id DESC LIMIT 500").fetchall()
    return jsonify([record_to_dict(row) for row in rows])


@app.post("/api/records")
def api_save_record():
    error = check_write_access()
    if error:
        return error
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify(error="Expected a JSON object."), 400
    try:
        fields = {key: bounded_text(payload, key, limit) for key, limit in {
            "rack": 80, "patch_panel": 80, "patch_port": 80, "room_socket": 120, "notes": 2000
        }.items()}
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    state = current_state()
    with db_connect() as db:
        cursor = db.execute(
            "INSERT INTO records (schema_version, session_id, saved_at_utc, rack, patch_panel, patch_port, room_socket, notes, evidence_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (1, state["session_id"], utc_now(), fields["rack"], fields["patch_panel"], fields["patch_port"],
             fields["room_socket"], fields["notes"], json.dumps(state, ensure_ascii=False, separators=(",", ":")))
        )
        row = db.execute("SELECT * FROM records WHERE id = ?", (cursor.lastrowid,)).fetchone()
    return jsonify(record_to_dict(row)), 201


@app.patch("/api/records/<int:record_id>")
def api_update_record(record_id: int):
    error = check_write_access()
    if error:
        return error
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify(error="Expected a JSON object."), 400
    allowed = {"rack": 80, "patch_panel": 80, "patch_port": 80, "room_socket": 120, "notes": 2000}
    try:
        fields = {key: bounded_text(payload, key, limit) for key, limit in allowed.items() if key in payload}
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    if not fields:
        return jsonify(error="No editable documentation fields supplied."), 400
    assignments = ", ".join(f"{key} = ?" for key in fields)
    with db_connect() as db:
        cursor = db.execute(f"UPDATE records SET {assignments} WHERE id = ?", (*fields.values(), record_id))
        if cursor.rowcount == 0:
            return jsonify(error="Record not found."), 404
        row = db.execute("SELECT * FROM records WHERE id = ?", (record_id,)).fetchone()
    return jsonify(record_to_dict(row))


def csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


@app.get("/api/export.csv")
def export_csv():
    with db_connect() as db:
        rows = db.execute("SELECT * FROM records ORDER BY saved_at_utc DESC, id DESC").fetchall()
    output = io.StringIO(newline="")
    columns = ["id", "saved_at_utc", "session_id", "rack", "patch_panel", "patch_port", "room_socket", "notes",
               "switch_name", "switch_model", "switch_port", "switch_management_ip", "endpoint_count", "evidence_json"]
    writer = csv.DictWriter(output, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        data = record_to_dict(row)
        evidence = data.pop("evidence")
        switch = evidence.get("switch", {})
        data.update({"switch_name": switch.get("name"), "switch_model": switch.get("model"),
                     "switch_port": switch.get("port_id") or switch.get("port_description"),
                     "switch_management_ip": switch.get("management_ip"),
                     "endpoint_count": len(evidence.get("endpoints", [])),
                     "evidence_json": json.dumps(evidence, ensure_ascii=False, separators=(",", ":"))})
        writer.writerow({key: csv_safe(data.get(key)) for key in columns})
    return Response("\ufeff" + output.getvalue(), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": "attachment; filename=link-inspector-records.csv"})


@app.get("/api/export.json")
def export_json():
    with db_connect() as db:
        rows = db.execute("SELECT * FROM records ORDER BY saved_at_utc DESC, id DESC").fetchall()
    document = {"schema_version": 1, "exported_at_utc": utc_now(), "records": [record_to_dict(row) for row in rows]}
    return Response(json.dumps(document, ensure_ascii=False, indent=2), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=link-inspector-records.json"})


@app.errorhandler(413)
def too_large(_error):
    return jsonify(error="Request body exceeds the configured size limit."), 413


if __name__ == "__main__":
    app.run(host=BIND_ADDRESS, port=PORT, debug=False)

"""SQLite database layer.

Tables match the entities in the project documentation:
    users           -> User
    traffic_events  -> TrafficEvent
    predictions     -> Prediction
    alerts          -> Alert
    models          -> Model (metadata of trained models)

Only the Python standard library (sqlite3) is used, and every query uses
parameterized placeholders (?) so user input can never change the SQL.
"""

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
from datetime import datetime, timezone

import config

# One lock protects writes because the simulator/capture threads and the
# Flask request threads can store events at the same time.
_write_lock = threading.Lock()


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_connection(db_path=None):
    """Open a SQLite connection that returns rows as dictionaries."""
    path = db_path or config.DB_PATH
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# --------------------------------------------------------------------------
# Password hashing (PBKDF2 from the standard library; never store plain text)
# --------------------------------------------------------------------------
def hash_password(password):
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000
    ).hex()
    return f"pbkdf2_sha256${salt}${digest}"


def verify_password(stored_hash, password):
    try:
        _algo, salt, expected = stored_hash.split("$", 2)
    except (ValueError, AttributeError):
        return False
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000
    ).hex()
    return hmac.compare_digest(digest, expected)


# --------------------------------------------------------------------------
# Schema creation + demo user seeding
# --------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS traffic_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    destination_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL,
    dst_port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    packet_count INTEGER NOT NULL DEFAULT 0,
    byte_count INTEGER NOT NULL DEFAULT 0,
    duration REAL NOT NULL DEFAULT 0,
    features_json TEXT
);

CREATE TABLE IF NOT EXISTS predictions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL REFERENCES traffic_events(id),
    model_name TEXT,
    predicted_class TEXT NOT NULL,
    confidence REAL NOT NULL,
    probability_malicious REAL NOT NULL,
    severity TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL REFERENCES traffic_events(id),
    prediction_id INTEGER NOT NULL REFERENCES predictions(id),
    status TEXT NOT NULL DEFAULT 'New',
    acknowledged_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS models (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    model_name TEXT NOT NULL,
    version TEXT,
    dataset TEXT,
    trained_at TEXT,
    metrics_json TEXT,
    created_at TEXT NOT NULL
);
"""


def init_db(db_path=None):
    """Create tables (if needed) and seed the demo admin account."""
    with _write_lock:
        conn = get_connection(db_path)
        try:
            conn.executescript(SCHEMA)
            row = conn.execute(
                "SELECT id FROM users WHERE username = ?", (config.DEMO_USERNAME,)
            ).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role, created_at)"
                    " VALUES (?, ?, ?, ?)",
                    (
                        config.DEMO_USERNAME,
                        hash_password(config.DEMO_PASSWORD),
                        config.DEMO_ROLE,
                        _now(),
                    ),
                )
            conn.commit()
        finally:
            conn.close()


def get_user(username, db_path=None):
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def record_model(metadata, db_path=None):
    """Store a trained model's metadata in the models table."""
    with _write_lock:
        conn = get_connection(db_path)
        try:
            conn.execute(
                "INSERT INTO models (model_name, version, dataset, trained_at,"
                " metrics_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    metadata.get("model_name", "Random Forest"),
                    metadata.get("version"),
                    metadata.get("dataset"),
                    metadata.get("trained_at"),
                    json.dumps(metadata.get("metrics") or {}),
                    _now(),
                ),
            )
            conn.commit()
        finally:
            conn.close()


# --------------------------------------------------------------------------
# Storing events / predictions / alerts
# --------------------------------------------------------------------------
def store_event(event, prediction, db_path=None):
    """Store one traffic event + its prediction.

    An alert row is created automatically when the predicted class is not
    "Normal". Returns (event_id, alert_id_or_None).
    """
    timestamp = event.get("timestamp") or _now()
    with _write_lock:
        conn = get_connection(db_path)
        try:
            cur = conn.execute(
                "INSERT INTO traffic_events (timestamp, source_ip,"
                " destination_ip, src_port, dst_port, protocol, packet_count,"
                " byte_count, duration, features_json)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    timestamp,
                    event.get("source_ip", "0.0.0.0"),
                    event.get("destination_ip", "0.0.0.0"),
                    int(event.get("src_port", 0) or 0),
                    int(event.get("dst_port", 0) or 0),
                    str(event.get("protocol", "TCP")),
                    int(event.get("packet_count", 0) or 0),
                    int(event.get("byte_count", 0) or 0),
                    float(event.get("duration", 0) or 0),
                    json.dumps(event.get("features") or {}),
                ),
            )
            event_id = cur.lastrowid

            cur = conn.execute(
                "INSERT INTO predictions (event_id, model_name,"
                " predicted_class, confidence, probability_malicious,"
                " severity, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    event_id,
                    prediction.get("model_name"),
                    prediction["predicted_class"],
                    float(prediction["confidence"]),
                    float(prediction["probability_malicious"]),
                    prediction["severity"],
                    timestamp,
                ),
            )
            prediction_id = cur.lastrowid

            alert_id = None
            if prediction["predicted_class"] != "Normal":
                cur = conn.execute(
                    "INSERT INTO alerts (event_id, prediction_id, status,"
                    " created_at, updated_at) VALUES (?, ?, 'New', ?, ?)",
                    (event_id, prediction_id, timestamp, timestamp),
                )
                alert_id = cur.lastrowid

            conn.commit()
            return event_id, alert_id
        finally:
            conn.close()


# --------------------------------------------------------------------------
# Reading data for the API
# --------------------------------------------------------------------------
_ALERT_SELECT = """
SELECT a.id AS id, a.event_id AS event_id, e.timestamp AS timestamp,
       e.source_ip AS source_ip, e.destination_ip AS destination_ip,
       e.src_port AS src_port, e.dst_port AS dst_port,
       e.protocol AS protocol, p.predicted_class AS predicted_class,
       p.confidence AS confidence, p.severity AS severity,
       a.status AS status
FROM alerts a
JOIN traffic_events e ON e.id = a.event_id
JOIN predictions p ON p.id = a.prediction_id
"""


def list_alerts(limit=50, status=None, db_path=None):
    conn = get_connection(db_path)
    try:
        if status:
            rows = conn.execute(
                _ALERT_SELECT + " WHERE a.status = ? ORDER BY a.id DESC LIMIT ?",
                (status, int(limit)),
            ).fetchall()
        else:
            rows = conn.execute(
                _ALERT_SELECT + " ORDER BY a.id DESC LIMIT ?", (int(limit),)
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_alert(alert_id, db_path=None):
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            _ALERT_SELECT + " WHERE a.id = ?", (int(alert_id),)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


VALID_ALERT_STATUSES = ("New", "Acknowledged", "Resolved")


def update_alert_status(alert_id, status, db_path=None):
    """Update an alert's status. Returns the updated alert or None."""
    if status not in VALID_ALERT_STATUSES:
        raise ValueError(
            "Status must be one of: " + ", ".join(VALID_ALERT_STATUSES)
        )
    with _write_lock:
        conn = get_connection(db_path)
        try:
            cur = conn.execute(
                "UPDATE alerts SET status = ?, updated_at = ? WHERE id = ?",
                (status, _now(), int(alert_id)),
            )
            conn.commit()
            if cur.rowcount == 0:
                return None
        finally:
            conn.close()
    return get_alert(alert_id, db_path=db_path)


def list_history(limit=100, db_path=None):
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            """
            SELECT e.id AS id, e.timestamp AS timestamp,
                   e.source_ip AS source_ip,
                   e.destination_ip AS destination_ip,
                   e.src_port AS src_port, e.dst_port AS dst_port,
                   e.protocol AS protocol,
                   e.packet_count AS packet_count,
                   e.byte_count AS byte_count,
                   p.predicted_class AS predicted_class,
                   p.confidence AS confidence, p.severity AS severity
            FROM traffic_events e
            JOIN predictions p ON p.event_id = e.id
            ORDER BY e.id DESC LIMIT ?
            """,
            (int(limit),),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def count_events(db_path=None):
    conn = get_connection(db_path)
    try:
        return conn.execute("SELECT COUNT(*) FROM traffic_events").fetchone()[0]
    finally:
        conn.close()


def statistics(db_path=None):
    """Aggregate numbers shown as cards/charts on the dashboard."""
    conn = get_connection(db_path)
    try:
        total_events = conn.execute(
            "SELECT COUNT(*) FROM traffic_events"
        ).fetchone()[0]
        total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]

        class_counts = {"Normal": 0, "Suspicious": 0, "Malicious": 0}
        for row in conn.execute(
            "SELECT predicted_class, COUNT(*) AS n FROM predictions"
            " GROUP BY predicted_class"
        ):
            if row["predicted_class"] in class_counts:
                class_counts[row["predicted_class"]] = row["n"]

        by_severity = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
        for row in conn.execute(
            "SELECT p.severity AS severity, COUNT(*) AS n FROM alerts a"
            " JOIN predictions p ON p.id = a.prediction_id"
            " GROUP BY p.severity"
        ):
            if row["severity"] in by_severity:
                by_severity[row["severity"]] = row["n"]

        by_status = {"New": 0, "Acknowledged": 0, "Resolved": 0}
        for row in conn.execute(
            "SELECT status, COUNT(*) AS n FROM alerts GROUP BY status"
        ):
            if row["status"] in by_status:
                by_status[row["status"]] = row["n"]

        return {
            "total_events": total_events,
            "total_alerts": total_alerts,
            "normal_count": class_counts["Normal"],
            "suspicious_count": class_counts["Suspicious"],
            "malicious_count": class_counts["Malicious"],
            "alerts_by_severity": by_severity,
            "alerts_by_status": by_status,
        }
    finally:
        conn.close()

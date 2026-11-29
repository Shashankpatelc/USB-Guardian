"""SQLite database initialization and connection management."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from usb_guardian.utils.helpers import utc_now_iso

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS devices (
    fingerprint TEXT PRIMARY KEY,
    vendor_id TEXT NOT NULL,
    product_id TEXT NOT NULL,
    manufacturer TEXT NOT NULL DEFAULT '',
    product TEXT NOT NULL DEFAULT '',
    serial TEXT NOT NULL DEFAULT '',
    interface_classes TEXT NOT NULL DEFAULT '[]',
    device_node TEXT NOT NULL DEFAULT '',
    bus_port TEXT NOT NULL DEFAULT '',
    mount_point TEXT NOT NULL DEFAULT '',
    capacity_bytes INTEGER,
    platform TEXT NOT NULL DEFAULT 'linux',
    source TEXT NOT NULL DEFAULT 'hardware',
    identity_confidence TEXT NOT NULL DEFAULT 'high',
    has_complete_identity INTEGER NOT NULL DEFAULT 1,
    risk_level TEXT NOT NULL DEFAULT 'low',
    risk_score INTEGER NOT NULL DEFAULT 0,
    risk_reasons TEXT NOT NULL DEFAULT '[]',
    connection_state TEXT NOT NULL DEFAULT 'connected',
    enforcement_mode TEXT NOT NULL DEFAULT 'policy_only_unprivileged',
    enforced_at_os_level INTEGER NOT NULL DEFAULT 0,
    scan_status TEXT NOT NULL DEFAULT 'not_scanned',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS trusted_devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL DEFAULT '',
    authorized_by TEXT NOT NULL DEFAULT 'admin',
    authorization_type TEXT NOT NULL DEFAULT 'permanent',
    created_at TEXT NOT NULL,
    expires_at TEXT,
    notes TEXT NOT NULL DEFAULT '',
    active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS blocked_devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL UNIQUE,
    reason TEXT NOT NULL,
    blocked_by TEXT NOT NULL DEFAULT 'system',
    severity TEXT NOT NULL DEFAULT 'high',
    created_at TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS device_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,
    event_type TEXT NOT NULL,
    platform TEXT NOT NULL DEFAULT 'linux',
    device_node TEXT NOT NULL DEFAULT '',
    decision_action TEXT NOT NULL DEFAULT '',
    enforcement_mode TEXT NOT NULL DEFAULT '',
    enforced_at_os_level INTEGER NOT NULL DEFAULT 0,
    latency_ms REAL NOT NULL DEFAULT 0.0,
    details TEXT NOT NULL DEFAULT '',
    timestamp TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_device_events_fp ON device_events(fingerprint);
CREATE INDEX IF NOT EXISTS idx_device_events_ts ON device_events(timestamp DESC);

CREATE TABLE IF NOT EXISTS security_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL DEFAULT '',
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL,
    acknowledged_by TEXT,
    resolved_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_security_alerts_status ON security_alerts(status);
CREATE INDEX IF NOT EXISTS idx_security_alerts_created ON security_alerts(created_at DESC);

CREATE TABLE IF NOT EXISTS scan_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,
    target_path TEXT NOT NULL,
    scanner_engine TEXT NOT NULL,
    status TEXT NOT NULL,
    files_scanned INTEGER NOT NULL DEFAULT 0,
    infected_count INTEGER NOT NULL DEFAULT 0,
    suspicious_count INTEGER NOT NULL DEFAULT 0,
    threats_json TEXT NOT NULL DEFAULT '[]',
    duration_ms REAL NOT NULL DEFAULT 0.0,
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scan_results_fp ON scan_results(fingerprint);

CREATE TABLE IF NOT EXISTS policies (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    value_type TEXT NOT NULL DEFAULT 'bool',
    description TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_fingerprint TEXT NOT NULL DEFAULT '',
    details TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '',
    timestamp TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(timestamp DESC);

CREATE TABLE IF NOT EXISTS quarantined_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,
    scan_id INTEGER,
    original_path TEXT NOT NULL,
    quarantine_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    threat_name TEXT NOT NULL,
    file_size INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'quarantined',
    quarantined_at TEXT NOT NULL,
    restored_at TEXT
);
"""

DEFAULT_POLICIES = [
    (
        "default_deny",
        "true",
        "bool",
        "Block all unknown USB storage devices until explicitly authorized (Zero-Trust mode).",
    ),
    (
        "block_missing_serial",
        "true",
        "bool",
        "Prevent permanent trust and raise risk when a USB storage device lacks a valid serial number.",
    ),
    (
        "block_composite_hid_storage",
        "true",
        "bool",
        "Automatically block USB composite devices exposing both Mass Storage (08h) and HID (03h) interfaces (BadUSB protection).",
    ),
    (
        "require_full_identity_for_permanent_trust",
        "true",
        "bool",
        "Require valid Vendor ID, Product ID, and non-generic Serial Number for permanent trust.",
    ),
    (
        "allow_temporary_authorization",
        "true",
        "bool",
        "Permit administrators to grant time-bounded temporary access to verified devices.",
    ),
    (
        "default_temporary_duration_minutes",
        "60",
        "int",
        "Default expiration window (in minutes) for temporary USB device authorizations.",
    ),
    (
        "auto_scan_authorized_storage",
        "true",
        "bool",
        "Automatically run malware and threat scanning when an authorized USB volume is mounted.",
    ),
    (
        "auto_quarantine_detected_threats",
        "true",
        "bool",
        "Automatically isolate infected or high-risk autorun files into quarantine and restrict the device.",
    ),
    (
        "restrict_trusted_device_on_malware",
        "true",
        "bool",
        "Downgrade a trusted device to restricted status and block further file access if malware is discovered.",
    ),
    (
        "allowed_usb_classes",
        "03,08,09",
        "list",
        "Permitted USB interface class codes (03=HID essential input, 08=Authorized Mass Storage, 09=Hub).",
    ),
    (
        "fail_safe_lockdown",
        "true",
        "bool",
        "Deny access safely if trust verification or policy evaluation encounters an internal error.",
    ),
]


class DatabaseManager:
    """Thread-safe SQLite database connection and schema manager."""

    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.initialize()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        """Yield a transactional SQLite connection."""
        with self._lock:
            conn = self._connect()
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def initialize(self) -> None:
        """Create schema tables and seed default Zero-Trust policies if missing."""
        now = utc_now_iso()
        with self.connection() as conn:
            conn.executescript(SCHEMA_SQL)
            for key, value, value_type, description in DEFAULT_POLICIES:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO policies (key, value, value_type, description, updated_by, updated_at)
                    VALUES (?, ?, ?, ?, 'system', ?)
                    """,
                    (key, value, value_type, description, now),
                )

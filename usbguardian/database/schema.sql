-- USB Guardian schema (SQLite).
-- All timestamps are ISO-8601 UTC with a trailing Z, produced by core.util.isoformat_z.
-- JSON columns hold compact JSON text; they are never trusted without validation.

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Administrators of the dashboard. Password hashes are PBKDF2-SHA256 with a
-- per-user salt (see security/passwords.py). No default account is created.
CREATE TABLE IF NOT EXISTS admins (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    username            TEXT NOT NULL UNIQUE,
    password_hash       TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    last_login_at       TEXT,
    must_change_password INTEGER NOT NULL DEFAULT 1,
    failed_attempts     INTEGER NOT NULL DEFAULT 0,
    locked_until        TEXT
);

-- Last-known state of every USB device ever seen, keyed by fingerprint.
CREATE TABLE IF NOT EXISTS devices (
    fingerprint       TEXT PRIMARY KEY,
    vendor_id         TEXT NOT NULL,
    product_id        TEXT NOT NULL,
    serial            TEXT,
    manufacturer      TEXT,
    product           TEXT,
    bcd_device        TEXT,
    interface_classes TEXT NOT NULL DEFAULT '[]',
    interfaces        TEXT NOT NULL DEFAULT '[]',
    device_class      TEXT NOT NULL DEFAULT 'other',
    port_path         TEXT,
    sysfs_path        TEXT,
    identity_complete INTEGER NOT NULL DEFAULT 0,
    serial_quality    TEXT NOT NULL DEFAULT 'missing',
    risk_score        INTEGER NOT NULL DEFAULT 0,
    risk_level        TEXT NOT NULL DEFAULT 'low',
    first_seen        TEXT NOT NULL,
    last_seen         TEXT NOT NULL,
    connected         INTEGER NOT NULL DEFAULT 0,
    last_mount_point  TEXT,
    block_device      TEXT,
    simulated         INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_devices_connected ON devices(connected);
CREATE INDEX IF NOT EXISTS idx_devices_last_seen ON devices(last_seen);

-- Trust / blocklist records. One row per fingerprint; the state decides meaning.
CREATE TABLE IF NOT EXISTS trust (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint       TEXT NOT NULL UNIQUE,
    vendor_id         TEXT NOT NULL,
    product_id        TEXT NOT NULL,
    serial            TEXT,
    state             TEXT NOT NULL CHECK (state IN ('untrusted','temporary','trusted','blocked','pending')),
    granted_by        TEXT NOT NULL,
    granted_at        TEXT NOT NULL,
    expires_at        TEXT,
    revoked_at        TEXT,
    label             TEXT,
    notes             TEXT,
    identity_complete INTEGER NOT NULL DEFAULT 0,
    last_device_name  TEXT
);
CREATE INDEX IF NOT EXISTS idx_trust_state ON trust(state);

CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL,
    type       TEXT NOT NULL,
    severity   TEXT NOT NULL DEFAULT 'info',
    fingerprint TEXT,
    device_name TEXT,
    message    TEXT NOT NULL,
    actor      TEXT,
    metadata   TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(type);
CREATE INDEX IF NOT EXISTS idx_events_fingerprint ON events(fingerprint);

CREATE TABLE IF NOT EXISTS alerts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    severity        TEXT NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
    kind            TEXT NOT NULL,
    title           TEXT NOT NULL,
    message         TEXT NOT NULL,
    fingerprint     TEXT,
    device_name     TEXT,
    status          TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','acknowledged','resolved')),
    created_at      TEXT NOT NULL,
    acknowledged_at TEXT,
    acknowledged_by TEXT,
    resolved_at     TEXT,
    resolved_by     TEXT,
    resolution_note TEXT,
    metadata        TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);

CREATE TABLE IF NOT EXISTS scans (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint     TEXT NOT NULL,
    engine          TEXT NOT NULL,
    status          TEXT NOT NULL,
    started_at      TEXT NOT NULL,
    finished_at     TEXT,
    files_scanned   INTEGER NOT NULL DEFAULT 0,
    threats_found   INTEGER NOT NULL DEFAULT 0,
    mount_point     TEXT,
    error           TEXT,
    details         TEXT NOT NULL DEFAULT '[]',
    triggered_by    TEXT NOT NULL DEFAULT 'monitor',
    duration_seconds REAL
);
CREATE INDEX IF NOT EXISTS idx_scans_fingerprint ON scans(fingerprint, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_started ON scans(started_at DESC);

CREATE TABLE IF NOT EXISTS quarantine (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint   TEXT NOT NULL,
    original_path TEXT NOT NULL,
    stored_name   TEXT NOT NULL UNIQUE,
    sha256        TEXT NOT NULL,
    size          INTEGER NOT NULL,
    detection     TEXT,
    engine        TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'quarantined' CHECK (status IN ('quarantined','restored','deleted','missing')),
    quarantined_at TEXT NOT NULL,
    restored_to   TEXT,
    deleted_at    TEXT
);
CREATE INDEX IF NOT EXISTS idx_quarantine_status ON quarantine(status);
CREATE INDEX IF NOT EXISTS idx_quarantine_sha ON quarantine(sha256);

-- Validated policy overrides set from the dashboard.
CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT
);

-- Append-only audit trail of every state-changing action.
CREATE TABLE IF NOT EXISTS audit_log (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      TEXT NOT NULL,
    actor   TEXT NOT NULL,
    action  TEXT NOT NULL,
    target  TEXT,
    outcome TEXT NOT NULL DEFAULT 'success',
    detail  TEXT NOT NULL DEFAULT '{}',
    source_ip TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action);

INSERT OR IGNORE INTO schema_meta(key, value) VALUES ('schema_version', '1');

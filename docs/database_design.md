# Database Design

USB Guardian uses SQLite in Write-Ahead Logging (`WAL`) mode with foreign-key enforcement (`usb_guardian/database/database.py`).

A core invariant of the schema is that **hardware identity (`devices`), authorization posture (`trusted_devices` / `blocked_devices`), and filesystem safety (`scan_results` / `quarantined_files`) are stored in separate tables**.

## Schema Overview (9 Tables)

### 1. `devices`
Stores normalized USB hardware attributes and current runtime telemetry.
- `fingerprint` (`TEXT PRIMARY KEY`) — 64-char SHA-256 digest
- `vendor_id`, `product_id`, `manufacturer`, `product`, `serial`
- `interface_classes` (`TEXT` JSON array, e.g., `["08"]` or `["03", "08"]`)
- `device_node`, `bus_port`, `mount_point`, `capacity_bytes`
- `platform` (`linux` | `windows`), `source` (`hardware` | `simulated`)
- `identity_confidence` (`high` | `partial` | `low`), `has_complete_identity` (`0` | `1`)
- `risk_level`, `risk_score`, `risk_reasons` (JSON)
- `connection_state`, `enforcement_mode`, `enforced_at_os_level`, `scan_status`
- `first_seen`, `last_seen`

### 2. `trusted_devices`
Explicitly approved USB devices.
- `id` (`INTEGER PRIMARY KEY AUTOINCREMENT`)
- `fingerprint` (`TEXT UNIQUE`)
- `label`, `authorized_by`, `authorization_type` (`permanent` | `temporary` | `restricted`)
- `created_at`, `expires_at`, `notes`, `active`

### 3. `blocked_devices`
Explicitly denied USB devices.
- `id`, `fingerprint` (`TEXT UNIQUE`), `reason`, `blocked_by`, `severity`, `created_at`, `active`

### 4. `device_events`
Chronological connection, disconnection, decision, enforcement, and scan telemetry (including `latency_ms`).

### 5. `security_alerts`
Incident records (`alert_type`, `severity`, `title`, `description`, `status` in `open`/`acknowledged`/`resolved`, `acknowledged_by`, `resolved_at`).

### 6. `scan_results`
Per-volume malware scan records (`target_path`, `scanner_engine`, `status`, `files_scanned`, `infected_count`, `suspicious_count`, `threats_json`, `duration_ms`).

### 7. `policies`
Runtime Zero-Trust configuration keys (`default_deny`, `block_missing_serial`, `block_composite_hid_storage`, `require_full_identity_for_permanent_trust`, `allowed_usb_classes`, etc.).

### 8. `audit_logs`
Administrative audit trail (`actor`, `action`, `target_fingerprint`, `details`, `ip_address`, `timestamp`).

### 9. `quarantined_files`
Isolated file metadata (`fingerprint`, `scan_id`, `original_path`, `quarantine_path`, `sha256`, `threat_name`, `file_size`, `status`, `quarantined_at`, `restored_at`).

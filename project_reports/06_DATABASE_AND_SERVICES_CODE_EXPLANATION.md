# 06 — SQLite Database Layer (`usb_guardian/database/`) & Services (`usb_guardian/services/`)

---

## 1. Database Architecture (`usb_guardian/database/`)

### 1.1 Separation of Concerns Invariant
Per Section 7 of the specification, **hardware identity (`devices`), trust authorization (`trusted_devices`, `blocked_devices`), and file scan safety (`scan_results`, `quarantined_files`) are stored in separate relational tables**. A device's presence in `trusted_devices` never overwrites `scan_status` or exempts its files from `scan_results`.

### 1.2 `database.py` — `DatabaseManager` & Seeded Policies
- Configures SQLite with **`PRAGMA journal_mode=WAL;`** (allowing concurrent dashboard reads alongside background USB monitor writes) and **`PRAGMA foreign_keys=ON;`**.
- Guards transactions inside a thread-safe `threading.RLock()` context manager (`with self.db.connection() as conn:`) that commits automatically on success and executes `conn.rollback()` on any exception.
- Initializes **all 9 relational tables** + performance indexes (`idx_device_events_fp`, `idx_device_events_ts`, `idx_security_alerts_status`, `idx_scan_results_fp`, `idx_audit_logs_ts`) and seeds **11 Zero-Trust policies** (`INSERT OR IGNORE`):
  1. `default_deny = true`
  2. `block_missing_serial = true`
  3. `block_composite_hid_storage = true`
  4. `require_full_identity_for_permanent_trust = true`
  5. `allow_temporary_authorization = true`
  6. `default_temporary_duration_minutes = 60`
  7. `auto_scan_authorized_storage = true`
  8. `auto_quarantine_detected_threats = true`
  9. `restrict_trusted_device_on_malware = true`
  10. `allowed_usb_classes = 03,08,09`
  11. `fail_safe_lockdown = true`

### 1.3 `models.py` — Typed Entity Dataclasses
Defines 9 strongly typed Python `@dataclass` models (each with `.to_dict()` JSON serialization):
`DeviceRecord`, `TrustedDeviceRecord`, `BlockedDeviceRecord`, `DeviceEventRecord`, `SecurityAlertRecord`, `ScanResultRecord`, `PolicyRecord`, `AuditLogRecord`, and `QuarantinedFileRecord`.

### 1.4 `repository.py` — `Repository` Data-Access Layer
Implements clean SQLite CRUD methods for all 9 tables without leaking raw SQL into business logic:
- **Devices:** `upsert_device` (preserving `first_seen` and non-empty descriptors across reconnects via `ON CONFLICT(fingerprint) DO UPDATE`), `get_device`, `list_devices`, `find_devices_by_serial`, `update_device_connection_state`, `update_device_enforcement`, `update_device_scan_status`.
- **Trusted & Blocked Devices:** `upsert_trusted_device` (automatically deactivating any prior block entry), `get_trusted_device`, `list_trusted_devices`, `deactivate_trusted_device`, `set_trusted_device_type`, `upsert_blocked_device` (automatically deactivating any prior trust entry), `get_blocked_device`, `list_blocked_devices`, `deactivate_blocked_device`.
- **Events, Alerts, Scans, Policies, Audits, Quarantine:** Full insert, filtered query, and status transition methods.

---

## 2. Application Services (`usb_guardian/services/`)

### 2.1 `usb_service.py` — `USBService`
The primary orchestrator connecting OS hardware events to the Zero-Trust engine, OS controller, alert manager, and file scanner:
- **`start_monitoring()` / `stop_monitoring()` / `get_runtime_status()`:** Manages the background OS monitor thread and exposes live enforcement capability telemetry.
- **`refresh_hardware_devices()`:** Polls `detector.get_connected_devices()`, runs `process_device_arrival()` for each connected drive, and marks removed hardware drives as `disconnected`.
- **`process_device_arrival(raw_info)`:**
  1. Measures high-resolution start time via `time.perf_counter()`.
  2. Runs `security_engine.evaluate_raw_connection(raw_info)`.
  3. Calls `controller.allow_device()` or `controller.block_device()` on the active OS adapter.
  4. Computes `latency_ms` and persists `enforcement_mode`, `enforced_at_os_level`, `DeviceEventRecord`, `SecurityLogger` JSON entry, `AlertManager` incident, and `NotificationService` push.
  5. If allowed and mounted (`decision.requires_file_scan`), immediately triggers `scanning_service.scan_device_storage()`.
- **`authorize_and_enforce()`, `block_and_enforce()`, `revoke_and_enforce()`:** Apply administrator trust changes, immediately re-enforce OS port state, and trigger automated malware scanning on newly authorized mounts.
- **`simulate_device_scenario(scenario)`:** Provides 5 clearly tagged (`source="simulated"`) testbench scenarios for academic demos and automated tests:
  1. `unknown_drive`: Kingston DataTraveler 32GB -> blocked by Default Deny.
  2. `missing_serial`: Generic Flash Disk with `00000000` serial -> high-risk blocked, ineligible for permanent trust.
  3. `composite_badusb`: Composite `03h` HID + `08h` Storage BadUSB device -> critical hard-block.
  4. `trusted_clean_drive`: SanDisk Extreme Pro 64GB with safe CSV mount -> passes clean scan upon authorization.
  5. `infected_eicar_drive`: Transcend JetFlash with controlled malware test payload + `autorun.inf` -> upon authorization, scanner isolates both threats and automatically downgrades the drive to `restricted`!

### 2.2 `scanning_service.py` — `ScanningService`
Coordinates `MalwareScanner`, `QuarantineManager`, `AlertManager`, and `TrustManager`:
- Sets `scan_status = "scanning"`, runs `scanner.scan_path()`, records `ScanResultRecord`, and updates `device.scan_status`.
- When threats are found:
  1. Quarantines every detected malicious/suspicious file if `auto_quarantine_detected_threats == True`.
  2. Raises a `critical`/`high` `usb_malware_detected` alert.
  3. Calls `trust_manager.restrict_trusted_device()` and `platform_controller.block_device()` if `restrict_trusted_device_on_malware == True` — immediately revoking storage access on infected trusted media.

### 2.3 `notification_service.py` — `NotificationService`
Maintains a thread-safe in-memory ring buffer (`deque(maxlen=100)`) for the web dashboard and invokes Linux `notify-send` desktop popups when a GUI display (`$DISPLAY` or `$WAYLAND_DISPLAY`) is present.

### 2.4 `reporting_service.py` — `ReportingService`
- **`build_analytics_snapshot()`:** Aggregates device counts, hardware vs. simulated counts, permanent/temporary/restricted/blocked totals, open alerts, infected scans, active quarantined artifacts, OS-enforced device count, and **mean evaluation latency (`avg_decision_latency_ms`)**.
- **`generate_report_file(fmt)`:** Exports timestamped reports into `reports/` in three formats:
  - **`json`**: Complete structured telemetry snapshot + policies + events + scans + audit trail.
  - **`csv`**: Spreadsheet-ready inventory of all USB devices, fingerprints, trust states, risk scores, OS enforcement states, and scan statuses.
  - **`md` (Markdown)**: Executive compliance & evaluation summary report.

# 01 — System Architecture, Data-Flow Diagrams & Entry-Point Code Explanation

---

## 1. High-Level Layered Architecture

```text
+-----------------------------------------------------------------------------------+
|                        PRESENTATION & MANAGEMENT LAYER                            |
|   9 Jinja2 HTML Views (templates/*) + Offline SVG Charts & JS Clients (static/*)  |
+-----------------------------------------+-----------------------------------------+
                                          | Relative REST JSON + Session Cookie
                                          v
+-----------------------------------------------------------------------------------+
|                         AUTHENTICATED REST API LAYER                              |
|  auth_bp | dashboard_bp | device_bp | security_bp | policy_bp | report_bp         |
|  (@admin_required with hmac.compare_digest timing-safe credential check)          |
+-----------------------------------------+-----------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
|                        APPLICATION ORCHESTRATION SERVICES                         |
|   USBService  |  ScanningService  |  NotificationService  |  ReportingService     |
+------------------+----------------------------------+-----------------------------+
                   |                                  |
                   v                                  v
+-------------------------------------+   +-----------------------------------------+
|        CORE ZERO-TRUST ENGINE       |   |       MALWARE & THREAT SUBSYSTEM        |
| - DeviceIdentifier                  |   | - MalwareScanner (ClamAV + Static/OS)   |
| - FingerprintGenerator (SHA-256)    |   | - ThreatDetector (Autorun/Masquerade)   |
| - RiskAnalyzer (0-100 Anomaly)      |   | - QuarantineManager (0400 + Manifest)   |
| - PolicyManager & TrustManager      |   | - AlertManager & SecurityLogger         |
| - AuthorizationManager              |   +--------------------+--------------------+
| - SecurityEngine (Default Deny)     |                        |
+------------------+------------------+                        |
                   |                                           |
                   +---------------------+---------------------+
                                         |
                                         v
+-----------------------------------------------------------------------------------+
|                     PERSISTENCE LAYER (SQLite 3 in WAL Mode)                      |
|  devices | trusted_devices | blocked_devices | device_events | security_alerts    |
|  scan_results | policies | audit_logs | quarantined_files                         |
+-----------------------------------------+-----------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
|                     CROSS-PLATFORM OS ADAPTER & ENFORCEMENT LAYER                 |
|  +-----------------------------------+   +-------------------------------------+  |
|  | Linux Adapter                     |   | Windows 11 Adapter                  |  |
|  | - pyudev + sysfs + /proc/mounts   |   | - PowerShell CIM / WMI              |  |
|  | - USBGuard CLI / sysfs authorized |   | - Enable/Disable-PnpDevice          |  |
|  | - scripts/privileged_enforcer.py  |   | - HKLM USBSTOR Policy Check         |  |
|  +-----------------------------------+   +-------------------------------------+  |
+-----------------------------------------------------------------------------------+
```

---

## 2. Data Flow Diagrams (DFD)

### Level 0 — Context Diagram
```text
 [Physical / Simulated USB Device] ---> (                           ) ---> [OS USB Enforcement]
                                        (       USB GUARDIAN        )
 [Security Administrator (Browser)] <-> (  Zero-Trust Endpoint App  ) ---> [SQLite DB + Audit Logs]
                                        (                           ) ---> [Quarantine Vault + Reports]
```

### Level 1 — End-to-End 12-Step Operational Workflow

1. **Detection:** A USB storage device connects (detected via `LinuxUSBMonitor` netlink/polling, `WindowsUSBMonitor` CIM polling, or `POST /api/devices/refresh` / `/simulate`).
2. **Descriptor Extraction:** Platform adapter collects `VID`, `PID`, `Manufacturer`, `Product`, `Serial`, `Interface Classes`, `Device Node`, `Bus Port`, `Mount Point`, and `Capacity`.
3. **Normalization (`DeviceIdentifier`):** Strips formatting noise, validates 4-hex-digit `VID`/`PID`, filters bogus serials (`00000000`, `12345678`), and computes `has_complete_identity` (`True` only if `VID`, `PID`, and non-generic `Serial` are all valid).
4. **Fingerprinting (`FingerprintGenerator`):** Generates a 64-character SHA-256 fingerprint (`usbg-fp-v1`). Serial-less drives are bound to `bus_port` so two identical generic drives on different USB ports never share a fingerprint.
5. **Hardware Risk Analysis (`RiskAnalyzer`):** Computes a 0–100 risk score (`low`, `medium`, `high`, `critical`) checking for composite `HID + Mass Storage` (`03h` + `08h`), serial collisions across different `VID:PID` pairs, missing descriptors, and rapid connect/disconnect flapping.
6. **Trust Lookup (`TrustManager`):** Queries `blocked_devices` and `trusted_devices`, automatically expiring `temporary` authorizations whose `expires_at <= utc_now()`.
7. **Zero-Trust Policy Evaluation (`SecurityEngine`):**
   - Hard-blocks BadUSB composite `03h+08h`, serial collisions, and disallowed USB classes regardless of trust status.
   - Blocks explicitly blocklisted devices.
   - Restricts trusted devices whose `scan_status` is `infected` or `suspicious`.
   - Allows verified `trusted` or active `temporarily_authorized` devices.
   - Blocks all `unknown` devices under `default_deny = true`.
   - Fails closed (`block_and_alert`) if any internal exception occurs.
8. **OS-Level Enforcement (`LinuxUSBController` / `WindowsUSBController`):** Applies allow/block and records `enforced_at_os_level` (`True` only when `USBGuard`, `sysfs`, privileged helper, or elevated `PnP` command actually succeeded) plus decision `latency_ms`.
9. **Alerting & Audit Logging:** Raises deduplicated `SecurityAlertRecord`, pushes real-time notification (`NotificationService`), and writes JSON lines to `logs/usb_guardian.log` + `device_events`.
10. **Administrator Review:** Authenticated administrator signs in (`POST /api/auth/login`) and can grant permanent trust (if `has_complete_identity`), grant time-bounded temporary access, or permanently blocklist the device.
11. **Automated Malware Scanning (`ScanningService`):** When an allowed USB volume is mounted, `MalwareScanner` + `ThreatDetector` scan files without executing them.
12. **Quarantine & Post-Infection Restriction:** Any malware or autorun dropper is moved to `quarantine/` with `0400` read-only permissions and SHA-256 manifest, and the previously trusted device is automatically downgraded to `restricted` and re-blocked.

---

## 3. Root Entry-Point Files — Detailed Code Explanation

### 3.1 `config.py` — Environment & Security Configuration
- **Purpose:** Centralizes all directory paths, database/log locations, administrator credentials, Zero-Trust defaults, and server network bindings across `DevelopmentConfig`, `TestingConfig`, and `ProductionConfig`.
- **Key Design Choices:**
  - `SECRET_KEY`: Reads `USB_GUARDIAN_SECRET_KEY` from environment variables or generates a cryptographically random 256-bit key via `secrets.token_hex(32)` so Flask session cookies cannot be forged.
  - `DATA_DIR`, `LOGS_DIR`, `QUARANTINE_DIR`, `REPORTS_DIR`: Configurable via environment variables so automated tests (`TestingConfig`) can isolate every run inside temporary directories (`pytest` `tmp_path`).
  - `PRIVILEGED_HELPER_CMD`: Calls `_default_privileged_helper_cmd()`, which automatically wires `sudo -n <python> scripts/privileged_enforcer.py` on Linux whenever `/etc/sudoers.d/usb-guardian` has been installed by `start_linux.sh` / `setup_linux_usbguard.sh` (while keeping `PRIVILEGED_HELPER_CMD = ""` in `TestingConfig`).
  - `get_config(name)`: Selects the active config class from `USB_GUARDIAN_ENV` (`development`, `testing`, `production`).

### 3.2 `app.py` — Flask Application Factory & Dependency Wiring
- **Purpose:** Implements the Flask application factory `create_app(config_object)` using clean Constructor Dependency Injection (DI) so every component is testable without global mutable singletons.
- **Step-by-Step Execution inside `create_app()`:**
  1. Instantiates `Flask(__name__)` pointing to `templates/` and `static/`.
  2. Loads configuration (`Config` class or test override dictionary) and wraps `app.wsgi_app` in `Werkzeug`'s `ProxyFix(x_for=1, x_proto=1, x_host=1)` so client IPs and HTTPS headers work behind reverse proxies.
  3. Ensures runtime directories (`data/`, `logs/`, `quarantine/`, `reports/`) exist.
  4. Constructs the persistence & logging layer (`DatabaseManager`, `Repository`, `SecurityLogger`).
  5. Constructs the Core Zero-Trust Engine (`DeviceIdentifier`, `FingerprintGenerator`, `RiskAnalyzer`, `PolicyManager`, `TrustManager`, `AuthorizationManager`, `DeviceManager`, `EventManager`, `SecurityEngine`).
  6. Selects the active OS adapter bundle via `get_platform_bundle()` (`linux` on Linux, `windows` on `win32`).
  7. Constructs the Security & Service layers (`AlertManager`, `NotificationService`, `ThreatDetector`, `MalwareScanner`, `QuarantineManager`, `ScanningService`, `ReportingService`, `USBService`).
  8. Stores all initialized services in `app.extensions["usb_guardian"]` for clean access from Flask blueprints.
  9. Registers custom Jinja2 filter `human_bytes` (`format_bytes`), security response headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy`), and all API/HTML blueprints via `register_blueprints(app)`.
  10. Starts the background USB hardware monitor thread (`usb_service.start_monitoring()`) when `ENABLE_BACKGROUND_MONITOR` is true and registers `atexit.register(usb_service.stop_monitoring)` for graceful shutdown.

### 3.3 `scripts/privileged_enforcer.py` & `scripts/setup_linux_usbguard.sh` — Isolated Pre-`/dev/sdb` Kernel Control
- **Purpose:** Satisfies Section 10 of the specification: *"The system must not run its entire web application with administrator privileges. Privileged device-control operations must be isolated in a restricted system service."*
- **`scripts/privileged_enforcer.py`:**
  - Accepts only strictly validated CLI arguments (`action` in `allow|block|recover`, `--vid` matching `^[0-9a-fA-F]{4}$`, `--pid` matching `^[0-9a-fA-F]{4}$`, `--bus-port` matching `^[0-9]+-[0-9]+(\.[0-9]+)*$`).
  - Rejects path-traversal or shell-metacharacter inputs before touching `USBGuardManager` or `/sys/bus/usb/devices/<port>/authorized`.
  - On `recover`, re-authorizes pure HID (`03h`) and Hub (`09h`) ports across both `USBGuard` and `sysfs` while keeping `08h` storage locked.
- **`scripts/setup_linux_usbguard.sh`:**
  - Configures `USBGuard` (`--enable`) or native Linux `sysfs` `authorized_default=0` udev rules (`--enable-sysfs`) so pendrives and BadUSB devices are stopped at `0 ms` **before `/dev/sdX` is created**, plus writes `/etc/sudoers.d/usb-guardian` (`chmod 0440`, validated with `visudo -cf`) for the unprivileged web user.
  - Supports `--status` diagnostics and `--disable` instant rollback.

### 3.4 `start_linux.sh` — One-Click Linux Launcher & Desktop Shortcut Installer
- **Purpose:** Gives administrators and demo evaluators a true **one-click / one-command startup** (`./start_linux.sh` or double-clicking the auto-installed `USB-Guardian.desktop` icon).
- **Automated Sequence:**
  1. Drops root back to `$SUDO_USER` automatically if accidentally invoked with `sudo`, guaranteeing Flask never runs as `root`.
  2. Creates `.venv/` and installs `requirements.txt` if missing.
  3. Installs `usb-guardian.desktop` into `~/.local/share/applications/` and `~/Desktop/`.
  4. Enables pre-`/dev/sdb` kernel protection via `setup_linux_usbguard.sh` on first run (using terminal `sudo` or GUI `pkexec`).
  5. Starts `app.py`, polls `/api/dashboard/summary` until live, automatically opens `http://127.0.0.1:5000` via `xdg-open`, and keeps real-time USB monitoring active continuously (with `--background`, `--stop`, and `--disable-guard` lifecycle flags).

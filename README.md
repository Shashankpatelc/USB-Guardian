# USB Guardian

**Cross-Platform Zero-Trust USB Threat Prevention and Access Control System for Linux and Windows**

USB Guardian is a modular endpoint security platform designed to protect hosts against unauthorized USB mass-storage devices, composite BadUSB keystroke-injection hardware, descriptor spoofing, and removable-media malware.

---

## Core Security Principles

1. **Strict Zero-Trust / Default Deny:** Unknown USB storage devices are denied access until explicitly authorized by an authenticated administrator.
2. **Hardware Identity vs. File Safety Separation:** Trusting a device's hardware fingerprint never exempts its filesystem from malware scanning. A trusted USB drive containing malicious or autorun artifacts is automatically quarantined and downgraded to `restricted`.
3. **Complete Identity Verification:** `VID:PID` pairs alone are never accepted as proof of device authenticity. Devices lacking a verifiable serial number receive port-bound ephemeral fingerprints and cannot receive permanent trust.
4. **Honest OS Enforcement Reporting:** USB Guardian strictly distinguishes real kernel/OS blocking (`os_usbguard`, `os_linux_sysfs`, `os_windows_pnp`, `os_privileged_helper`) from unprivileged database policy recording (`policy_only_unprivileged`) and testbench simulation (`simulated_testbench`).
5. **Privilege Separation:** The Flask dashboard runs as an unprivileged user; OS-level port enforcement is delegated to `USBGuard`, Windows PnP policy, or the minimal isolated CLI helper (`scripts/privileged_enforcer.py`).

---

## Project Architecture

```text
USB-Guardian/
├── start_linux.sh                # One-Click Linux Launcher (setup + pre-/dev/sdb gate + browser)
├── app.py                        # Flask application factory & server entry point
├── config.py                     # Environment configurations (Dev / Test / Prod)
├── pyproject.toml                # Package metadata & pytest configuration
├── requirements.txt              # Runtime & testing dependencies
├── scripts/
│   ├── privileged_enforcer.py    # Isolated root/sudoers helper for OS USB control
│   └── setup_linux_usbguard.sh   # Pre-/dev/sdb USBGuard & sysfs udev setup utility
├── usb_guardian/
│   ├── core/                     # Identifier, Fingerprinting, Risk, Policy, Trust, Engine
│   ├── platforms/
│   │   ├── linux/                # pyudev detector/monitor, sysfs info, USBGuard controller
│   │   └── windows/              # CIM/WMI detector/monitor, PnP ID parser, PnP controller
│   ├── security/                 # ClamAV + static EICAR scanner, ThreatDetector, Quarantine, Alerts
│   ├── database/                 # SQLite WAL manager, models, and 9-table Repository
│   ├── services/                 # USBService, ScanningService, NotificationService, ReportingService
│   ├── api/                      # Authenticated REST API & HTML dashboard blueprints
│   └── utils/                    # Constants, hex/serial validators, SHA-256 & time helpers
├── templates/                    # 9 responsive SOC-style Jinja2 views
├── static/                       # Offline-ready CSS, JS, and zero-dependency SVG charts
├── tests/                        # Comprehensive pytest unit & integration suite
└── docs/                         # Architecture, Database, Security Policy, and Testing guides
```

---

## Quick Start

### 1. One-Click Kali Linux / Ubuntu Launch (Recommended)

Simply run **`./start_linux.sh`** (or double-click `start_linux.sh` / the auto-installed **USB Guardian** Desktop icon):

```bash
chmod +x start_linux.sh
./start_linux.sh
```

What `./start_linux.sh` does automatically in one click:
1. Creates `.venv` and installs `requirements.txt` if not already set up.
2. Configures **0 ms Pre-`/dev/sdb` Kernel USB Protection** (`USBGuard` if installed, or native Linux `sysfs` `authorized_default=0` fallback) + the isolated `sudoers` helper (asks for password **once** on first setup only, while keeping Flask running unprivileged).
3. Installs a clickable **USB Guardian** icon in your Applications menu & `~/Desktop`.
4. Starts the USB Guardian server & real-time USB monitor, **opens `http://127.0.0.1:5000` in your browser automatically**, and keeps monitoring continuously!

Useful lifecycle commands:
```bash
./start_linux.sh --background     # Run continuously in background & open browser
./start_linux.sh --stop           # Stop background USB Guardian server
./start_linux.sh --disable-guard  # Stop server & restore normal Linux USB automounting
```

### 2. Manual Kali Linux / Ubuntu Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Optional system packages for full kernel USB gating & antivirus definitions:
sudo apt update && sudo apt install -y usbguard clamav libnotify-bin

# Run automated verification suite
pytest -v

# Start the USB Guardian dashboard (binds 0.0.0.0:5000 by default)
python3 app.py
```

### 3. Windows 11 Setup (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

pytest -v
python app.py
```

### 4. Administrator Sign-In

Configure credentials via environment variables before deployment:

```bash
export USB_GUARDIAN_ADMIN_USER="admin"
export USB_GUARDIAN_ADMIN_PASSWORD="strong-unique-password"
export USB_GUARDIAN_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
```

*(In local `development` mode, default credentials are `admin` / `usbguardian-admin`.)*

---

## Documentation

- **[Dashboard Terms, Badges & Controls Guide (`09_DASHBOARD_TERMS_AND_OPTIONS_GUIDE.md`)](project_reports/09_DASHBOARD_TERMS_AND_OPTIONS_GUIDE.md)**
- **[Complete Project Reports & Code Explanations (`project_reports/`)](project_reports/00_MASTER_PROJECT_REPORT.md)**
- [System Architecture](docs/architecture.md)
- [Database Design](docs/database_design.md)
- [Zero-Trust Security Policy](docs/security_policy.md)
- [Testing & Evaluation Plan](docs/testing_plan.md)

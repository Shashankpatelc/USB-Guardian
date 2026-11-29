# 09 — Complete Guide to USB Guardian Dashboard Terms, Badges & Controls

This document explains **every menu item, status badge, hardware term, chart, button, modal field, and policy setting** across all 8 pages of the USB Guardian web dashboard (`http://127.0.0.1:5000`).

---

## 1. Sidebar, Runtime Status Footer & Top Header Bar (Visible on Every Page)

### 1.1 Left Sidebar Navigation Menu
| Menu Option | URL | Purpose |
|---|---|---|
| **Overview** | `/` | Executive SOC summary with KPI cards, interactive Simulation Testbench, charts, recent devices, and live event stream. |
| **USB Devices** | `/devices` | Complete inventory of all physical and simulated USB storage devices with full hardware descriptors and action buttons. |
| **Trusted Devices** | `/trusted-devices` | Registry of approved USB devices (`Permanent`, `Temporary`, or `Restricted` due to malware). |
| **Blocked Devices** | `/blocked-devices` | Explicit blocklist of banned USB fingerprints with block reasons and timestamps. |
| **Security Alerts** *(with red counter badge)* | `/alerts` | Queue of security incidents; the red number badge shows how many alerts are currently **`Open`** (unacknowledged). |
| **Malware & Quarantine** | `/scans` | Isolated threat vault (`quarantine/`) and full history of malware/heuristic scans. |
| **Security Policies** | `/policies` | Live toggles and settings for all 11 Zero-Trust rules + Linux `USBGuard` baseline rule generator. |
| **Reports & Evaluation** | `/reports` | Performance latency benchmarks, one-click `JSON`/`CSV`/`Markdown` report exports, and the administrative audit trail. |

### 1.2 Sidebar Runtime Footer (Bottom-Left Box)
- **`Active Platform: LINUX` / `WINDOWS`** — Shows which operating-system hardware adapter is currently active.
- **`Monitor:`** — Shows how USB Guardian is listening for USB plug/unplug events in real time:
  - `netlink_udev+mount_sync` *(Linux)*: Real-time Linux kernel `udev` netlink listener (`usb_device` + `block`) combined with mount-point synchronization.
  - `polling` *(Linux fallback)*: Periodic USB bus polling when kernel netlink sockets are unavailable.
  - `windows_cim_polling` *(Windows 11)*: Background WMI/CIM USB disk & PnP listener.
  - `stopped`: Background monitor disabled (e.g., during unit test mode).
- **`OS Enforcement:`**
  - **`Active` (Green):** Real OS/kernel USB blocking (`USBGuard`, isolated `sudoers` helper, root `sysfs`, or elevated Windows `PnP`) is ready.
  - **`Policy-Only (Unprivileged)` (Amber):** The Flask web app is running without OS-enforcement privileges, so blocks are recorded in SQLite policy only and never falsely claimed as kernel-enforced.

### 1.3 Top Header Status Badges & Action Buttons
| Badge / Button | Meaning / What Clicking It Does |
|---|---|
| **`Default Deny Mode`** *(Green badge)* | Confirms Zero-Trust posture: every unknown USB storage device is automatically denied until approved by an administrator. |
| **`Pre-/dev/sdX Kernel Gate Active`** *(Green badge, Linux)* | Appears when `USBGuard` or Linux `sysfs` `authorized_default=0` is active — meaning unknown pendrives and BadUSBs are stopped at `0 ms` **before `/dev/sdb` is created**. |
| **`Kernel Enforcement Ready`** vs **`DB Policy Mode (USBGuard/Helper Not Attached)`** | Indicates whether approve/block clicks will enforce real OS port state (`authorized=1/0` or `Enable/Disable-PnpDevice`) vs. database-only policy mode. |
| **`Scan Hardware Bus`** *(Button)* | Immediately polls the OS USB bus (`POST /api/devices/refresh`) to detect attached USB drives and mark unplugged ones `disconnected`. |
| **`Input Recovery`** *(Amber button)* | Emergency safety feature (`POST /api/devices/recovery`, requires Admin sign-in). Immediately re-authorizes pure USB Hubs (`09h`) and pure HID keyboards/mice (`03h` without `08h`) on Linux (`USBGuard` + `sysfs`) or re-enables `USBSTOR` on Windows if input peripherals were accidentally locked. |
| **`Admin Sign In` / `Admin: admin` / `Sign Out`** | Opens the Administrator login modal (default dev credentials: `admin` / `usbguardian-admin`) or ends the current session. Viewing pages is read-only; **all state-changing actions require sign-in**. |

---

## 2. Overview Dashboard (`/`) — Testbench, KPIs, Charts & Event Stream

### 2.1 Interactive Simulation Testbench Buttons
Used for safe demonstrations, lab evaluation, and testing without needing physical malware or BadUSB hardware (every injected device is tagged **`Simulated`** so it is never confused with real hardware):
1. **`+ Unknown USB` (`unknown_drive`):** Connects an unknown Kingston 32 GB drive with valid serial (`KT992817465501`) and safe text files -> **Blocked by Default Deny** + raises a `MEDIUM` alert.
2. **`+ Missing Serial` (`missing_serial`):** Connects a cheap generic 8 GB flash drive with placeholder serial `00000000` -> **Blocked as `suspicious` (`HIGH` risk)**; permanent trust is disallowed (only temporary access is permitted).
3. **`+ BadUSB (HID+Storage)` (`composite_badusb`):** Connects a Rubber-Ducky-style composite USB exposing both Keyboard (`03h`) and Mass Storage (`08h`) interfaces -> **Hard-blocked (`CRITICAL` risk, score `70`)**; cannot be authorized while BadUSB protection is enabled.
4. **`+ Clean SanDisk` (`trusted_clean_drive`):** Connects a verified SanDisk 64 GB corporate drive -> initially blocked as `unknown`; when authorized, auto-scans as **`clean`** and becomes **`trusted`**.
5. **`+ EICAR + Autorun USB` (`infected_eicar_drive`):** Connects a Transcend 64 GB drive carrying a harmless test malware signature + `autorun.inf` -> when authorized, the scanner immediately **quarantines both files**, raises a **`CRITICAL` alert**, and automatically downgrades the trusted device to **`restricted`**!

### 2.2 The 5 KPI Summary Cards
- **`Discovered USB Devices`:** Total unique USB device fingerprints seen (`connected` count + breakdown of `hw` physical hardware vs `sim` testbench devices).
- **`Authorized Devices`:** Total currently approved drives (`permanent` + unexpired `temporary`).
- **`Blocked / Restricted`:** Sum of `blocklisted` devices + `file-restricted` (previously trusted drives caught carrying malware).
- **`Open Security Alerts`:** Count of unresolved/unacknowledged security incidents requiring SOC/admin attention.
- **`Quarantined Threats`:** Number of malicious/suspicious files currently isolated inside `quarantine/`, plus total scans run and average decision latency in milliseconds (`ms avg decision`).

### 2.3 Dashboard Charts & Panels
- **`Device Trust Distribution` (Donut Chart):** Visual breakdown of registered devices across all 6 trust states (`Trusted`, `Temporary Access`, `Unknown`, `Suspicious`, `Blocked`, `Restricted`).
- **`Hardware Risk Profile` (Horizontal Bar Chart):** Counts of devices by hardware anomaly risk tier (`Low`, `Medium`, `High`, `Critical`).
- **`Live Security Event Stream`:** Real-time chronological timeline showing `Device Connected`, `Device Disconnected`, and `Malware Scan Completed` events, truncated SHA-256 fingerprint (`FP:`), and exact decision/scan duration in `ms`.

---

## 3. USB Devices Page (`/devices`) — Hardware Terms, Badges & Controls

### 3.1 Hardware Identity Terms Explained
| Term on Screen | Example | What It Means |
|---|---|---|
| **`VID:PID`** | `0951:1666` | **Vendor ID : Product ID** — two 4-digit hexadecimal codes assigned to the USB manufacturer (`0951` = Kingston) and product model (`1666` = DataTraveler). *Never sufficient alone to prove identity because attackers can clone VID:PID.* |
| **`SN`** | `KT992817465501` or `MISSING` | **Hardware Serial Number** burned into the USB controller. Generic values like `00000000` or `12345678` are rejected as invalid/unverifiable. |
| **`Node`** | `/dev/sdb`, `Blocked Pre-/dev/sdX (Port 2-1)`, `\\.\PHYSICALDRIVE1` | Operating-system device path. On Linux with Pre-`/dev/sdb` protection active, blocked pendrives show **`Blocked Pre-/dev/sdX (Port ...)`** proving the Linux kernel never created `/dev/sdb`! |
| **`Mount`** | `/media/kali/USB`, `E:\`, or `unmounted` | Filesystem directory where partitions are mounted. Blocked devices remain `unmounted`. |
| **`Fingerprint`** | `8f3c9a12b4e07d11…` | Deterministic 64-character **SHA-256 hardware fingerprint** (`usbg-fp-v1`) computed from `VID + PID + Verified Serial + USB Interface Classes` (or bound to `bus_port` if serial is missing). |
| **`Classes`** | `08`, `03, 08`, `09` | **USB Interface Class Codes (Hex):**<br>• `08` = **Mass Storage** (pendrive / external HDD)<br>• `03` = **HID** (Human Interface Device: keyboard/mouse)<br>• `09` = **USB Hub**<br>• `e0` = **Wireless Controller**<br>• `ff` = **Vendor-Specific**<br>• `03, 08` together = **Composite BadUSB** (acts as both flash drive and keyboard!) |
| **`Confidence`** | `high`, `partial`, `low` | **Identity Confidence:**<br>• `high`: Valid `VID`, `PID`, and unique `Serial` (eligible for Permanent Trust).<br>• `partial`: Valid `VID:PID` but missing/generic `Serial` (eligible only for port-bound Temporary Access).<br>• `low`: Missing/corrupt `VID:PID` and `Serial`. |
| **`Risk: <level> (<score>)`** | `Risk: critical (70)` | **0–100 Hardware Anomaly Score:**<br>• `low` (`0–19`): Complete, normal USB storage descriptor.<br>• `medium` (`20–44`): Minor descriptor gap (e.g., missing vendor string or flapping).<br>• `high` (`45–69`): Missing/generic serial (`+35` + missing strings) or invalid VID/PID.<br>• `critical` (`70–100`): Composite `03h+08h` BadUSB (`+70`) or Serial Spoofing Collision across mismatched VID:PID (`+65`). |

### 3.2 All 6 `Trust Status` Badges Explained
| Badge | Color | Exact Meaning |
|---|---|---|
| **`trusted`** | Green | Permanently authorized hardware with complete identity (`VID+PID+Serial`) and no malware findings. |
| **`temporarily authorized`** | Cyan | Approved for a limited window (e.g., 60 minutes); automatically reverts to `unknown` (Default Deny) once `Expires` timestamp passes. |
| **`unknown`** | Amber | Never approved (or revoked/expired). Automatically blocked under **Default Deny**. |
| **`suspicious`** | Red | Hardware itself exhibits high-risk anomalies (BadUSB `03+08`, serial spoofing collision, or unverifiable missing serial). Blocked with High/Critical alert. |
| **`blocked`** | Red | Explicitly placed on the permanent blocklist by an administrator. |
| **`restricted`** | Red | **Previously trusted/authorized USB drive whose storage failed a malware/autorun scan.** Storage access is immediately revoked until cleaned and re-authorized! |

### 3.3 `OS Enforcement` Badges Explained
- **`OS Enforced`** *(Green)* — Real operating-system/kernel blocking or unblocking succeeded. Sub-labels indicate the mechanism used:
  - `os_usbguard`: Enforced via Linux `usbguard-daemon` IPC policy.
  - `os_linux_sysfs`: Enforced directly via Linux kernel `/sys/bus/usb/devices/<port>/authorized`.
  - `os_privileged_helper`: Enforced via isolated `sudoers` helper `scripts/privileged_enforcer.py`.
  - `os_windows_pnp`: Enforced via elevated Windows 11 `Enable-PnpDevice` / `Disable-PnpDevice`.
- **`Policy DB Only`** *(Cyan, `Unprivileged host`)* — Recorded in USB Guardian's SQLite policy database only because no root helper / `USBGuard` / Admin service is attached.
- **`Simulated Mode`** *(Purple, `simulated_testbench`)* — Virtual testbench device (no physical USB port involved).

### 3.4 `File Scan` Status Badges Explained
- **`not_scanned`** *(Gray)*: Device has not been mounted/scanned yet (blocked devices are never mounted!).
- **`in_progress`** *(Amber)*: Malware & heuristic scan is currently running.
- **`clean`** *(Green)*: All files passed ClamAV / signature checks and heuristic inspection.
- **`suspicious`** *(Amber/Red)*: Heuristic threats found (e.g., `autorun.inf`, double-extension `.pdf.exe` masquerade, root `.bat`/`.ps1`/`.vbs` dropper).
- **`infected`** *(Red)*: Confirmed malware signature detected (ClamAV virus match, EICAR, or Windows Defender kernel virus block).
- **`error`** *(Red)*: Target mount path became unreadable or disappeared mid-scan.

### 3.5 Per-Device Control Buttons (`Controls` Column)
- **`Authorize`** *(Green)*: Opens the **Authorize USB Device Modal** (see Section 4 below).
- **`Scan Files`**: Runs an immediate on-demand malware & heuristic scan on the device's mounted path (or prompts for a directory path if unmounted).
- **`Block`** *(Red)*: Prompts for a block reason, adds the fingerprint to the permanent **Blocklist**, revokes any prior trust, and blocks the OS USB port.
- **`Revoke`** *(Amber — shown when trusted, temporary, restricted, or blocked)*: Removes trust or blocklist status and returns the device to **Default-Deny `unknown`** state (immediately re-blocking the port if connected).

---

## 4. Authorize USB Device Modal (Popup Options)

When you click **`Authorize`** on any device, a modal appears with 4 fields:
1. **`Authorization Scope`:**
   - **`Permanent Trust (Full Hardware Identity Required)`:** Whitelists the SHA-256 fingerprint permanently. *Automatically disabled if the USB drive has a missing or generic serial number!*
   - **`Temporary Time-Bounded Access`:** Grants access only for the specified number of minutes, then automatically locks the device again.
2. **`Duration (Minutes)`** *(shown when `Temporary` is selected)*: Approval window from **`1` to `10080` minutes** (1 minute up to 7 days; default `60` minutes).
3. **`Device Label`:** Friendly name shown in `/trusted-devices` (e.g., `Finance Dept Kingston 32GB`).
4. **`Justification / Notes`:** Audit log note or approval ticket reference (e.g., `Approved for MCA Lab Presentation`).
5. **`Approve & Enforce`:** Saves trust, unlocks the OS USB port, waits briefly if Linux is creating `/dev/sdX`, and **automatically runs a malware scan** if mounted.

---

## 5. Trusted Devices (`/trusted-devices`) & Blocked Devices (`/blocked-devices`)

### Trusted Devices Page (`/trusted-devices`)
- **`Authorization Type`:** Shows `Permanent`, `Temporary` (with exact UTC `Expires At` timestamp), or `Restricted (Malware Flag)`.
- **`Revoke Trust`:** Deactivates trust so the device returns to `unknown` Default-Deny.
- **`Move to Blocklist`:** Revokes trust AND places the device onto `/blocked-devices`.

### Blocked Devices Page (`/blocked-devices`)
- **`Unblock (Return to Unknown)`:** Removes the device from the explicit blocklist. **Important Zero-Trust Rule:** Unblocking a device **never** makes it trusted — it returns to `unknown` (still blocked by Default Deny until you explicitly click `Authorize`).

---

## 6. Security Alerts (`/alerts`) — Incident Workflow

- **`Severity` Badges:**
  - **`CRITICAL`**: BadUSB composite `03h+08h` hardware, serial spoofing collision, malware infection on a USB drive, or engine fail-safe trigger.
  - **`HIGH`**: Missing/generic serial device blocked, prohibited USB class, blocklisted device plugged in, or suspicious `autorun.inf` / masquerade script.
  - **`MEDIUM`**: Standard unknown USB flash drive blocked under Default Deny or expired temporary access.
- **`Status` & Response Buttons:**
  - **`Open`** *(Red)* -> Click **`Acknowledge`** to mark **`Acknowledged`** *(Cyan — "SOC analyst is investigating; removes count from red sidebar badge")*.
  - Click **`Resolve`** *(Green)* to mark **`Resolved`** *(Green — "Incident handled and closed")*.

---

## 7. Malware Scanning & Quarantine Vault (`/scans`)

- **Top-Right `Scanner Engine` Badge:**
  - `ClamAV + Static Heuristics` *(Green)* when `clamscan`/`clamdscan` is installed on the host.
  - `Static Signature + Heuristics` *(Amber)* when running standalone with built-in EICAR/signature + `autorun.inf`/double-extension/script-dropper heuristics.
- **Quarantined Threat Artifacts Table:**
  - **`Status: Isolated (0400)`:** Means the malicious file was moved off the USB drive into `quarantine/`, renamed `.quarantine`, and locked with octal **`0400` permissions** (read-only to owner, **zero write or execute bits**, so it cannot accidentally run!).
  - **`Restore`:** Moves a false-positive file back out of quarantine (logged in audit trail).
  - **`Purge`:** Permanently deletes both the `.quarantine` payload and its `.manifest.json` metadata from disk.

---

## 8. Security Policies (`/policies`) — All 11 Policy Controls Explained

Every toggle or input saved on `/policies` takes effect **immediately** (no server restart needed) and writes an immutable entry in the **Administrative Audit Trail**:

| Policy Key | Type & Default | What Changing It Does |
|---|---|---|
| **`default_deny`** | Checkbox (`true`) | **Master Zero-Trust switch.** When `ON`, all unknown USB storage devices are blocked until approved. Turning it `OFF` enters *Permissive Mode* (allows low-risk drives with complete serials, while still raising a warning alert and scanning files). |
| **`block_missing_serial`** | Checkbox (`true`) | Automatically blocks USB drives that have no serial number or fake serials (`00000000`), even if `default_deny` were turned off. |
| **`block_composite_hid_storage`** | Checkbox (`true`) | **BadUSB / Rubber Ducky shield.** Hard-blocks any USB device exposing both Keyboard/Mouse (`03h`) and Mass Storage (`08h`) interfaces — even if someone tried to trust it. |
| **`require_full_identity_for_permanent_trust`** | Checkbox (`true`) | Prevents administrators from granting **Permanent Trust** to serial-less USB drives (forcing bounded Temporary Access instead). |
| **`allow_temporary_authorization`** | Checkbox (`true`) | Allows administrators to grant time-limited temporary USB approvals. If unchecked, only permanent trust for full-identity devices is allowed. |
| **`default_temporary_duration_minutes`** | Integer (`60`) | Default duration (`1`–`10080` minutes) used when temporary access is granted without a custom duration. |
| **`auto_scan_authorized_storage`** | Checkbox (`true`) | Automatically scans the mounted filesystem of any trusted or temporarily authorized USB drive upon connection or approval. |
| **`auto_quarantine_detected_threats`** | Checkbox (`true`) | Automatically moves infected/suspicious files off the USB drive into `quarantine/` (`0400`) during a scan. |
| **`restrict_trusted_device_on_malware`** | Checkbox (`true`) | **Separates Hardware Trust from File Safety:** Automatically downgrades a `trusted` USB drive to `restricted` and revokes OS access if malware or `autorun.inf` is found on it. |
| **`allowed_usb_classes`** | Hex List (`03,08,09`) | Comma-separated 2-digit hex USB interface classes permitted by policy (`03`=HID, `08`=Mass Storage, `09`=Hub). Any device exposing an unlisted class (e.g., `ff` Vendor-Specific or `e0` Wireless) is blocked automatically. |
| **`fail_safe_lockdown`** | Checkbox (`true`) | Guarantees fail-closed security: if an unexpected internal error occurs during evaluation, USB Guardian blocks the device rather than failing open. |

- **`Linux USBGuard Safe Baseline Policy Generator` (Bottom Card):** Ready-to-use `/etc/usbguard/rules.conf` policy rules (also applied automatically by `./start_linux.sh`) that allow Hubs (`09:*:*`) and pure HID (`03:*:* !08:*:*`) while blocking BadUSB (`03:*:* 08:*:*`) and unknown Mass Storage (`08:*:*`) before `/dev/sdb` creation.

---

## 9. Reports & Evaluation (`/reports`) — Metrics, Exports & Audit Trail

- **Evaluation KPI Cards:**
  - **`Mean Evaluation Latency` (`ms`):** Average time from USB detection through fingerprint, risk scoring, trust lookup, and OS enforcement.
  - **`OS-Level Enforced`:** Count of devices where real kernel/OS port blocking or unblocking (`enforced_at_os_level = True`) was verified.
  - **`Infected Scans Caught`:** Number of scans that caught malicious payloads out of total scans run.
  - **`Audit Log Entries`:** Count of logged administrative actions.
- **Export Buttons:**
  - **`Generate JSON Report`:** Exports a machine-readable JSON compliance & telemetry snapshot (`usb_guardian_report_<timestamp>.json`).
  - **`Export Devices CSV`:** Exports a spreadsheet-ready inventory of all USB devices, fingerprints, risk scores, trust states, enforcement modes, and scan results (`usb_guardian_devices_<timestamp>.csv`).
  - **`Generate Markdown Summary`:** Exports a formatted executive report (`usb_guardian_report_<timestamp>.md`).
  - **`Download`:** Downloads any generated file from `Generated Report Files` directly to your computer.
- **`Administrative Audit Trail`:** Immutable log showing **who** (`Actor`), **what** (`admin_login_success`, `authorize_device`, `block_device`, `policy_updated`, `delete_quarantined_file`, `generate_security_report`), **details**, and **UTC timestamp**.

# Security Policy Specification

## 1. Strict Zero-Trust Decision Matrix

| Device Classification | Engine Action | Storage Access | Alert Raised | Malware Scan |
|---|---|---|---|---|
| **Unknown USB Storage** | `block_and_alert` | Denied | Yes (`medium`) | Not mounted |
| **Missing / Generic Serial** | `block_and_alert` | Denied | Yes (`high`) | Not mounted |
| **Composite HID + Mass Storage (BadUSB)** | `block_and_alert` | Denied | Yes (`critical`) | Not mounted |
| **Serial Collision (Mismatched VID/PID)** | `block_and_alert` | Denied | Yes (`critical`) | Not mounted |
| **Explicitly Blocklisted** | `block` | Denied | Yes (`high`) | Not mounted |
| **Permanently Trusted (Clean)** | `allow` | Permitted | No | Automatic |
| **Temporarily Authorized (Unexpired)** | `allow_temporary` | Permitted | No | Automatic |
| **Temporarily Authorized (Expired)** | `block_and_alert` | Denied | Yes (`medium`) | Not mounted |
| **Trusted Device w/ Malware or Autorun** | `restrict_and_investigate` | Revoked | Yes (`critical`) | Quarantined |

## 2. Essential Input Device Protection & Emergency Recovery

During initial Linux `USBGuard` deployment, locking out USB HID keyboards or hubs can render a workstation unusable. `USBGuardManager.generate_safe_baseline_rules()` enforces:
1. Allow USB Hubs (`09:*:*`).
2. Allow pure HID input devices (`03:*:*`) that **do not** also expose Mass Storage (`!08:*:*`).
3. Explicitly block composite `03:*:*` + `08:*:*` BadUSB devices.
4. Default-deny Mass Storage (`08:*:*`).

An authenticated **Input Recovery** endpoint (`POST /api/devices/recovery`) is also provided to re-authorize pure HID/Hub devices immediately if needed.

## 3. Safe File Scanning Rules

- Scanned files are **never executed or imported**.
- Directory traversal skips symbolic links (`followlinks=False`).
- Quarantined artifacts are moved out of the USB volume, renamed with random UUID prefixes + `.quarantine`, stripped of execute/write permissions (`chmod 0400`), and tracked by SHA-256 digest.

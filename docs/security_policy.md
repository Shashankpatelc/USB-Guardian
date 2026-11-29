# Security Policy Specification

## 1. Strict Zero-Trust Decision Matrix

| Device Classification | Engine Action | Storage Access | Alert Raised | Malware Scan |
|---|---|---|---|---|
| **Unknown USB Storage** | `block_and_alert` | Denied (Pre-`/dev/sdX` on Linux) | Yes (`medium`) | Not mounted |
| **Missing / Generic Serial** | `block_and_alert` | Denied (Pre-`/dev/sdX` on Linux) | Yes (`high`) | Not mounted |
| **Composite HID + Mass Storage (BadUSB)** | `block_and_alert` | Denied (Pre-`/dev/sdX` on Linux) | Yes (`critical`) | Not mounted |
| **Serial Collision (Mismatched VID/PID)** | `block_and_alert` | Denied (Pre-`/dev/sdX` on Linux) | Yes (`critical`) | Not mounted |
| **Explicitly Blocklisted** | `block` | Denied (Pre-`/dev/sdX` on Linux) | Yes (`high`) | Not mounted |
| **Permanently Trusted (Clean)** | `allow` | Permitted | No | Automatic on mount |
| **Temporarily Authorized (Unexpired)** | `allow_temporary` | Permitted | No | Automatic on mount |
| **Temporarily Authorized (Expired)** | `block_and_alert` | Denied | Yes (`medium`) | Not mounted |
| **Trusted Device w/ Malware or Autorun** | `restrict_and_investigate` | Revoked | Yes (`critical`) | Quarantined (`0400`) |

## 2. Linux Pre-`/dev/sdb` Bus Gate & Essential Input Device Safety

To stop pendrive exploits and composite BadUSB attacks **before `/dev/sdb` is created**, `start_linux.sh` and `scripts/setup_linux_usbguard.sh` configure `USBGuard` (or native Linux `sysfs` `authorized_default=0` udev rules) while protecting essential user input peripherals:
1. Preserve already-connected non-storage peripherals (keyboards, mice, webcams, hubs) while excluding `08h` Mass Storage from auto-trust.
2. Allow USB Hubs (`09:*:*`).
3. Allow pure HID input devices (`03:*:*`) that **do not** also expose Mass Storage (`!08:*:*`).
4. Explicitly block composite `03:*:*` + `08:*:*` BadUSB devices at `authorized = 0`.
5. Default-deny all unknown Mass Storage (`08:*:*`) before `usb-storage` driver binding.

Two independent recovery mechanisms prevent input lockout:
- Authenticated **Input Recovery** button (`POST /api/devices/recovery`) re-authorizes pure HID/Hub ports via `USBGuard` and `sysfs`.
- CLI one-command rollback (`./start_linux.sh --disable-guard` or `sudo bash scripts/setup_linux_usbguard.sh --disable`) immediately restores normal Linux USB automounting (`authorized_default=1`).

## 3. Safe File Scanning Rules

- Scanned files are **never executed or imported**.
- Directory traversal skips symbolic links (`followlinks=False`).
- Quarantined artifacts are moved out of the USB volume, renamed with random UUID prefixes + `.quarantine`, stripped of execute/write permissions (`chmod 0400`), and tracked by SHA-256 digest.

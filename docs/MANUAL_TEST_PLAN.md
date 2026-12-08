# Manual test plan (real Linux hardware)

Automated tests fake udev, sysfs, USBGuard and ClamAV. This plan covers what only
real hardware and real daemons can prove. Do it on a machine you can reboot, with
a **second way to log in** (SSH or a non-USB keyboard) available.

Record: date, distribution/version, kernel, USBGuard version, ClamAV version,
detector mode (`/api/status` → `monitor.detector_mode`).

## 0. Preparation

| Item | Done |
| --- | --- |
| SSH (or serial/virtual console) access verified | |
| [RECOVERY.md](RECOVERY.md) read, recovery rehearsal done | |
| Test USB sticks: one with a serial, one without, one known-clean, one with a deliberately suspicious file (`invoice.pdf.exe` containing `MZ`) | |
| `./scripts/usbguardian.sh check` output saved | |
| Backup of `/etc/usbguard/rules.conf` if USBGuard is in use | |

## 1. Detection (no root, no USBGuard)

| # | Step | Expected |
| --- | --- | --- |
| 1.1 | Start with `./scripts/usbguardian.sh start` | Dashboard opens, sidebar shows "Database-only policy" |
| 1.2 | Insert a USB stick | Row appears within ~1 s (udev) or one poll interval; event `device_connected`; policy decision `deny` with `unknown_device` |
| 1.3 | Remove it | Row shows `disconnected`; event `device_disconnected` |
| 1.4 | Set `use_udev = false`, restart, insert/remove | Same, but at poll granularity |
| 1.5 | Insert and remove within one poll interval (polling mode) | Device may be missed — confirm the documented limitation |
| 1.6 | Compare `/api/devices` with `lsusb -v` | VID/PID/serial/interfaces match; fingerprint stable across replugs (same port for serial-less devices) |
| 1.7 | Replug the same stick into the **same** port | Same fingerprint, no duplicate row |
| 1.8 | Replug a serial-less stick into a **different** port | New fingerprint (port is part of it) — document the behaviour |

## 2. Identity quality

| # | Step | Expected |
| --- | --- | --- |
| 2.1 | Use a serial-less stick | `serial_quality = missing`, `identity_complete = false`, medium alert `missing_serial` |
| 2.2 | Try **Trust** on it | Button disabled; API returns 409 explaining that temporary authorization is required |
| 2.3 | Insert two identical cheap sticks with the same serial | `serial_collision` alert, risk increased |
| 2.4 | Insert a device exposing HID + storage | Denied with `composite_hid_storage`, high alert |
| 2.5 | Insert a normal USB keyboard | `protected_input_device`, allowed |
| 2.6 | Insert a USB hub | `protected_hub`, allowed |

## 3. Trust and temporary authorization

| # | Step | Expected |
| --- | --- | --- |
| 3.1 | Trust a complete-identity stick | State `trusted`, audit row, OS enforcement reported separately |
| 3.2 | Authorize another stick for 2 minutes | State `temporary`, expiry shown; after expiry the device is evaluated as untrusted and an alert is raised |
| 3.3 | Revoke trust | State `untrusted`, default-deny decision |
| 3.4 | Block a device, then unblock | Blocklisted list updates; unblock returns it to `untrusted` (not trusted) |
| 3.5 | Restart the dashboard | Trust, temporary and blocklist records persist |
| 3.6 | Change `temporary_auth_max_minutes` to 5, try 60 | Rejected with a validation message |

## 4. USBGuard enforcement

Only if USBGuard is installed and its daemon answers (`check` says available).

| # | Step | Expected |
| --- | --- | --- |
| 4.1 | `usbguard list-devices` before and after a dashboard **Block** | A `block` rule is appended; the live device is blocked |
| 4.2 | Remove the stick and reinsert it | Device is denied during enumeration: no `/dev/sdX` node appears (`lsblk` unchanged), so it is never mountable |
| 4.3 | Measure the reactive case: insert an authorized device, then **Block** it while mounted | Driver unbinds within a moment; block node disappears; note the actual delay — this is the honest reactive window |
| 4.4 | **Authorize temporarily**, wait for expiry | USB Guardian reports revocation; verify with `usbguard list-devices` |
| 4.5 | Revoke everything from the dashboard, then `./scripts/usbguardian.sh restore` | Instructions match reality; follow them and confirm normal behaviour |
| 4.6 | Stop the USBGuard daemon | Dashboard reports USBGuard unavailable and falls back to database-only; no false claims |

## 5. Privileged helper (sysfs)

| # | Step | Expected |
| --- | --- | --- |
| 5.1 | `sudo bash scripts/install_helper.sh`, log out/in | `check` reports the helper available |
| 5.2 | Set `[enforcement] backend = "sysfs"`, restart | Sidebar shows "OS enforcement: sysfs" |
| 5.3 | Block a device | `cat /sys/bus/usb/devices/<port>/authorized` is `0`; helper reports `verified: true` |
| 5.4 | Unblock | `authorized` is `1` |
| 5.5 | Replug the device | Re-evaluated; blocklist still applies |
| 5.6 | Emergency recovery rehearsal: deauthorize your keyboard port, then re-authorize per RECOVERY.md | Input returns; timings recorded |
| 5.7 | Try a request with a traversal port name (`../etc`) via a socket client | Refused with "invalid USB port name" |
| 5.8 | Stop the helper, then perform an action | Dashboard reports enforcement unavailable, no crash, no false "applied" |

## 6. Scanning and quarantine

| # | Step | Expected |
| --- | --- | --- |
| 6.1 | Mount a clean FAT32 stick, authorize, scan | `clean`, engine reported, limitations listed |
| 6.2 | Add `invoice.pdf.exe` (MZ header) to the stick, scan | `threats_found`; file moved to quarantine; original gone |
| 6.3 | Check permissions | `data/quarantine/files` is 0700; stored file 0600, random name |
| 6.4 | Restore the file to a chosen path | Restored 0600, quarantine row `restored` |
| 6.5 | Delete another item (confirm) | Row `deleted`, audit entry, bytes gone |
| 6.6 | With ClamAV installed, scan an EICAR file | ClamAV engine flags it; detection name shown |
| 6.7 | Remove ClamAV, rescan | Built-in heuristics only, banner warns about the limitation |
| 6.8 | Scan with the stick unmounted | Status `error`, message explains that USB Guardian never mounts media |
| 6.9 | Trust a stick, add malware, scan | Trust is revoked (and blocklist entry added if enabled); this is a *separate* audited action |
| 6.10 | Scan a stick with unreadable files (root-owned) | Skipped count reported; status not silently `clean` |
| 6.11 | Fill quarantine past `max_bytes` | Further quarantines refused with a clear message |

## 7. Web security

| # | Step | Expected |
| --- | --- | --- |
| 7.1 | `curl -I` any page | CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy` |
| 7.2 | POST to an API endpoint without the CSRF header (from a script) | 403 `permission_denied` |
| 7.3 | Send `Host: evil.example` | 400 |
| 7.4 | Set `usbg_session` cookie garbage | Treated as signed out |
| 7.5 | Wait past the idle timeout | Redirected to login |
| 7.6 | Five wrong passwords | Lockout message; correct password also refused until it ends |
| 7.7 | Open the dashboard on `0.0.0.0` without `USBG_TRUSTED_HOSTS` | Rejected (demonstrates the guard) |
| 7.8 | Inspect a device whose product string contains `<script>` (or simulate one) | Rendered as text, never executed |
| 7.9 | Try `/api/reports/full?format=exe` | 400 validation error |
| 7.10 | Inspect responses for stack traces | None; only code/message/details |

## 8. Reports and audit

| # | Step | Expected |
| --- | --- | --- |
| 8.1 | Download full report in JSON, CSV, Markdown | Valid files; filename `usbguardian-full-<timestamp>.<ext>` |
| 8.2 | Open CSV in a spreadsheet | Columns as documented; booleans `true/false` |
| 8.3 | Check the enforcement column for a host without USBGuard | `none` and a footnote that the OS is not enforcing |
| 8.4 | Verify each export appears in the audit trail | Yes, with format and actor |
| 8.5 | Perform an action, then inspect audit detail | Actor, target, outcome, timestamp (UTC, `Z`) |

## 9. Recovery and resilience

| # | Step | Expected |
| --- | --- | --- |
| 9.1 | `kill -9` the dashboard, restart | No data loss (WAL), devices re-synced, monitor restarts |
| 9.2 | Kill the helper mid-action | Clear error, no crash, no false success |
| 9.3 | Disconnect a stick during a scan | Scan reports an error, not a clean result |
| 9.4 | Fill the disk (or make the data directory read-only) | Actions fail with an error, no partial trust records |
| 9.5 | Reboot with USBGuard rules applied | Documented recovery works; USB Guardian matches the state |

## Sign-off

| Area | Pass/Fail | Notes |
| --- | --- | --- |
| Detection | | |
| Identity quality | | |
| Trust lifecycle | | |
| USBGuard | | |
| Helper | | |
| Scanning/quarantine | | |
| Web security | | |
| Reports/audit | | |
| Recovery | | |

Known deviations to report: distribution-specific mount paths, USBGuard version
differences in CLI output, ClamAV daemon socket permissions, and desktop
automounters that mount before or after the monitor notices the device.

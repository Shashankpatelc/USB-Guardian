# Dashboard terms, page by page

Every column, badge and button, and what it really means.

## Global elements

### Sidebar

| Element | Meaning |
| --- | --- |
| **OS enforcement: usbguard / sysfs** (green) | Kernel-level enforcement is active. Deny actions change the OS. |
| **Database-only policy** (amber) | No enforcement backend. Decisions are recorded; the OS still exposes the device. |
| **Monitor running / stopped** | The USB detector is active. If the dot is amber, it is stopped. |
| **simulated** badge | Simulated test data is in use; nothing on screen is real hardware. |
| **Sign out** | Ends the session (POST with CSRF token). |

### Device badges

| Badge | Meaning |
| --- | --- |
| `connected` / `disconnected` | Currently present on the bus / known but not present. |
| `low · 12` … `critical · 85` | Risk score (0–100, heuristic) and level. Hover for the reasons. |
| `untrusted` | No trust record. Under default-deny this means denied. |
| `temporary` (+ `until …`) | Time-limited authorization. Expires automatically. |
| `trusted` | Permanent trust. Requires a complete identity. |
| `blocked` | Explicit blocklist entry. Always wins over trust and protection. |
| `pending` | A change was requested but the OS did not confirm it. |
| `allow` / `deny` | Policy decision, not an OS action. |
| `db only` | Enforcement column: the decision exists only in the database. |
| `usbguard` / `sysfs` (+ `(not applied)`) | Enforcement backend, and whether it was applied to this device. |
| `simulated` | Test/demo device. Enforcement always reports "no OS change". |
| `not scanned` / `clean` / `threats found` / `error` / `unavailable` | Last scan result. |
| Severity badges `info low medium high critical` | Alert severity (see below). |

## 1. Overview

* **Connected devices** — devices currently present, with storage/input counts.
* **Denied by policy** — connected devices the policy denies. If enforcement is
  `none`, this is advisory.
* **Trusted / temporary** — counts of active records, plus blocklisted devices.
* **Open alerts** — unresolved alerts (acknowledged ones are counted separately).
* **Risk profile chart** — how many connected devices fall into each risk level.
* **Event activity (7 days)** — events per day, from the audit-backed event log.
* **Recent alerts / Recent events** — newest first.
* **Tooling and limitations** — whether USBGuard, the helper and ClamAV were
  detected, and the current detector mode.

## 2. USB Devices

Filters: **All**, **Connected**, **Storage only**, **Denied by policy**,
**Trusted or temporary**, **Blocklisted**, **Untrusted**. Search matches name,
serial, VID:PID or fingerprint.

| Column | Meaning |
| --- | --- |
| **Device** | Product name (or manufacturer, or VID:PID) and vendor. `simulated` badge if applicable. |
| **Identity** | `VID:PID`, serial (or *no serial*), short fingerprint. Click the name for details. |
| **Class** | `storage`, `hid`, `hub`, `network`, `other`, derived from interface classes. |
| **State** | Connected or disconnected. |
| **Risk** | Heuristic score. Hover shows every contributing signal. |
| **Trust** | Current trust state (see badges). |
| **Policy** | `allow`/`deny` plus the reason code (e.g. `protected_input_device`, `composite_hid_storage`, `unknown_device`). |
| **Enforcement** | What the OS does: `db only`, `usbguard`, `sysfs`, `simulated`. |
| **Scan** | Last scan status, threat count and timestamp. |
| **Actions** | See below. |

### Device actions

| Button | Effect | Reversible |
| --- | --- | --- |
| **Trust** | Permanent trust. Disabled when the identity is incomplete. Asks the OS backend to allow the device. | yes (**Revoke**) |
| **Authorize…** | Temporary authorization. Prompts for minutes (1–1440). | yes (**Revoke** or expiry) |
| **Revoke** | Removes trust; the device becomes untrusted and default-deny applies. Asks the backend to deny. | re-authorize |
| **Block** | Adds an explicit blocklist entry (prompts for a reason) and asks the backend to deny. | yes (**Unblock**) |
| **Unblock** | Removes the blocklist entry. The device becomes **untrusted**, never trusted. | — |
| **Scan** | Scans mounted content of an authorized device. Quarantines findings and may restrict the device. | quarantine items can be restored |

Each action's result tells you separately whether the database changed and
whether the **OS** changed. "Database only — the OS was not changed" is a normal,
honest outcome on a host without USBGuard or the helper.

### Device detail page

Shows full identity (including firmware `bcdDevice`, interface class triples and
the complete fingerprint), identity warnings, the trust record with who granted
it and when, the policy decision with its explanation, the risk signals, the last
scan, quarantined files from that device, and the device's event history.

## 3. Trusted Devices

* **Permanent** — devices with a complete identity, trusted by an administrator.
* **Temporary** — active authorizations with their expiry time. Expired ones drop
  off automatically (a sweep runs with every event and on a timer).
* Actions: **Revoke**, **Revoke & block**, **Revoke now**.

Temporary expiry is enforced by USB Guardian, not by USBGuard (which has no
expiry concept). If a device was allowed directly through USBGuard outside this
application, that authorization persists until something changes it.

## 4. Blocked Devices

* The explicit blocklist, with the reason, who added it and when.
* **Remove from blocklist** returns the device to `untrusted`.
* The explanatory panel distinguishes *pre-insertion denial* (a rule already in
  USBGuard), *reactive denial* (unbinding after insertion) and *database only*.

## 5. Security Alerts

Tabs: **Open**, **Acknowledged**, **Resolved**, **All**.

| Action | Meaning |
| --- | --- |
| **Acknowledge** | "I have seen this." The alert stops being *open* but is not resolved. |
| **Resolve** | "I have dealt with this." Requires (optional) resolution note; recorded in the audit trail. |

| Kind | Raised when |
| --- | --- |
| `missing_serial` / `generic_serial` | A storage device has no usable serial. |
| `serial_collision` | Two devices share a serial number. |
| `composite_hid_storage` | A device exposes HID and storage simultaneously (high). |
| `malware_detected` | A scan found something (medium/high by count). |
| `scan_failed` | A scanner could not complete. |
| `temporary_auth_expired` | A temporary authorization lapsed. |
| `scan_incomplete` | Files were skipped or the scan was truncated. |

Severity: `info` (normal), `low` (minor anomaly), `medium` (identity weakness or
failed scan), `high` (malware or HID+storage), `critical` (multiple detections).

## 6. Malware Scans & Quarantine

* **Engine banner** — whether ClamAV is installed, its signature age, or a clear
  warning that only limited heuristics are available.
* **Scan a device now** — lists only devices the policy currently allows. The
  device must be mounted below the scan prefix; USB Guardian never mounts media.
* **Quarantine table** — original path, detection, size, SHA-256 prefix, status,
  and whether the file is still present on disk.
  * **Restore…** — optional absolute destination (defaults to the original path),
    restored with mode 0600.
  * **Delete** — permanent, confirmation required, audited.
* **Scan history** — engine, status, files, threats, mount point, notes.
* **Limitations panel** — the standing caveats: a clean scan is not a guarantee,
  firmware attacks are out of scope, unreadable files are skipped.

## 7. Security Policies

Each switch mirrors a `[policy]` key. Changes are validated server-side, applied
immediately, persisted in the database (surviving restarts), and audited with the
before/after diff. **Reset to defaults** deletes every override.

The **Enforcement on this host** panel shows why a backend is or is not active,
including whether the daemon answered and whether the helper socket is reachable.

The **Configuration file** panel is read-only: paths, binaries and prefixes are
file-only settings that need an edit plus a restart.

## 8. Reports

| Export | Contents |
| --- | --- |
| **Full report** | Devices, alerts, scans, quarantine, recent audit rows and limitations. |
| **Security report** | Only denied or high/critical-risk devices plus open alerts. |
| **Device inventory** | Every known device with identity, trust and enforcement state. |
| **Audit trail** | Every state-changing action with actor, target, outcome, source IP. |

Formats: **JSON** (machine-readable), **CSV** (spreadsheet), **Markdown**
(human-readable with tables and a limitations section). Filenames are generated
from a fixed prefix and a UTC timestamp. Each export is itself audited.

## 9. Account

* **Change password** — current password required; the new one must meet the
  stated policy and must differ from the old one.
* **Session security** — lifetime, idle timeout, cookie flags, CSRF, lockout,
  secret-key handling.
* **Privileges on this host** — whether the helper is reachable and whether the
  dashboard runs as root (it should not).

## First-run / login pages

* **Setup** — only reachable while no administrator exists. There is no default
  account; the password is stored as a salted PBKDF2-SHA256 hash.
* **Sign in** — identical error message for unknown user and wrong password.
  Five failures trigger a lockout.

## What "simulated" means

Simulated devices are injected by the demo harness. They are labelled in the
sidebar, on every row, on the detail page, in exports, and their enforcement
always reads `simulated` with "no OS change was made". They exist so the UI can be
demonstrated on a machine without USB hardware (containers, CI, WSL).

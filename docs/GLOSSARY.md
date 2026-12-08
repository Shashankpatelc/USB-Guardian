# Glossary and index of settings

Terms used across the dashboard, the API and the documentation, plus where each
policy option lives. Page-by-page UI details are in
[DASHBOARD_TERMS.md](DASHBOARD_TERMS.md).

## Device and identity terms

**USB device** — anything enumerated on the USB bus. A single physical device can
expose several **interfaces**.

**Interface class** — the numeric class of one USB interface. `03` = HID
(keyboard/mouse), `08` = mass storage, `09` = hub, `02`/`0a` = network, `e0` =
wireless controller. USB Guardian reads class, subclass and protocol.

**VID / PID** — vendor and product ID, 4 hex digits each, e.g. `0781:5567`.
Public, trivially cloned, not an identity.

**Serial number** — a string only the device knows. Often absent, generic
(`0000`, `1234567890`, `unknown`) or repeated across a batch. Classified as
`missing`, `generic` or `present`.

**Identity complete** — VID, PID, at least one interface and a `present` serial.
Required for permanent trust by default.

**Fingerprint** — `fp1:<64 hex>`, a SHA-256 over VID, PID, usable serial, sorted
interface class/subclass/protocol triples, `bcdDevice`, and (for devices without
a usable serial) the port path. Excludes bus/device numbers, mount points and
timestamps. *Descriptive, not cryptographic.*

**Stable** — true when the fingerprint does not depend on which port the device
is plugged into, i.e. it has a usable serial.

**Serial collision** — the same serial reported by different devices. Raises an
alert and increases risk: trust for one then covers the look-alike.

**Composite HID + storage** — a device presenting keyboard/mouse *and* mass storage
interfaces. The classic badUSB shape; denied by default with a high alert.

**bcdDevice** — the device's firmware revision, part of the fingerprint.

**Port path** — the kernel's physical location name, e.g. `1-2.3`. Used to tell
identical serial-less devices apart, and by the helper for sysfs writes.

**devnode** — `/dev/bus/usb/BBB/DDD`, the raw USB device node (bus/device numbers
change on every replug, so they are not part of the fingerprint).

## Trust and policy terms

**Trust state** — `untrusted`, `temporary`, `trusted`, `blocked`, `pending`.

**Permanent trust** — no expiry. Requires a complete identity unless the policy
requirement is disabled.

**Temporary authorization** — trust with an expiry timestamp and a maximum
duration. Expiry is a USB Guardian concept; USBGuard has none.

**Pending** — a policy change was requested but the OS did not confirm it.

**Blocklist** — explicit deny entries. Always evaluated first, even for protected
input devices and hubs.

**Revoke** — removes trust. The device becomes untrusted; default-deny applies.

**Default deny** — the zero-trust default: anything not explicitly trusted is
denied.

**Protected device** — a keyboard, mouse or hub that is never denied, so a policy
error cannot take away your own input devices. Exception: a composite HID+storage
device is not protected.

**Decision** — the policy engine's verdict (`allow`, `allow_temporary`, `deny`)
with a reason code. A decision is not the same as enforcement.

**Reason codes** — `protected_input_device`, `protected_hub`, `blocked_device`,
`trusted_device`, `temporary_authorization`, `expired_temporary_authorization`,
`unknown_device`, `composite_hid_storage`, `high_risk_device`.

## Enforcement terms

**Enforcement level** — `usbguard`, `sysfs`, `none`, `simulated`. Displayed on
every device and in every export.

**Database-only** — the decision lives in `usbguardian.db`; the kernel is
unchanged. The OS still allows the device.

**USBGuard** — a userspace daemon that authorizes USB devices on behalf of the
kernel. A deny rule present before insertion can stop a device being authorized
during enumeration, so no block-device node is created. Rules added later act
reactively.

**sysfs authorization** — writing `0` or `1` to
`/sys/bus/usb/devices/<port>/authorized`. Requires root, therefore the helper.
Reactive relative to insertion.

**Privileged helper** — `usbguardian_helper.py`, a root daemon with six fixed
actions reachable over a Unix socket. The dashboard never does privileged work.

**Input lockout** — losing your keyboard/mouse because of a USB policy. The reason
protected-device rules and the recovery plan exist.

**Zero-millisecond guarantee** — a claim this project does *not* make. Only rules
already loaded in USBGuard apply during enumeration; everything else is reactive.

## Scanning terms

**Engine** — `clamav` (clamdscan or clamscan) or `builtin` (heuristics).

**Heuristic** — a rule of thumb, not a signature. Double extensions
(`invoice.pdf.exe`), executable bits on removable media, ELF/MZ content in
oddly-named files, script payloads in documents, hidden executables at the root.

**Clean** — these checks found nothing. Not a guarantee that the device is safe.

**Threats found** — number of files flagged; each is quarantined when possible.

**Scan error** — the scan could not complete. Never converted into "clean".

**Truncated** — the file-count cap was reached before the end of the filesystem.

**Quarantine** — isolated storage under `data/quarantine/files`: directory 0700,
files 0600, random names, SHA-256 verified before and after the move.

**Restore** — copies a quarantined file to a chosen path (mode 0600) and removes
the quarantine copy.

**Delete** — overwrites the first block, unlinks, marks the row `deleted`, audits.
Not a secure erase on SSDs or copy-on-write filesystems.

## Risk terms

**Risk score** — additive 0–100 heuristic from identity weakness and device shape.
Shown for human review; never used alone to authorize anything.

**Risk level** — `low` (0–19), `medium` (20–44), `high` (45–69), `critical` (70+).

**Signal** — one named contribution to the score (e.g. `missing_serial` +30).

## Detection terms

**udev / pyudev** — the kernel's device event mechanism; gives real-time add/remove
events without root.

**Polling fallback** — re-reading `/sys/bus/usb/devices` at a fixed interval when
udev is unavailable. Slower, and devices plugged in and removed between polls are
missed.

**Detector mode** — which mechanism is active, shown in the sidebar and overview.

**Simulated** — devices injected by the demo harness. Labelled everywhere; no OS
change is ever made for them.

## Audit and reporting terms

**Event** — an operational record (device connected, policy decision, scan
finished...). Shown on the overview and device pages.

**Audit entry** — an accountability record for a state-changing action: who, what,
when, target, outcome, source IP.

**Export** — a JSON, CSV or Markdown report generated on demand. Exports are
themselves audited.

## Settings index

| Setting | Where | Needs restart |
| --- | --- | --- |
| `default_deny`, `protect_*`, `require_complete_identity_for_permanent_trust`, `block_composite_hid_storage`, `temporary_auth_*`, `scan_authorized_devices`, `revoke_trust_on_threat`, `block_device_on_threat`, `max_risk_score_for_auto_trust` | Security Policies page **or** `[policy]` | no |
| `host`, `port`, `debug` | `[app]` + env | yes |
| `lifetime_minutes`, `idle_minutes`, `cookie_secure`, `max_failed_logins`, `lockout_seconds` | `[session]` (some env) | yes |
| `use_udev`, `poll_interval_seconds`, `allow_simulation`, `ignore_vendor_ids` | `[detector]` | yes |
| `backend`, `*_bin`, `*_socket`, `*_path`, `helper_group`, `command_timeout_seconds` | `[enforcement]` | yes |
| `enabled`, `prefer_clamav`, `timeout_seconds`, `max_*`, `scan_hidden`, `mount_allow_prefix`, `run_builtin_checks_with_clamav` | `[scanner]` | yes |
| `dir`, `max_bytes`, `max_file_bytes`, `mode` | `[quarantine]` | yes |

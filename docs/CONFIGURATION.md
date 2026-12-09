# Configuration reference

Precedence: environment variables override the file, which overrides built-in
defaults. A missing file is normal (first run); an explicitly requested file that
does not exist is an error. Invalid values stop the application with a clear
message instead of being silently replaced.

Paths:

| What | Default |
| --- | --- |
| Configuration file | `./config.toml` (override with `USBG_CONFIG`) |
| Data directory | `./data` (override with `USBG_DATA_DIR`) |
| Database | `<data>/usbguardian.db` |
| Quarantine | `<data>/quarantine` |
| Logs | `<data>/logs` |
| Secret key | `<data>/secret_key` (0600, generated on first start) |

## `[app]`

| Key | Default | Range | Meaning |
| --- | --- | --- | --- |
| `host` | `127.0.0.1` | — | Bind address. Keep loopback unless you terminate TLS in front. |
| `port` | `8770` | 1–65535 | Dashboard port. |
| `debug` | `false` | bool | Debug logging. Never enable for a real deployment. |
| `allow_embedding` | `false` | bool | Let a parent page frame the dashboard. Removes `X-Frame-Options`, sets `frame-ancestors *`, and switches the session cookie to `SameSite=Lax`. Preview/debug use only — it weakens clickjacking protection. |

Environment: `USBG_HOST`, `USBG_PORT`, `USBG_DEBUG`, `USBG_ALLOW_EMBED`, `USBG_TRUSTED_HOSTS`
(comma-separated extra hostnames allowed in the `Host` header),
`USBG_ALLOW_ANY_HOST=1` (disables the Host check — only for tests).

## `[session]`

| Key | Default | Range | Meaning |
| --- | --- | --- | --- |
| `lifetime_minutes` | `30` | 5–1440 | Absolute session lifetime. |
| `idle_minutes` | `10` | 1–1440 | Sign out after inactivity. |
| `cookie_secure` | `false` | bool | Set `true` **only** behind HTTPS; otherwise the browser drops the cookie and login appears to fail. |
| `cookie_name` | `usbg_session` | — | Session cookie name. |
| `max_failed_logins` | `5` | 1–100 | Failures before lockout. |
| `lockout_seconds` | `300` | 0–86400 | Lockout duration. |

Environment: `USBG_COOKIE_SECURE=1`.

## `[detector]`

| Key | Default | Range | Meaning |
| --- | --- | --- | --- |
| `use_udev` | `true` | bool | `false` = polling only. |
| `poll_interval_seconds` | `3.0` | 0.5–300 | Polling interval (fallback and `use_udev=false`). |
| `allow_simulation` | `false` | bool | Use simulated devices **instead of** real ones. Everything is labelled. |
| `simulation_script` | unset | path | Reserved for scripted demos. |
| `ignore_vendor_ids` | `["1d6b"]` | list of hex IDs | Vendors to ignore. `1d6b` is the Linux Foundation: root hubs and controllers. |

Environment: `USBG_ALLOW_SIMULATION=1`.

## `[policy]`

These can also be changed at runtime on the **Security Policies** page; the
values below are the defaults and the reset target.

| Key | Default | Meaning |
| --- | --- | --- |
| `default_deny` | `true` | Deny devices that are not explicitly trusted. |
| `protect_input_devices` | `true` | Never deny keyboards/mice (prevents input lockout). |
| `protect_hubs` | `true` | Never deny hubs. |
| `require_complete_identity_for_permanent_trust` | `true` | Permanent trust needs VID, PID, interfaces and a real serial. |
| `block_composite_hid_storage` | `true` | Deny devices exposing HID + storage together. |
| `temporary_auth_default_minutes` | `60` | Pre-filled duration. |
| `temporary_auth_max_minutes` | `1440` | Upper bound for any temporary authorization. |
| `auto_authorize_trusted_devices` | `true` | An existing trust record authorizes a reinserted device. |
| `auto_enforce_denials` | `true` | Apply a denial to the OS as soon as policy denies a device (USBGuard/helper). With no backend it only records and the UI says so. Never applies to protected input devices or hubs. |
| `scan_authorized_devices` | `true` | Auto-scan authorized storage when mounted. |
| `revoke_trust_on_threat` | `true` | Restrict a device after a positive detection. |
| `block_device_on_threat` | `true` | Also blocklist it after a positive detection. |
| `max_risk_score_for_auto_trust` | `20` | Unknown devices above this score are denied as high risk. |

## `[enforcement]`

| Key | Default | Meaning |
| --- | --- | --- |
| `backend` | `auto` | `auto`, `usbguard`, `sysfs` or `none`. `auto` = USBGuard if its daemon answers, else the helper if reachable, else none. |
| `usbguard_bin` | `usbguard` | Binary name (resolved via `PATH` + `/usr/sbin`). |
| `usbguard_socket` | `/run/usbguard/usbguard.socket` | Reported in diagnostics. |
| `usbguard_rule_file` | `/etc/usbguard/rules.conf` | Informational; USB Guardian does not edit it. |
| `sysfs_path` | `/sys/bus/usb/drivers/usb` | Root of the sysfs USB tree. |
| `helper_socket` | `/run/usbguardian/helper.sock` | Privileged helper socket. |
| `helper_group` | `usbguardian` | Group that may open the socket. |
| `command_timeout_seconds` | `10.0` | Timeout for every external command. |
| `input_lockout_guard` | `true` | Keep input/hub protections active in decisions. |

Environment: `USBG_ENFORCEMENT_BACKEND`, `USBG_USBGUARD_SOCKET`,
`USBG_HELPER_SOCKET`.

## `[scanner]`

| Key | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Allow scanning at all. |
| `prefer_clamav` | `true` | Use ClamAV when available. |
| `clamdscan_bin` / `clamscan_bin` | `clamdscan` / `clamscan` | Binaries to try, in order. |
| `timeout_seconds` | `1800` | Per-scan timeout. |
| `max_file_size_bytes` | 512 MiB | Larger files are skipped (and counted in the report). |
| `max_files_per_scan` | `50000` | Hard cap; reaching it is reported as `truncated`. |
| `scan_hidden` | `true` | Include dot-files/directories. |
| `mount_allow_prefix` | `/media/` | **Only** mounts below this path are scanned. |
| `run_builtin_checks_with_clamav` | `true` | Run heuristics even when ClamAV is present. |

Environment: `USBG_SCANNER_ENABLED=0` to disable.

## `[quarantine]`

| Key | Default | Meaning |
| --- | --- | --- |
| `dir` | `<data>/quarantine` | Storage root (created 0700). |
| `max_bytes` | 512 MiB | Total budget; the next quarantine is refused when exceeded. |
| `max_file_bytes` | 64 MiB | Larger findings are reported but not moved. |
| `mode` | `move` | `move` isolates the file; `copy` keeps the original. |

## Environment variables

| Variable | Effect |
| --- | --- |
| `USBG_CONFIG` | Path to the configuration file. |
| `USBG_DATA_DIR` | Data directory (database, quarantine, logs). |
| `USBG_SECRET_KEY` | Flask secret key (≥32 chars). Otherwise generated and stored. |
| `USBG_HOST`, `USBG_PORT`, `USBG_DEBUG` | `[app]` overrides. |
| `USBG_ALLOW_EMBED` | `1` sets `[app] allow_embedding` (framed previews). |
| `USBG_COOKIE_SECURE` | `[session] cookie_secure`. |
| `USBG_ALLOW_SIMULATION` | `[detector] allow_simulation`. |
| `USBG_ENFORCEMENT_BACKEND` | `[enforcement] backend`. |
| `USBG_HELPER_SOCKET`, `USBG_USBGUARD_SOCKET` | Socket paths. |
| `USBG_SCANNER_ENABLED` | Enable/disable scanning. |
| `USBG_TRUSTED_HOSTS` | Extra allowed `Host` values, comma-separated. |
| `USBG_ALLOW_ANY_HOST` | `1` disables the Host check (tests only). |
| `USBG_TESTING` | `1` puts Flask in testing mode. |

## Validation rules

* Booleans accept `true/false`, `1/0`, `yes/no`, `on/off`; anything else is an
  error.
* Numbers are range-checked (see the tables) and report the allowed range.
* `policy.temporary_auth_default_minutes` must not exceed
  `temporary_auth_max_minutes`.
* `enforcement.backend` must be one of the four names.
* `quarantine.mode` must be `move` or `copy`.

## Example: strict host with USBGuard

```toml
[app]
host = "127.0.0.1"
port = 8770

[policy]
default_deny = true
require_complete_identity_for_permanent_trust = true
temporary_auth_max_minutes = 240

[enforcement]
backend = "usbguard"

[scanner]
prefer_clamav = true
mount_allow_prefix = "/media/"
```

## Example: demo without hardware

```toml
[detector]
allow_simulation = true
use_udev = false

[enforcement]
backend = "none"
```

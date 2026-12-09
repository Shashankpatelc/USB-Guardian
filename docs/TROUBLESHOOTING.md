# Troubleshooting

Start with:

```bash
./scripts/usbguardian.sh check
./scripts/usbguardian.sh status
tail -n 50 data/logs/usbguardian.log
```

`check` prints the platform, paths, root status, udev availability, USBGuard,
the helper socket, ClamAV, the effective enforcement level and whether an
administrator exists.

## Installation and start-up

**`python3 -m venv` fails: "ensurepip is not available"**
`sudo apt install python3-venv` (Debian/Ubuntu package name) and retry.

**"Python 3.10+ is required"**
Check `python3 --version`. On older systems install a newer interpreter or set
`PYTHON_BIN=/usr/bin/python3.11 ./scripts/usbguardian.sh start`.

**Port 8770 is already in use**
`ss -ltnp | grep 8770` to find the process, or change `[app] port` in
`config.toml` and restart.

**"Configuration file not found"**
You set `USBG_CONFIG` to a path that does not exist. That is an error by design;
unset it or create the file from `config.example.toml`.

**"Do not run this launcher with sudo"**
This is a deliberate guard. The dashboard, monitor and all data files must belong
to your normal user; only the optional helper runs as root. Stop any root-owned
instance and fix ownership:
```bash
sudo pkill -f 'usbguardian .*serve'
sudo rm -f data/run/usbguardian.pid
sudo chown -R "$USER": data .venv config.toml 2>/dev/null || true
./scripts/usbguardian.sh start
```
`USBG_ALLOW_ROOT=1` overrides the guard, but no supported workflow needs it.

**`TypeError: 'NoneType' object is not callable` in `enforcement.py`**
This was a bug fixed in this version: the app passed `runner=None` when building
the enforcement manager, which used to shadow the built-in runner, so any host
with the `usbguard` binary installed crashed during capability probing (Kali,
Python 3.14). `None` now means "use the built-in runner", and no capability probe
can abort start-up: a failing probe degrades to "unavailable" with the reason
shown in the dashboard. If you still see it, you are on an older checkout —
`git log --oneline -1` should show the fix, and `.venv` must be recreated after
dependency changes.

**The dashboard starts and immediately exits**
Read `data/logs/usbguardian.log`. Typical causes: invalid `config.toml` values
(the message names the key and range), or a data directory that is not writable.

## Login and sessions

**Login page reloads with no error, or "session expired"**
* The CSRF cookie could not be stored: check that cookies are enabled and that
  you are on `http://127.0.0.1:8770` (not a different hostname that the Host
  check rejects with 400).
* If you set `session.cookie_secure = true` without HTTPS, the browser drops the
  cookie. Either serve over TLS or set it back to `false`.

**"Unexpected Host header"**
You reached the dashboard through a hostname it does not know. Add it to
`USBG_TRUSTED_HOSTS` (comma separated) or set `[app] host` to that name. This is
the DNS-rebinding guard.

**Locked out after failed logins**
The account locks for `session.lockout_seconds` (default 300 s) after
`max_failed_logins` failures. Wait, or reset from the CLI:

```bash
.venv/bin/python -m usbguardian set-password --username yourname
```

**Password reset entirely (last resort)**
Stop the app, then
`sqlite3 data/usbguardian.db "DELETE FROM admins;"` and restart; the `/setup`
page becomes available again because zero administrators exist.

## Device detection

**No devices appear at all**
* `ls /sys/bus/usb/devices` — containers, WSL2 and some VMs have no USB bus.
  Detection cannot work there. Use `./scripts/usbguardian.sh simulate` for a demo.
* `check` reports `udev/pyudev` availability. If pyudev is missing the detector
  falls back to polling automatically.
* Confirm the monitor is running (sidebar dot). `serve` without `--monitor` gives
  you a dashboard that never detects anything; the launcher always passes
  `--monitor`.

**Devices appear only after a delay**
Polling mode is active: events are detected at the next poll
(`poll_interval_seconds`, default 3 s). Install `pyudev` (`pip install pyudev`
in the venv) for real-time udev events.

**Root hubs show up / everything says "unknown device"**
Root hubs (`1d6b`) are ignored by default via `detector.ignore_vendor_ids`. If
you removed that, they appear as devices.

**A device is listed as disconnected but it is plugged in**
The fingerprint of a serial-less device includes its port path, so moving it to
another port makes it look like a different device. Attach it to the same port,
or trust it again.

## Policy and enforcement

**`USBGuard is installed but its daemon could not be queried (list-devices: unrecognized option '--brief')`**
A bug fixed in this version: the dashboard passed a `--brief` flag that no
USBGuard release has ever accepted, so the daemon rejected the command and a
healthy install was reported as unavailable — which also disabled the USBGuard
enforcement backend. The backend now runs the plain `usbguard list-devices` and
parses its real output (`<id>: <allow|block|reject> id vid:pid serial "..."`).
Verify with `./scripts/usbguardian.sh check`; it should print
`USBGuard  available: USBGuard daemon is reachable.`

**`USBGuard ... this unprivileged user may not query it`**
Expected on a default install: the daemon trusts root, not your user. Devices
are still blocked by USBGuard's own rules, but the dashboard cannot read or add
rules. Fix it with `sudo usbguard add-user "$USER" --devices=list,modify --policy=list`
or a polkit rule — see [INSTALL.md](INSTALL.md).

**Enforcement says `none` even though USBGuard is installed**
Both must hold: the binary is present *and* the unprivileged user can query the
daemon. Run `./scripts/usbguardian.sh check` and read the `USBGuard` line; it
now names the exact reason and the command that fixes it. Without a queryable
daemon, policy is database-only and the dashboard says so on every event.


**Every action says "database only — the OS was not changed"**
No enforcement backend is active. Either install USBGuard
(`sudo apt install usbguard`) and make sure its daemon answers, or install the
helper (`sudo bash scripts/install_helper.sh`). `check` explains which is
missing.

**USBGuard is installed but "daemon could not be queried"**
* `systemctl status usbguard` — is it running?
* Authorisation: the CLI needs root or a polkit rule (see INSTALL.md).
* Socket path: compare `[enforcement] usbguard_socket` with
  `ls /run/usbguard/`.

**"Denied" but the device still works**
That is the honest behaviour without enforcement. The Enforcement column shows
`db only` for exactly this reason. Also check the block: a *protected* keyboard
or hub is allowed by design unless it is on the blocklist.

**A keyboard/mouse/storage combo does not work at all**
Composite HID+storage devices are denied by default. Review the device on its
detail page, then trust it deliberately if you accept the risk, or set
`policy.block_composite_hid_storage = false`.

**Temporary authorization does not end by itself**
USB Guardian revokes it when it expires, but USBGuard itself has no expiry
concept. If you allowed the device directly with `usbguard allow-device`, that
stands until something changes it. Revoke from the dashboard, or
`sudo usbguard block-device <id>`.

## The privileged helper

**`sysfs helper unavailable`**
* `systemctl status usbguardian-helper`
* `ls -l /run/usbguardian/helper.sock` — must be root:`usbguardian`, `srw-rw----`.
* Your user must be in the `usbguardian` group **and logged in again** after
  being added (`groups` should list it).

**Helper refuses to start: "socket already exists"**
Another instance is running, or a stale socket was left behind:
`sudo systemctl restart usbguardian-helper` (the unit removes its socket), or
delete it manually.

**Helper returns "port does not exist"**
The port path moved (replugged elsewhere) or the device is gone. Refresh the
device list; the dashboard passes the current port path.

## Scanning

**"No readable mount found below the allowed prefix"**
USB Guardian never mounts media. Mount the device with your desktop environment
first, or check `[scanner] mount_allow_prefix` matches where your system mounts
removable media (GNOME/KDE typically use `/media/$USER/...` or `/run/media/...`).
Set it to `/run/media/` on systems that use that path.

**Scans finish instantly with 0 files**
The device was mounted but the dashboard user cannot read it (permissions or
NTFS ownership). The report says how many entries were skipped.

**ClamAV is installed but not used**
`clamdscan --version` must succeed for the dashboard user. If only `clamscan` is
usable, set `prefer_clamav = false` to avoid a slow full scan, or fix the daemon
socket permissions (`/var/run/clamav/clamd.ctl`).

**"ClamAV signature database is N days old"**
`sudo freshclam` (stop `clamav-freshclam` first if it holds the lock).

**Quarantine refuses a file**
Files above `quarantine.max_file_bytes`, or when the total budget
`quarantine.max_bytes` is reached. Delete old items, or isolate the file
manually.

**Restore fails with "a file already exists"**
Restore never overwrites. Choose a different destination.

## Dashboard rendering

**The page loads unstyled**
Static assets are served from `usbguardian/static`. Check `/static/css/app.css`
returns 200 and that nothing blocks it (the CSP allows only `'self'`).

**Charts are blank**
Canvas charts need JavaScript. A strict CSP is in place, so all JS lives in
`static/js/app.js`; check the browser console for a CSP violation and that the
file is served.

**Numbers look stale**
The overview is server-rendered per request. Reload; live updates are not
implemented through websockets.

## Data and maintenance

**The database is locked**
Two processes are using the same database. Stop duplicates:
`pgrep -af usbguardian`. WAL mode keeps reads working, but writes serialise.

**How do I back up?**
Copy `data/usbguardian.db` (plus `-wal`/`-shm` if the app is running) and
`data/quarantine/`. The secret key is in `data/secret_key`; keep it to preserve
sessions across restores.

**How do I start over?**
```bash
./scripts/usbguardian.sh stop
mv data data.old        # keep the audit trail if you need it
./scripts/usbguardian.sh start
```

## Reporting a bug

Include: `./scripts/usbguardian.sh check` output, the log tail, the exact action
taken, and the relevant audit rows (`Reports → Audit trail`).

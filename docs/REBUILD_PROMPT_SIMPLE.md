# Build prompt — USB Guardian (simple version)

Copy everything below into a fresh session.

---

## Goal

Build a Linux-only USB security app (Ubuntu/Debian/Kali) with a web dashboard,
in Python 3 + Flask + SQLite + pyudev + plain HTML/CSS/JS.

**It works only if you can prove it blocks a USB device.** Code and passing
tests are not proof.

## Architecture

- Dashboard runs **unprivileged** (normal user).
- All root work happens in **one small helper** on a Unix socket: fixed action
  list, no shell, port names validated (`^[0-9]+-[0-9.]+$`), no path traversal.
- Two ways to block: **USBGuard** (CLI) or **sysfs** (`authorized=0`), else
  fall back to "database-only" and say so everywhere.

## Rules (each one bit me before)

1. **Check every external command.** `usbguard list-devices --brief` does not
   exist — use plain `usbguard list-devices`.
2. **Test fakes must reject unknown options**, not swallow them.
3. **A denial must call the backend.** Writing a database row is not blocking.
   Record *applied* / *failed* / *not available* — never a fake success.
4. **Never block keyboards, mice or hubs.** Prove it in a test.
5. **`runner=None` must not disable the default.** Use
   `runner if runner is not None else _run`.
6. **Capability checks must never crash the app** — return "unavailable".
7. **USBGuard needs user permission.** Show the fix:
   `sudo usbguard add-user <you> --devices=list,modify --policy=list`
8. **Dry-run must never claim success** if it wrote nothing.
9. **Never run the dashboard as root.**
10. **Tests must ignore a local `config.toml` and stray `USBGuard_*` env vars.**

## Must have

- Live device detection (udev + polling fallback).
- Trust device permanently / temporarily (with expiry) / revoke / blocklist.
- Explain that VID/PID/serial are **not** cryptographic proof.
- Optional malware scan: ClamAV if installed, else heuristics; quarantine files
  with 0600/0700 and allow restore/delete. A clean scan never means safe.
- Dashboard pages: Overview, Devices, Trusted, Blocked, Alerts, Scans &
  Quarantine, Policies, Reports (JSON/CSV/Markdown).
- Login with sessions, CSRF, rate limiting. No hardcoded passwords. No CDNs.
- Warning before any policy change: you can lock out your own keyboard. Provide
  a tested recovery command.

## The test that decides everything

Add a command:

```bash
./scripts/usbguardian.sh selftest
```

It must run **as a normal user**, and:

1. Create a fake `/sys` tree: a USB stick (`authorized` = `1`), a keyboard.
2. Start the real helper against that tree.
3. Feed both devices through the real policy code.
4. Read the flag **back from disk**, then print:

```
PASS  stick denied, authorized=0
PASS  keyboard allowed, authorized=1
RESULT: PASS
```

Exit non-zero if the stick is still `1`. Paste that output in your report.

## Deliverables

Source, `requirements.txt`, `config.example.toml`, tests, and docs covering
install, architecture, config, limits, troubleshooting, testing, and a manual
real-hardware test plan.

## Be honest

Say what you verified and how. Say what needs root, USBGuard or ClamAV on the
real machine. If you could not test something, write that instead of implying
it works.

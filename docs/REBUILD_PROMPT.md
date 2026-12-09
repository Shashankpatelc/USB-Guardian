# Rebuild prompt — USB Guardian (Linux, zero-trust USB control)

Paste everything below into a fresh session. It is written to avoid the specific
failures that made a previous attempt look complete while doing nothing.

---

## The task

Build a **Linux-only** (Ubuntu, Debian, Kali) USB security application with a web
dashboard. No Windows code, dependencies, or instructions.

**The definition of done is behaviour, not code volume.** A working build must
demonstrate, with captured output pasted in your report, that an inserted
untrusted USB storage device is actually blocked at the OS level — and that a
keyboard, mouse, or hub is never blocked. If nothing on the host can block, the
build must say so on every screen and refuse to imply otherwise.

Stack: Python 3.10+, Flask, SQLite, pyudev, HTML/CSS/vanilla JS (no build step).

### Architecture (non-negotiable)

- Dashboard, database, and all UI run **unprivileged**, as the invoking user.
- All privileged work lives in one small, auditable **helper**: a Unix-socket
  daemon, root, fixed action allow-list, no shell, fixed `PATH`, timeouts,
  port-name validation (`^[0-9]+-[0-9.]+$`) with realpath containment under
  `/sys/bus/usb/devices`, mode 0660 root:`usbguardian`.
- Two enforcement backends, selectable: **USBGuard** (CLI) and **sysfs
  deauthorization** (via the helper). A `null` backend when neither is available.
- Every UI element must distinguish: real OS enforcement, database-only policy,
  and simulated devices. Never blur these.

### The ten things that broke last time — treat as hard requirements

1. **Never invent CLI flags.** Verify every external command against its
   `--help`/man page before use. `usbguard list-devices --brief` does not exist;
   passing it made a healthy daemon report as unreachable. Use plain
   `usbguard list-devices` and parse `<id>: <allow|block|reject> id vid:pid
   serial "..."`.
2. **Fake binaries in tests must reject unknown options**, exit non-zero on
   them, and emit real multi-line output. A permissive fake certified a broken
   command for 179 tests.
3. **A denial must reach a backend.** Evaluating policy and writing a row to
   SQLite is not blocking. On denial: call `backend.deny(device)`, then record
   one of *applied*, *failed* (with the backend's message), or *not available*.
   Never a silent success.
4. **Never enforce against protected devices.** Keyboards, mice, hubs are
   allowed and must be provably never handed to a backend.
5. **Injected defaults must survive `None`.** `def __init__(self, runner=_run)`
   plus a caller passing `runner=None` silently disables everything. Use
   `runner if runner is not None else _run` everywhere.
6. **Capability probes must never raise.** A missing socket, a broken helper, a
   `PermissionError`, or an unexpected exception must degrade to
   `available=False` with a reason and never abort start-up or admin creation.
7. **USBGuard needs explicit user authorisation.** The daemon trusts root. Detect
   the permission failure separately from "daemon down" and print the exact fix:
   `sudo usbguard add-user <you> --devices=list,modify --policy=list`.
8. **The test suite must be hermetic.** Clear ambient `USBG_*` env vars and never
   read a developer's `config.toml` in tests. Otherwise a local setting makes
   tests fail — or pass for the wrong reason.
9. **UI form fields must match backend validation.** If a checkbox posts
   `scan_authorized_devices`, the settings service must accept that key, or
   saving the form fails with a validation error.
10. **Dry-run must never report success.** The helper's `--dry-run` returned
    `True` without writing anything, so the dashboard logged "enforcement
    applied" while the device stayed authorized. Any simulated or dry-run path
    must refuse loudly and be recorded as a failure, never as success.
11. **Refuse to run as root.** If `EUID == 0`, abort with an explanation; root is
    only for the helper. Root-owned data files and a root web process are a
    security downgrade, not a feature.

### Enforcement, honestly

- Support pre-insertion denial (USBGuard rules already loaded) **and**
  post-insertion deauthorization (sysfs). Do not claim zero-millisecond blocking.
- If a device node may already exist, say so.
- Warning the operator can lock themselves out of keyboard/mouse is mandatory
  before any policy change, together with a tested recovery procedure
  (`authorized=1` on every port, plus `usbguard list-rules`/`allow-device`).
- Provide `restore` (undo USBGuard/helper changes) and `stop` commands.

### Malware scanning

- Scan only mounted, readable filesystems; never mount anything yourself.
- Use ClamAV when `clamdscan`/`clamscan` is present, else built-in signature and
  heuristic checks. State that heuristics miss most malware.
- Quarantine with 0700/0600 permissions, random stored names, metadata, SHA-256,
  restore and permanent-delete, refusing symlinks/special files/traversal.
- Report scan failures explicitly. Never say "clean = safe". Hardware trust and
  file safety are separate decisions.

### Dashboard

Overview (counts, alerts, recent events, charts), USB Devices (identity, state,
risk, trust, enforcement, scan, actions), Trusted, Blocked, Alerts (ack/resolve),
Scans & Quarantine, Policies (validated, with help text for every option),
Reports (JSON/CSV/Markdown plus audit trail), Account.

Admin auth for all state changes, server-side sessions, CSRF on every mutation,
`HttpOnly` cookies, idle + absolute timeouts, rate limiting with lockout,
input validation, CSP/`nosniff`/`frame-ancestors`. **No hardcoded credentials.**
No external CDNs or web fonts — inline CSS/SVG/data URIs only, because the
dashboard may be shown inside an iframe on a host with no outbound network.

### Required proof (this is the acceptance test)

Ship a `selftest` command that a reviewer runs as an ordinary user and that
proves the pipeline without root or real hardware. It must:

1. Build a fake sysfs tree with a USB device (`authorized` file containing `1`)
   and a fake `usbguard` binary that **rejects unknown options**.
2. Start the helper as a real process pointed at that tree (give the helper a
   `--sysfs-usb <dir>` option; without such a hook the enforcement path cannot
   be verified without root, which is how a broken helper went unnoticed). It is
   not a privilege bypass: the real `/sys` tree must still require root, and the
   port name must still validate and resolve inside the given directory. Start
   the app against a temp database.
3. Ingest one untrusted storage device and one keyboard.
4. Assert and print: the storage device was denied, the backend was actually
   invoked (append-rule + block-device, or `<port>/authorized` read back as
   `0`), the keyboard was allowed and never sent to the backend, and the events
   table contains `enforcement_applied` for the drive and nothing for the
   keyboard. Read the flag back from disk — do not trust the return value.
5. Print a one-line PASS/FAIL summary and exit non-zero on FAIL.

Also provide, in the same repo: `pytest` unit + integration coverage (policy,
fingerprinting, detection with fake sysfs, authorisation, scanning, quarantine,
API errors, CSRF, helper protocol incl. traversal/oversized/malformed payloads),
`docs/` for install, architecture, configuration, security limitations,
troubleshooting, testing, and a dashboard glossary, plus a **manual real-hardware
test plan** and `config.example.toml`. Run the tests and report the exact output.

### Report back

State plainly which parts are verified and how, which need root/USBGuard/ClamAV
on the target machine, and where the guarantees stop. If you cannot verify
something in your environment, say so instead of implying it works.

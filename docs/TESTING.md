# Testing

## Running the suite

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

or through the launcher:

```bash
./scripts/usbguardian.sh test
```

Expected: **182 passed** in roughly 12 seconds. No root, no real USB hardware,
no USBGuard, no ClamAV required. Every test uses a temporary data directory and
temporary SQLite database.

`conftest.py` clears ambient `USBG_*` variables for every test and builds
configuration with `use_default_file=False`, so a developer's local
`config.toml` (a host binding, a scanner prefix, an enforcement backend) can
never change what the suite exercises.

With coverage:

```bash
.venv/bin/python -m pytest --cov=usbguardian --cov-report=term-missing
```

## What the tests cover

| File | Focus |
| --- | --- |
| `test_fingerprint.py` | Fingerprint stability across bus/device numbers, sensitivity to serial and interfaces, serial-quality classification, collision detection, metadata normalisation |
| `test_policy.py` | Default deny, trust/temporary/expired/pending, blocklist precedence, protected input/hub, composite HID+storage, risk scoring and ceilings, identity rules for permanent trust, separate enforcement reporting |
| `test_detection.py` | sysfs parsing from a fake `/sys` tree, root-hub filtering, block-device mapping with a fake `/sys/block`, polling add/remove diffing, simulated detector labelling, udev event handling and interface filtering, udev→polling fallback, listener isolation |
| `test_authorization.py` | Trust/authorize/revoke/block/unblock service contract, audit and event rows, incomplete-identity refusal, expiry sweep, bounded durations, failed enforcement still recorded, database-only and simulated wording |
| `test_scanning.py` | Built-in heuristics (double extension, ELF, executable bit, hidden autorun, clean media), special-file and symlink refusal, file-count cap, ClamAV parsing (detections, errors, missing binary), engine selection |
| `test_quarantine.py` | 0600/0700 permissions, random stored names, SHA-256 verification, restore permissions and overwrite refusal, delete, symlink/FIFO/size/traversal refusals, budget accounting |
| `test_api.py` | Public health, authentication required, login failures and lockout, CSRF on login and on state changes, security headers (including that framing protection stays on by default and loosens only through `app.allow_embedding`), Host-header rejection, validation error shapes, policy validation and reset, body-size cap, trust/authorize/block flows, alerts, report formats, quarantine confirmation, logout, page rendering |
| `test_integration.py` | Detector → pipeline → policy → alerts; disconnect handling; badUSB alert; authorized scan → quarantine → trust revocation; clean scan keeps trust; scan without mount; quarantine restore/delete audit; monitor auto-scan worker; expiry sweep; report honesty; persistence across instances |
| `test_security.py` | Password hashing/verification/policy, rehash detection, rate limiter, fingerprint/username/duration/ID/mount/port validation, helper actions, traversal refusal, dry-run safety, helper client allow-list |
| `test_regression.py` | Regressions from real runs: control-character normalisation, hub class persistence, protocol/interface byte handling, policy reaching every service, report honesty about database-only enforcement, an explicit `runner=None` falling back to the built-in runner (the Kali/Python 3.14 crash), a fake `usbguard` that rejects unknown options and emits real output (the `--brief` bug), the permission-denied hint, a present-but-unreachable `usbguard` binary, capability probes that raise instead of returning, and automatic denial enforcement (backend reached, protected input/hub never sent, no-backend and failed-backend reporting, disabled via policy, simulated devices excluded) |
| `test_helper_socket.py` | End-to-end `selftest` (real helper process, fixture sysfs, blocked drive, untouched keyboard), live writes to the `authorized` attribute, dry-run honesty, real UNIX-socket round trip against the helper: unknown action, malformed and oversized payloads, socket-path traversal, and USBGuard rule construction |
| `test_database.py` | Schema and constraints, trust upsert semantics, expiry only for expired rows, alert dedupe and lifecycle, event series, scan status map, settings, audit detail, device upsert, configuration defaults/validation/parsing, secret-key handling |
| `test_regression.py` | Bugs found while building: metadata normalisation, interface persistence so a disconnected hub stays protected, backend resolution, live policy propagation |
| `test_helper_socket.py` | Helper protocol over a real Unix socket: round trip, traversal and unknown-action refusal, malformed/oversized requests, USBGuard rule construction (no rule injection) |

## How privileged and hardware code is faked

* **udev**: `_FakeMonitor` / `_FakeUdevDevice` objects are injected directly into
  `UdevDetector._run_udev`, so the event loop and filters are exercised without
  netlink.
* **sysfs**: a miniature `/sys/bus/usb/devices` tree is written into `tmp_path`
  and read by the real `SysfsResolver`. Block devices use real symlinks.
* **Enforcement**: `FakeEnforcementBackend` records allow/deny calls and can be
  set to fail, which is how "trusted in the database, not enforced by the OS" is
  tested.
* **ClamAV**: a fake `subprocess.run` returns realistic `FOUND` / error output;
  `shutil.which` is patched.
* **Helper**: `scripts/usbguardian_helper.py` is imported and driven directly in
  dry-run and live modes against a fake sysfs tree — including traversal attempts.
* **Flask**: `app.test_client()` with `USBG_ALLOW_ANY_HOST=1`; CSRF tokens are
  read from the session or the rendered page.

## What is *not* covered by automated tests

* Real udev netlink behaviour on real hardware.
* USBGuard's actual CLI responses and polkit authorisation.
* Real ClamAV signature quality and timing.
* Filesystem quirks of FAT/exFAT/NTFS (permissions, case sensitivity).
* Desktop automounters (GNOME/KDE) and where they mount removable media.
* Concurrent load and very large filesystems.

Those are covered by the manual plan in [MANUAL_TEST_PLAN.md](MANUAL_TEST_PLAN.md).

## Continuous integration

Any runner with Python 3.10+ works:

```yaml
- uses: actions/checkout@v4
- uses: actions/setup-python@v5
  with: { python-version: "3.11" }
- run: pip install -r requirements-dev.txt
- run: python -m pytest -q
```

No services, no privileged containers, no hardware required.

## Interpreting failures

| Symptom | Likely cause |
| --- | --- |
| `ConfigError: configuration file not found` | a test passed an explicit, non-existent config path (intended behaviour) |
| `401 authentication_required` in an API test | the login helper was not called, or the session expired |
| `403 permission_denied` with "CSRF" | the request omitted `X-CSRF-Token` (use `api_headers`) |
| Timing-sensitive detector tests fail on a loaded machine | polling intervals are small; re-run, or raise the sleeps in `test_detection.py` |
| `sqlite3.OperationalError: database is locked` | a leftover process is using the same database file; tests use `tmp_path`, so this indicates a stray server |

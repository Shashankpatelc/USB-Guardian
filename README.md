# USB Guardian

Zero-trust USB security and monitoring for **Linux** (Ubuntu, Debian, Kali),
with a web dashboard.

USB Guardian watches USB devices as they are plugged in and out, fingerprints
them, applies a default-deny policy, scans authorized storage for malware,
quarantines what it finds, and records everything in an audit trail. It is
explicit about the difference between a decision it *recorded* and a decision the
kernel actually *enforces*.

## Prove it works (no root, no hardware)

```bash
./scripts/usbguardian.sh selftest
```

It starts the real helper against a fixture sysfs tree, runs one untrusted USB
stick and one keyboard through the real policy pipeline, then reads back the
kernel attribute the OS actually uses:

```
  PASS  OS-level block applied: port 1-3 authorized=0 (expected 0)
  PASS  keyboard untouched: port 1-4 authorized=1 (expected 1)
RESULT: PASS — 10 checks; a denied device was blocked at the OS level
```

That is the enforcement path proven end to end as an ordinary user. It does not
prove `/sys` on **your** machine is writable by your user — real blocking needs
the helper installed (see [INSTALL.md](docs/INSTALL.md)) or USBGuard rules.

```
   ┌──────────────────────────── unprivileged ────────────────────────────┐
   │  Flask dashboard  ──  services  ──  policy engine  ──  SQLite         │
   │        ▲                  │                                          │
   │        │            udev / sysfs polling                             │
   └────────┼──────────────────┼──────────────────────────────────────────┘
            │                  │ optional, explicit, audited
            │          ┌───────▼────────┐        ┌──────────────────────┐
            │          │ USBGuard daemon│  or    │ privileged helper    │
            │          │  (root, rules) │        │ (root, sysfs only)   │
            │          └───────┬────────┘        └──────────┬───────────┘
            │                  └────────── kernel USB stack ┘
            └── browser on localhost
```

## What it does

| Area | Behaviour |
| --- | --- |
| Detection | Real-time via udev (pyudev), with a sysfs polling fallback. Every event records which source produced it. |
| Identity | VID, PID, serial, interface classes, firmware revision and a stable fingerprint. Missing/generic serials, serial collisions and composite HID+storage devices are flagged. |
| Policy | Default-deny for unknown devices. Keyboards, mice and hubs are protected so you cannot lock yourself out. Permanent trust, temporary authorization with expiry, revocation, explicit blocklist. |
| Enforcement | Denied devices are pushed to USBGuard or an explicitly configured sysfs helper automatically (`policy.auto_enforce_denials`). With no backend, policy is **database-only** — and the UI says so on every page and every event. |
| Scanning | ClamAV when installed (clamdscan/clamscan), plus built-in heuristics that always run. Files are quarantined with 0600 permissions and a verified SHA-256. |
| Response | A malware finding restricts a previously trusted device (trust and file safety are separate decisions), raises an alert and is audited. |
| Dashboard | Overview with charts, devices, trusted, blocked, alerts, scans/quarantine, policy, reports (JSON/CSV/Markdown) and an audit trail. |
| Security | Administrator authentication with PBKDF2-SHA256, secure session cookies, CSRF protection on every state change, strict CSP, input validation, login throttling. No default credentials. |

## Quick start (Ubuntu / Debian / Kali)

```bash
git clone <this repository> USB-Guardian
cd USB-Guardian
./scripts/usbguardian.sh start
```

The launcher:

1. checks that you are on a supported distribution and have Python 3.10+,
2. creates `.venv/` and installs Flask and pyudev **for your user only**,
3. copies `config.example.toml` to `config.toml` (mode 0600),
4. asks whether to create the administrator account (there is no default one),
5. starts the dashboard and monitor, and opens `http://127.0.0.1:8770`,
6. explains the input-lockout risk and *asks* before any privileged setup.

Stop it, and see how to restore normal USB behaviour:

```bash
./scripts/usbguardian.sh stop
./scripts/usbguardian.sh restore     # prints the root steps; changes nothing
```

Other commands: `status`, `restart`, `setup`, `check`, `simulate`, `test`.

### Demo without hardware

Containers and CI machines have no USB bus. To see the dashboard populated with
clearly-labelled simulated devices:

```bash
# config.toml: [detector] allow_simulation = true
./scripts/usbguardian.sh simulate
```

Simulated devices are marked `simulated` everywhere, and their enforcement is
reported as "no OS change".

## Requirements

| Component | Required | Purpose |
| --- | --- | --- |
| Python 3.10+ | yes | runtime |
| Flask 3.x, pyudev | yes (installed by the launcher) | dashboard, udev monitoring |
| `usbguard` | optional | pre-insertion / reactive kernel-level enforcement |
| `clamav`, `clamav-daemon` | optional | real signature scanning (otherwise heuristics only) |
| systemd | optional | keep the privileged helper running |
| root | optional | only for the helper and for USBGuard administration |

`apt` commands (all optional):

```bash
sudo apt install usbguard            # kernel-level USB authorization
sudo apt install clamav clamav-daemon && sudo freshclam
```

## Privileges: what needs root

| Feature | Needs root? | Notes |
| --- | --- | --- |
| Detect devices, fingerprint, policy, dashboard | **no** | the whole application, unprivileged |
| Scan mounted media with ClamAV | no | reads files the dashboard user can read |
| Quarantine / restore / delete files | no | writes only inside `data/quarantine` |
| sysfs authorization (`authorized` = 0/1) | **yes** | via `scripts/install_helper.sh` |
| USBGuard administration | **yes** | `usbguard` CLI authorises via polkit/root |

The dashboard never runs as root. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Read this before relying on it

* **Fingerprints are not cryptographic identity.** Serial numbers can be absent,
  generic or cloned. A matching fingerprint means "same descriptor set", not
  "same physical device".
* **Database-only policy is not enforcement.** Without USBGuard or the helper,
  the OS still exposes every device; USB Guardian records intent.
* **No zero-millisecond guarantee.** A deny rule already loaded in USBGuard stops
  authorisation during enumeration, before the block-device node exists. Blocking
  a device that is already plugged in is reactive: there is a window between
  insertion and deauthorization.
* **A clean scan is not a safe device.** Scanners miss malware, and firmware-level
  attacks are outside the scope of file scanning.
* **Input lockout is a real risk.** Read [docs/RECOVERY.md](docs/RECOVERY.md)
  before changing system USB policy. The tested recovery procedure is there.

## Documentation

| Document | Contents |
| --- | --- |
| [docs/INSTALL.md](docs/INSTALL.md) | installation, dependencies, USBGuard, ClamAV, helper, systemd |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | modules, data flow, privilege separation, request lifecycle |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | every configuration key |
| [docs/GLOSSARY.md](docs/GLOSSARY.md) | every dashboard term, badge, button and option |
| [docs/SECURITY.md](docs/SECURITY.md) | threat model, controls, and honest limitations |
| [docs/RECOVERY.md](docs/RECOVERY.md) | input-lockout recovery, restoring normal USB behaviour |
| [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | symptoms, causes, fixes |
| [docs/TESTING.md](docs/TESTING.md) | test suite and how to run it |
| [docs/MANUAL_TEST_PLAN.md](docs/MANUAL_TEST_PLAN.md) | hardware test plan |
| [docs/DASHBOARD_TERMS.md](docs/DASHBOARD_TERMS.md) | page-by-page explanation of the UI |

## Testing

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q          # 182 tests, ~12 s, no root, no hardware
./scripts/usbguardian.sh test          # same, via the launcher
```

## Project layout

```
usbguardian/
  core/        models, fingerprinting, policy engine, risk, config (pure Python)
  linux/       udev + sysfs discovery, mounts, USBGuard/sysfs enforcement, helper client
  security/    passwords, validation, rate limiting, scanners, quarantine
  database/    schema + repositories (all SQL lives here)
  services/    orchestration: devices, trust, scans, policy, reports, monitor
  api/         Flask app factory, page routes, JSON API, session/CSRF
  templates/   Jinja templates (auto-escaped, strict CSP, no inline script)
  static/      CSS and a dependency-free JS client
scripts/       launcher, privileged helper, helper installer
tests/         pytest unit, integration and regression tests
docs/          the documentation listed above
```

## License

MIT. Provided as-is: an aid to defence in depth, not a guarantee of security.

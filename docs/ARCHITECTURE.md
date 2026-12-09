# Architecture

## Goals

1. **One unprivileged process** for everything the operator sees and configures.
2. **Privilege isolation**: the only root code is a small helper with a fixed,
   auditable command set (or USBGuard, which is already root and well-known).
3. **Honest reporting**: every screen distinguishes a database decision from a
   kernel-level action, and simulated data from real hardware.
4. **Testability**: no layer imports Flask, SQLite, udev and ClamAV at once, so
   the security-relevant logic can be tested with no hardware and no root.

## Layers

```
            ┌──────────────────────────────────────────────┐
  browser → │ api/  (Flask: pages, JSON API, session, CSRF) │
            └───────────────┬──────────────────────────────┘
                            │ calls
            ┌───────────────▼──────────────────────────────┐
            │ services/  (device, trust, scan, policy,     │
            │              report, monitor, auth)          │
            └───┬───────────┬───────────┬───────────┬──────┘
                │           │           │           │
      ┌─────────▼──┐ ┌──────▼─────┐ ┌───▼──────┐ ┌──▼──────────┐
      │ core/      │ │ database/  │ │ linux/   │ │ security/   │
      │ policy,    │ │ schema +   │ │ udev,    │ │ passwords,  │
      │ fingerprint│ │ repos      │ │ sysfs,   │ │ validation, │
      │ risk, conf │ │ (SQL only) │ │ USBGuard │ │ scanner,    │
      │ (pure)     │ │            │ │ mounts   │ │ quarantine  │
      └────────────┘ └────────────┘ └──────────┘ └─────────────┘
```

Dependency rule: `core` depends on nothing inside the project; `linux`,
`database` and `security` depend on `core`; `services` depends on all of them;
`api` depends on `services`. Nothing imports `api`.

### `core` — pure domain logic

* `models.py` — `USBDevice`, `DeviceInterface`, `TrustRecord`, `Alert`,
  `ScanResult`, `QuarantinedFile`, enums (`TrustState`, `EnforcementLevel`, ...).
  Firmware metadata is normalised on construction (`normalize_text`,
  `normalize_hex_id`) because it is untrusted input.
* `fingerprint.py` — `USBG-FPv1`. Inputs: VID, PID, serial (when usable),
  sorted interface class/subclass/protocol triples, bcdDevice, and the port path
  **only when there is no usable serial**. Bus/device numbers, mount points and
  timestamps are excluded because they change on every replug.
* `policy.py` — `evaluate_device()` returns a `PolicyDecision`
  (`action`, `reason`, `enforcement`, `risk`, `warnings`). Order: blocklist →
  protected input/hub → trust records → composite HID+storage → default deny.
* `risk.py` — additive 0–100 heuristic score with named signals.
* `config.py` — TOML parsing with strict validation; the only place that reads
  `config.toml` and `USBG_*` environment variables.

### `linux` — kernel-facing code

* `sysfs.py` — `SysfsResolver` reads `/sys/bus/usb/devices` (no root);
  `BlockDeviceResolver` maps USB mass-storage interfaces to `/dev` nodes and
  mount points.
* `detector.py` — `UdevDetector` (pyudev netlink, one thread, falls back to
  polling if netlink is unavailable), `PollingDetector` (sysfs diffing) and
  `SimulatedDetector` (labelled test data). All three emit the same
  `DetectionEvent` with a `source` of `udev`, `poll` or `simulated`.
* `enforcement.py` — `USBGuardBackend`, `SysfsBackend`, `NullBackend` and the
  `EnforcementManager` that selects one. `Capabilities` is what the UI displays.
* `mounts.py` — reads `/proc/self/mounts`; never mounts anything.
* `helper_client.py` — Unix-socket client for the privileged helper, with a
  fixed action allow-list and strict response validation.

### `security`

* `passwords.py` — PBKDF2-HMAC-SHA256 (260 000 iterations, 16-byte salt),
  `hmac.compare_digest` verification, password policy.
* `validation.py` — fingerprints, usernames, durations, port paths, mount
  points, serials, labels; every validator returns a `ValidationResult` with
  **all** problems.
* `ratelimit.py` — in-process sliding-window limiter for logins and expensive
  actions.
* `scanner.py` — `ClamAVScanner` (clamdscan preferred, clamscan fallback) and
  `BuiltinScanner` (double extensions, executable bits, ELF/MZ content, script
  payloads in documents, hidden root executables). Both return a structured
  result, never an exception per file.
* `quarantine.py` — moves files into `data/quarantine/files` (directory 0700,
  files 0600), random stored names, SHA-256 verified before and after, refuses
  symlinks/special files/oversized files, explicit restore and delete.

### `database`

`schema.sql` defines `devices`, `trust`, `events`, `alerts`, `scans`,
`quarantine`, `settings`, `admins`, `audit_log`. `db.py` owns connections
(one per operation, WAL, `BEGIN IMMEDIATE` for writes). `repositories.py`
contains every SQL statement in the project. Additive migrations run on start
(`_migrate`) so an earlier database keeps working.

### `services`

* `device_service.py` — the pipeline: fingerprint → trust → collisions → risk →
  decision → persist → event → alerts. Also rebuilds records for disconnected
  devices from persisted interfaces.
* `trust_service.py` — trust, temporary authorization, revoke, block, unblock.
  Each action returns a `TrustActionResult` with `enforcement.applied` and
  `enforcement.message`, so "trusted in the database but not enforced by the OS"
  is a visible state, never a silent one.
* `scan_service.py` — finds a safe mount, selects engines, records the scan,
  quarantines findings, applies the threat response (revoke/block) as a separate
  step, raises alerts and always attaches the limitations of the result.
* `monitor.py` — detector callbacks → pipeline; a single worker thread queues
  auto-scans and retries mounting for ~12 s before reporting that nothing could
  be scanned. `tick()` expires temporary authorizations.
* `policy_service.py` — validates policy overrides, persists them under
  `settings`, audits the diff and exposes them to the rest of the app.
* `report_service.py` — builds JSON/CSV/Markdown reports and the chart series.
* `auth_service.py` — administrator creation, login throttling (in-memory plus a
  persistent failed-attempt counter), password change.

### `api`

`app.py` has the factory and an explicit `AppState` service container.
`routes_pages.py` renders HTML only; `routes_api.py` is the JSON API. All state
changes go through `admin_api`, which requires a session **and** a CSRF token.

## Request lifecycle

```
GET /devices
  → before_request: Host check → load_session_admin (lifetime + idle timeout)
  → login_required
  → DeviceService.list_records() → SysfsResolver.scan() → evaluate_device() per device
  → Jinja template (auto-escape, CSP-friendly, no inline JS)
  → after_request: security headers, Cache-Control: no-store for /api and /login

POST /api/devices/<fp>/trust
  → before_request
  → admin_api: session? CSRF token matches (hmac.compare_digest)?
  → fingerprint validated → TrustService.grant_trust()
      → policy check (complete identity required)
      → trust row written
      → backend.allow(device)  (USBGuard / helper / no-op)
      → event + audit row
  → {"data": {..., "enforcement": {"applied": true|false, "message": "..."}}}
```

## Device state machine

```
                  ┌─────────────┐   admin trust (identity complete)
   insertion ───► │  untrusted  │ ────────────────────────────────► trusted
                  │  (default)  │                                    │
                  │             │   temporary authorization          │ revoke
                  │             │ ──────────────► temporary ────────┤
                  │             │      (expiry sweep)  │            ▼
                  │             │ ◄────────────────────┘        untrusted
                  │             │
                  │             │   admin block (always wins)
                  │             │ ─────────────────────────────► blocked
                  └─────────────┘                                    │
                                                    unblock ─────────┘
                                                  (returns to untrusted, never trusted)
```

Independent of trust: **enforcement** may be `usbguard`, `sysfs`, `none` or
`simulated`. A device can be `blocked` and `enforcement: none` at the same
time — the UI shows both, side by side, because that is the truth.

## Privilege separation

```
 dashboard (your user)                     helper (root, systemd)
 ─────────────────────                     ──────────────────────
 opens /run/usbguardian/helper.sock  ──►   validates the port name
 (group usbguardian, mode 0660)            resolves it inside the real sysfs USB tree
                                            writes "0" or "1" to .../authorized
                                            verifies by reading the file back
                                            replies {ok, verified, message}
```

The helper (`scripts/usbguardian_helper.py`) accepts exactly six actions:
`status`, `authorize`, `deauthorize`, `recover_all`, `usbguard_status`,
`usbguard_apply`. It builds USBGuard rules itself from validated 4-hex-digit
IDs (the client cannot inject rule text), runs commands without a shell, and
refuses to replace a stale socket. Its systemd unit applies `NoNewPrivileges`,
`ProtectSystem=strict`, `RestrictAddressFamilies=AF_UNIX`,
`MemoryDenyWriteExecute` and a minimal capability set.

## Threading model

* Flask's threaded development server handles requests; SQLite connections are
  per-operation, so there is no shared connection.
* One detector thread (udev poll loop or sysfs polling loop).
* One scan worker thread consuming a bounded queue (50 items).
* Expiry of temporary authorizations runs from the monitor's `tick()` and on
  every device evaluation.

## Why the dashboard is loopback-only by default

Binding to `127.0.0.1` plus a Host-header check blunts DNS-rebinding and
drive-by attacks against a dashboard that can authorize devices. Exposing it
requires an explicit `app.host` change (or `USBG_TRUSTED_HOSTS`), and should be
combined with TLS and `session.cookie_secure = true`.

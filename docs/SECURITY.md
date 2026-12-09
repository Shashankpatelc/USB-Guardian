# Security model

This document states what USB Guardian protects against, what it does not, and
why. Every limitation here is also visible in the dashboard, because a security
tool that overstates itself is worse than no tool.

## Threat model

### In scope

| Threat | Control |
| --- | --- |
| Unknown or malicious USB storage being mounted | Default-deny policy; volatile trust; alerts |
| "badUSB" devices that present as keyboard + storage | Composite HID+storage rule denies them and raises a high alert |
| Cloned or serial-less hardware being silently trusted | Identity-quality checks; permanent trust requires a complete identity; collisions flagged |
| Malware on an otherwise trusted stick | Scanning on mount, quarantine, trust revocation after detection |
| Unauthorized dashboard use | Administrator login, session lifetime, CSRF, login throttling |
| A web page in your browser attacking the dashboard | Loopback bind, Host check, `SameSite=Strict` cookies, CSRF tokens, strict CSP |
| Tampering with the audit trail through the UI | Append-only audit table, no delete endpoint, every action attributed |
| A compromised unprivileged dashboard escalating | Root actions are limited to the helper's six commands; no shell; validated paths |

### Out of scope

* **Firmware attacks and device-internal compromise.** A device can reflash
  itself after passing every check. USB Guardian can only observe what the
  device reports and what appears on the filesystem.
* **A root attacker.** Root can disable the monitor, edit the database, or
  rewrite the helper. Code signing and remote logging are not implemented.
* **Physical attackers** who can unplug the machine or boot from other media.
* **Insider misuse by an administrator** of the dashboard itself.
* **Network attackers** — the dashboard is not designed for internet exposure.
  If you expose it, you own the TLS termination, the firewall and the proxy
  configuration; add `session.cookie_secure = true` and a trusted host list.
* **Kernel or USBGuard vulnerabilities.** We call them; we do not audit them.

## Identity is not authentication

A USB descriptor contains no secret. VID/PID pairs are public, serial numbers are
often absent (`0000`, `1234567890`, `unknown`), and cheap devices ship with the
same serial in bulk. Therefore:

* fingerprints are described as **descriptive, not cryptographic**;
* permanent trust requires a complete identity (VID, PID, interfaces and a
  non-generic serial) and is rejected otherwise — use temporary authorization;
* serial collisions across devices raise an alert and add risk;
* an incomplete identity is always allowed to be *temporarily* authorized, with
  a warning, because that is the safe operational answer for cheap hardware.

## Enforcement honesty

`EnforcementLevel` is stored and displayed separately from the policy decision:

| Level | Meaning |
| --- | --- |
| `usbguard` | The USBGuard daemon holds authorization. Rules loaded before insertion can deny a device before its block-device node exists. |
| `sysfs` | The privileged helper writes `0`/`1` to `.../authorized`. Always reactive relative to insertion. |
| `none` | Database-only. The OS still exposes the device. |
| `simulated` | Test/demo data. No OS change at all. |

There is **no zero-millisecond guarantee**. The accurate claim:

> Pre-insertion denial is possible only when a deny rule already exists in
> USBGuard (or the kernel's default authorization is restrictive). Blocking a
> device that is already plugged in takes effect when the driver is unbound,
> which is after insertion.

The dashboard shows the enforcement level in the sidebar, on every device row and
in every export, and tells you when an action succeeded in the database but not
in the kernel.

## Authentication and sessions

* No default account and no password in the source tree. The first administrator
  is created interactively (`scripts/usbguardian.sh setup`) or via the one-time
  `/setup` page, which is only reachable while zero administrators exist.
* PBKDF2-HMAC-SHA256, 260 000 iterations, 16-byte random salt, stored as
  `pbkdf2_sha256$iterations$salt$hash`. Verification uses `hmac.compare_digest`.
* Weak passwords are rejected (length, character classes, common-password list,
  username reuse); hashes are re-computed automatically when the iteration count
  is raised.
* Login failures return the same message for unknown users and wrong passwords
  (no account enumeration). Five failures trigger a lockout; the in-memory limiter
  adds per-IP throttling. Both are per-process — a restart clears the in-memory
  layer, and there is no shared state between multiple dashboards.
* Sessions are signed cookies containing only the admin name, a random session
  id and timestamps. `HttpOnly`, `SameSite=Strict`, `Secure` when configured.
  Absolute lifetime (30 min) and idle timeout (10 min) are enforced on every
  request; the session id and CSRF token are regenerated on login.
* The Flask secret key is random, generated on first start and stored 0600 in the
  data directory (or supplied via `USBG_SECRET_KEY`).

## Web protections

* **CSRF**: a random token in the session must match `X-CSRF-Token` (fetch) or
  `_csrf` (form) for every non-GET request, compared with
  `hmac.compare_digest`. Login and setup are protected too.
* **XSS**: Jinja autoescaping everywhere, no `|safe`, no inline script or style,
  all dynamic text inserted with `textContent`, device strings normalised.
* **Content Security Policy**: `default-src 'self'` with no `unsafe-inline` and
  no external origins; the dashboard works offline.
* **Clickjacking**: `frame-ancestors 'none'` and `X-Frame-Options: DENY`.
  The opt-in `app.allow_embedding` switch removes both and relaxes the session
  cookie to `SameSite=Lax` so a preview pane can frame the dashboard. That is a
  deliberate, documented hole: use it only for local previews, never on a
  deployment that holds real trust decisions.
* **MIME sniffing**: `X-Content-Type-Options: nosniff`.
* **Caching of sensitive pages**: `Cache-Control: no-store` for `/api/*` and the
  login flow.
* **Host header / DNS rebinding**: requests whose `Host` is not loopback (or an
  explicitly configured host) are rejected with 400.
* **Input validation**: every JSON body, path parameter and query string is
  validated; fingerprints must match `fp1:<64 hex>`; durations, IDs, mount points
  and port paths have explicit bounds; request bodies are capped at 256 KiB.
* **Rate limiting**: login (per IP and username) and costly endpoints.
* **SQL injection**: all statements are parameterised; no string-built SQL.
* **Command injection**: no shell anywhere; subprocesses use fixed binary paths
  and fixed argument lists.
* **Path traversal**: quarantine names and restore paths are validated; the
  helper rejects port names containing `/` or `..` and re-checks the resolved
  path against the sysfs tree.

## Malware scanning limitations

* Signature scanning only sees **files**. Firmware attacks, bootkits in the
  device controller and attacks that never write files are invisible to it.
* ClamAV is optional. Without it, only the built-in heuristics run, and the UI
  says "limited". Heuristics flag *file types and layouts* — a truly malicious
  script with a benign name can pass.
* Scans read files as the unprivileged dashboard user: unreadable files are
  skipped and reported, not assumed clean.
* A scanner error is reported as `error`, never converted into `clean`.
* Quarantine is containment, not encryption. An administrator with root can
  recover the bytes; the pre-delete overwrite is a courtesy, not a secure erase
  (and is meaningless on SSDs or copy-on-write filesystems).
* "Trust last seen" and "file scan result" are separate columns on purpose. A
  device can be trusted and unclean at the same time; the response to a finding
  is a separate, audited action.

## Privilege separation details

* The dashboard rejects `os.geteuid() == 0` only by convention (it warns loudly
  in the UI); running it as root is supported but discouraged.
* The helper runs as root, reachable only through a Unix socket owned by group
  `usbguardian` (mode 0660). Membership in that group is equivalent to
  authorizing or deauthorizing USB ports — grant it deliberately.
* The helper builds USBGuard rules itself; the client cannot pass rule text.
* The helper's systemd unit sets `NoNewPrivileges=yes`, `PrivateTmp=yes`,
  `ProtectHome=yes`, `ProtectSystem=strict`, `RestrictAddressFamilies=AF_UNIX`,
  `RestrictNamespaces=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`
  and a minimal capability set. It is ~350 lines of dependency-free Python so it
  can be reviewed in one sitting.

## Audit trail

Every state-changing action writes an `audit_log` row: timestamp, actor, action,
target, outcome, JSON detail and source IP. The API exposes no way to modify or
delete audit rows. Exports are themselves audited. The trail is local; if you
need tamper-evidence beyond a local SQLite file, ship it to a remote syslog or
append-only store — this project does not do that for you.

## Deliberate non-features

* No remote or cloud component, no telemetry, no external font/CDN requests.
* No automatic mounting of untrusted media (that would move the attack surface
  into the privileged path).
* No automatic deletion of files (destructive actions are administrator-only).
* No "block all USB" button that can lock you out of your own machine.

## Reporting a problem

This is a demonstration-grade project delivered with source. If you deploy it,
review `usbguardian/security/`, `scripts/usbguardian_helper.py` and the systemd
unit first, and treat the helper socket's group as a privileged group.

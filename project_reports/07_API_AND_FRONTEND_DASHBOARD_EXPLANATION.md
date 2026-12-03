# 07 — REST API Blueprints (`usb_guardian/api/`) & Frontend Dashboard (`templates/` & `static/`)

---

## 1. Authentication & REST API Layer (`usb_guardian/api/`)

### 1.1 Administrator Session Security (`usb_guardian/api/__init__.py`)
- **Timing-Safe Credential Check (`auth_login`):** Compares submitted username and password against `ADMIN_USERNAME` and `ADMIN_PASSWORD` using Python's `hmac.compare_digest()`, preventing timing side-channel attacks.
- **Route Protection (`@admin_required`):** Decorator applied to **every state-changing endpoint**. Unauthenticated `POST`/`PUT` requests receive `HTTP 401` JSON (`{"error": "Administrator authentication required...", "authenticated": false}`), causing the frontend to open the Administrator Sign-In modal automatically.
- **Audit Attribution:** Every login success, login failure, logout, device approval, block, policy edit, quarantine action, and report export logs the administrator identity and client IP (`X-Forwarded-For` / `remote_addr`).

### 1.2 Complete REST API Endpoint Reference

| Method & Endpoint | Auth | Module | Purpose |
|---|---|---|---|
| `GET /api/health` | Public | `__init__.py` | Service health & active OS/pre-`/dev/sdb` runtime capabilities |
| `GET /api/auth/session` | Public | `__init__.py` | Check current admin session status |
| `POST /api/auth/login` | Public | `__init__.py` | Authenticate administrator & issue signed session cookie |
| `POST /api/auth/logout` | Public | `__init__.py` | Destroy administrator session |
| `GET /api/dashboard/summary` | Public | `dashboard_routes.py` | KPI metrics, chart distributions, recent events & alerts |
| `GET /api/notifications` | Public | `dashboard_routes.py` | Recent real-time notification feed |
| `GET /api/devices` | Public | `device_routes.py` | List enriched USB devices + OS capabilities |
| `POST /api/devices/refresh` | Public | `device_routes.py` | Poll active OS USB bus & update connections |
| `POST /api/devices/<fp>/authorize` | **Admin** | `device_routes.py` | Grant `permanent` or `temporary` trust + enforce + scan |
| `POST /api/devices/<fp>/block` | **Admin** | `device_routes.py` | Blocklist device + enforce OS block |
| `POST /api/devices/<fp>/revoke` | **Admin** | `device_routes.py` | Revoke trust/block (revert to Default-Deny `unknown`) |
| `POST /api/devices/<fp>/disconnect`| **Admin** | `device_routes.py` | Mark device disconnected |
| `POST /api/devices/simulate` | **Admin** | `device_routes.py` | Trigger one of the 5 Simulation Testbench scenarios |
| `POST /api/devices/recovery` | **Admin** | `device_routes.py` | Run emergency HID/USBSTOR recovery |
| `GET /api/security/alerts` | Public | `security_routes.py` | List security alerts (filterable by `status` & `severity`) |
| `POST /api/security/alerts/<id>/acknowledge` | **Admin** | `security_routes.py` | Mark alert `acknowledged` |
| `POST /api/security/alerts/<id>/resolve` | **Admin** | `security_routes.py` | Mark alert `resolved` |
| `GET /api/security/scans` | Public | `security_routes.py` | List malware scan history |
| `POST /api/security/scan` | **Admin** | `security_routes.py` | Trigger on-demand malware scan on a device path |
| `GET /api/security/quarantine` | Public | `security_routes.py` | List quarantined files & SHA-256 digests |
| `POST /api/security/quarantine/<id>/restore` | **Admin** | `security_routes.py` | Restore quarantined file to approved path |
| `POST /api/security/quarantine/<id>/delete` | **Admin** | `security_routes.py` | Permanently purge quarantined file & manifest |
| `GET /api/policies` | Public | `policy_routes.py` | List all 11 Zero-Trust policies |
| `PUT /api/policies/<key>` | **Admin** | `policy_routes.py` | Validate & update policy setting + audit log |
| `GET /api/reports` | Public | `report_routes.py` | Analytics snapshot & list of generated report files |
| `POST /api/reports/generate` | **Admin** | `report_routes.py` | Generate `json`, `csv`, or `md` report in `reports/` |
| `GET /api/reports/download/<name>`| Public | `report_routes.py` | Safely download a generated report attachment |

---

## 2. Frontend Jinja2 HTML Templates (`templates/`)

1. **`base.html`**: Master SOC layout with sidebar navigation, live alert badge counter, active OS platform & monitor status footer, topbar status badges (`Default Deny Mode`, `Pre-/dev/sdX Kernel Gate Active`, `Kernel Enforcement Ready` vs `DB Policy Mode`), `Scan Hardware Bus` & `Input Recovery` buttons, **Administrator Sign-In Modal**, and **Device Authorization Modal** (which automatically warns and switches to `Temporary` when `has_complete_identity` is `False`).
2. **`dashboard.html`** (`/`): Executive overview displaying Enforcement Transparency banner, interactive 5-button Simulation Testbench, 5 KPI cards, SVG Trust Distribution Donut Chart, SVG Hardware Risk Profile Bar Chart, Recent USB Devices table, and Live Security Event Stream with millisecond latencies.
3. **`devices.html`** (`/devices`): Full hardware inventory showing `VID:PID`, `Serial`, `Device Node` (displaying `Blocked Pre-/dev/sdX (Port <bus_port>)` when held at `authorized=0` before block device creation), `Mount Point`, human-readable capacity, truncated SHA-256 fingerprint, USB interface class badges, risk score & primary anomaly reason, trust status, honest OS enforcement badge, file scan badge, and action buttons (`Authorize`, `Scan Files`, `Block`, `Revoke`).
4. **`trusted_devices.html`** (`/trusted-devices`): Registry of `Permanent`, `Temporary` (with UTC expiry), and `Restricted (Malware Flag)` devices alongside their separate file scan status.
5. **`blocked_devices.html`** (`/blocked-devices`): Explicit blocklist showing block reason, severity, actor, timestamp, and `Unblock (Return to Unknown)` button.
6. **`security_alerts.html`** (`/alerts`): Incident queue with severity pills (`CRITICAL`, `HIGH`, `MEDIUM`), full descriptions, and `Acknowledge` / `Resolve` workflow buttons.
7. **`scan_results.html`** (`/scans`): Displays active scanner engine badge (`ClamAV` vs `Static Signature + Heuristics`), **Quarantined Threat Artifacts Vault** (`Isolated (0400)` status, SHA-256 hashes, `Restore` & `Purge` buttons), and Scan Execution History table.
8. **`policies.html`** (`/policies`): Interactive toggle checkboxes and inputs for all 11 Zero-Trust policies plus the ready-to-deploy **Linux `USBGuard` Safe Baseline Policy** block for `/etc/usbguard/rules.conf`.
9. **`reports.html`** (`/reports`): Evaluation metrics (`Mean Evaluation Latency`, `OS-Level Enforced`, `Infected Scans Caught`), one-click `JSON` / `CSV` / `Markdown` report generators, downloadable report list, and live **Administrative Audit Trail** table.

---

## 3. Static Assets (`static/`)

- **`static/css/style.css`, `dashboard.css`, `responsive.css`:** High-contrast dark-slate SOC theme (`#0b1120` / `#162033`), color-coded semantic badges (emerald = trusted/clean/OS-enforced, cyan = temporary/policy-DB, amber = unknown/warning, crimson = blocked/critical/infected, purple = simulated), and responsive mobile/tablet breakpoints (`1024px`, `820px`).
- **`static/js/dashboard.js` (`window.USBGuardian`):** Central `apiRequest()` wrapper using relative URLs (automatically opening the Sign-In modal on `HTTP 401`), session login/logout handlers, emergency input recovery, and toast notification popups.
- **`static/js/devices.js` (`window.USBDevices`):** Handles authorization modal state, permanent vs. temporary duration toggling, `submitAuthorize`, `blockDevice`, `revokeDevice`, `refreshHardware`, `simulateScenario`, and `scanDevice`.
- **`static/js/alerts.js` (`window.USBSecurity`):** Handles alert acknowledgement/resolution, quarantine restore/purge, live policy updates (`PUT /api/policies/<key>`), and report generation.
- **`static/js/charts.js` (`window.USBCharts`):** Zero-dependency client-side **SVG Donut Chart** (`renderDonutSummary`) and **Horizontal Progress Bar Chart** (`renderHorizontalBarChart`) — works 100% offline on air-gapped security workstations without external CDNs.

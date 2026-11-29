# 02 — Core Zero-Trust Security Engine (`usb_guardian/core/`) Code Explanation

The `usb_guardian/core/` package is completely operating-system-independent. It implements device identification, cryptographic fingerprinting, anomaly risk scoring, policy evaluation, trust lifecycle management, and Default-Deny security decisions.

---

## 1. `usb_guardian/core/device_identifier.py`

### Purpose
Transforms inconsistent raw dictionaries from Linux (`pyudev`/`sysfs`), Windows (`CIM`/`PnP`), or the Simulation Testbench into a canonical `NormalizedDeviceIdentity` dataclass.

### Key Classes & Methods
- **`NormalizedDeviceIdentity` (dataclass):** Holds normalized `vendor_id`, `product_id`, `manufacturer`, `product`, `serial`, `raw_serial`, `interface_classes`, `device_node`, `bus_port`, `mount_point`, `capacity_bytes`, `platform`, `source`, and three crucial verification flags:
  - `has_valid_vid_pid: bool`
  - `has_valid_serial: bool`
  - `has_complete_identity: bool`
  - `identity_confidence: str` (`"high"`, `"partial"`, or `"low"`)
- **`DeviceIdentifier.identify(raw_info)`:**
  1. Calls `normalize_hex_id()` on `vendor_id` and `product_id` (e.g., `"0x0781"` -> `"0781"`). Rejects `"0000"` as invalid.
  2. Cleans underscores and whitespace from `manufacturer` and `product` (so Linux `"SanDisk_Corp"` becomes `"SanDisk Corp"`).
  3. Validates `serial` with `is_valid_serial()`: rejects empty strings, single-repeated-character strings (`"00000000"`, `"FFFFFFFF"`), and known generic controller placeholders (`"12345678"`, `"unknown"`, `"none"`).
  4. Normalizes `interface_classes` to sorted 2-digit lowercase hex codes (defaulting to `["08"]` Mass Storage if omitted by a disk-only query).
  5. Enforces the core security rule: **`has_complete_identity = bool(valid_vid_pid and valid_serial)`**. `VID:PID` alone only achieves `"partial"` confidence and never `"high"`.

---

## 2. `usb_guardian/core/fingerprint.py`

### Purpose
Computes a deterministic 64-character SHA-256 device fingerprint while safely handling missing or duplicate USB serial numbers.

### Key Classes & Algorithm
- **`FingerprintResult` (frozen dataclass):** Contains `fingerprint` (SHA-256 hex), `canonical_material` (the exact pre-hash string), `is_port_bound` (`bool`), and `identity_confidence`.
- **`FingerprintGenerator.generate(identity)`:**
  - **Case A — Complete Hardware Identity (`identity.has_complete_identity == True`):**
    ```text
    usbg-fp-v1|complete|vid=<vid>|pid=<pid>|serial=<serial>|classes=<sorted_classes>
    ```
    - `is_port_bound = False`.
    - Because `VID`, `PID`, `Serial`, and `Interface Classes` come directly from the USB hardware descriptor ROM, the **exact same physical flash drive produces the exact same SHA-256 fingerprint across different USB ports and across both Linux and Windows 11**.
  - **Case B — Incomplete Identity / Missing or Generic Serial (`has_complete_identity == False`):**
    ```text
    usbg-fp-v1|partial|vid=<vid>|pid=<pid>|raw_serial=<raw_or_missing>|classes=<classes>|port=<bus_port_or_node>
    ```
    - `is_port_bound = True`.
    - Including `bus_port` ensures two cheap serial-less flash drives of the same model plugged into ports `1-1` and `1-2` receive **different** fingerprints and are never conflated.

---

## 3. `usb_guardian/core/risk_analyzer.py`

### Purpose
Evaluates hardware descriptors and historical device records for spoofing, BadUSB keystroke-injection, and behavioral anomalies.

### Scoring Matrix in `RiskAnalyzer.evaluate()`

| Indicator Checked | Score Added | Security Rationale |
|---|---|---|
| `08` (Mass Storage) **AND** `03` (HID) in `interface_classes` | **`+70`** | Classic BadUSB / Rubber Ducky composite attack: storage device impersonating a keyboard |
| Serial matches existing DB device with **different** `VID` or `PID` | **`+65`** | Hardware descriptor cloning / serial spoofing |
| Invalid or missing `VID` / `PID` | **`+45`** | Malformed or tampered USB device descriptor |
| Missing or generic placeholder serial (`00000000`, etc.) | **`+35`** | Hardware authenticity cannot be verified beyond model level |
| `e0` (Wireless) + `08` (Mass Storage) composite | **`+25`** | Covert wireless bridge embedded in USB storage |
| `ff` (Vendor-Specific) + `08` (Mass Storage) composite | **`+20`** | Non-standard control channel alongside storage |
| Rapid connection flapping (`recent_event_count >= 5`) | **`+20`** | Enumeration fuzzing or unstable/malicious firmware |
| Missing manufacturer or product string descriptor | **`+10`** | Incomplete unbranded microcontroller firmware |

- **Score Capping & Risk Levels:** Total score is capped at `100`:
  - `70–100` -> `critical`
  - `45–69` -> `high`
  - `20–44` -> `medium`
  - `0–19` -> `low`

---

## 4. `usb_guardian/core/policy_manager.py`

### Purpose
Provides strongly typed access (`get_bool`, `get_int`, `get_allowed_classes`, `get_all_as_dict`) and validated updates (`update_policy`) over the 11 runtime security policies stored in SQLite.

### Validation & Audit Guarantees
- Rejects unknown policy keys (`KeyError`), non-boolean strings for `bool` policies (`ValueError`), out-of-range durations outside `1..10080` minutes (`1 min` to `7 days`), and empty USB class allowlists.
- Every call to `update_policy()` automatically writes an `AuditLogRecord` (`action="policy_updated"`) recording the administrator username, IP address, old value, and new value.

---

## 5. `usb_guardian/core/trust_manager.py`

### Purpose
Manages the lifecycle of trusted, temporarily authorized, restricted, and blocklisted devices.

### Key Methods
- **`evaluate_trust(fingerprint) -> TrustEvaluation`:**
  1. Checks `blocked_devices` first (explicit block always wins).
  2. Checks active `trusted_devices`; if absent, returns `TRUST_UNKNOWN`.
  3. If `authorization_type == "restricted"`, returns `TRUST_RESTRICTED` (triggered when malware was found on a formerly trusted drive).
  4. If `authorization_type == "temporary"`, parses `expires_at` in UTC and compares against `utc_now()`. If expired, **automatically deactivates the trust record in SQLite** and returns `TRUST_UNKNOWN` with `expired=True`.
  5. Otherwise returns `TRUST_TRUSTED`.
- **`grant_permanent_trust(device, ...)`:** Enforces `require_full_identity_for_permanent_trust` — raises `ValueError` if `device.has_complete_identity` is `False` so serial-less devices can never become permanently trusted.
- **`grant_temporary_trust(device, duration_minutes, ...)`:** Computes `expires_at = utc_now() + timedelta(minutes=minutes)` and stores a time-bounded record.
- **`restrict_trusted_device(fingerprint, reason)`:** Downgrades a trusted device to `"restricted"` when suspicious/infected files are detected.
- **`unblock_device(fingerprint)`:** Removes an active block entry, returning the device to `unknown` (Default Deny) rather than trusting it.

---

## 6. `usb_guardian/core/authorization_manager.py`

### Purpose
Wraps `TrustManager` operations (`authorize_device`, `block_device`, `revoke_device`) with existence verification, `AuditLogRecord` creation, and `DeviceEventRecord` history logging so every administrative approval or block is attributable to an authenticated actor and client IP.

---

## 7. `usb_guardian/core/event_manager.py` & `device_manager.py`

- **`EventManager` (`event_manager.py`):** Thread-safe (`threading.RLock`) publish/subscribe event dispatcher supporting exact-topic and wildcard (`"*"`) listeners plus optional SQLite `device_events` persistence. Exceptions inside any subscriber are caught and logged so a faulty listener can never crash device enforcement.
- **`DeviceManager` (`device_manager.py`):**
  - `register_raw_device(raw_info)`: Runs `DeviceIdentifier` -> `FingerprintGenerator` -> queries `find_devices_by_serial` & `list_device_events` -> runs `RiskAnalyzer` -> upserts `DeviceRecord` in SQLite.
  - `sync_connected_hardware_devices(active_fingerprints)`: Marks previously connected *hardware* devices that disappeared from the USB bus as `disconnected` without disturbing active `simulated` testbench entries.

---

## 8. `usb_guardian/core/security_engine.py`

### Purpose
The central Zero-Trust brain (`SecurityEngine`) producing an authoritative `SecurityDecision` for every USB device connection or re-evaluation.

### Five-Stage Decision Pipeline (`_evaluate_internal`)
1. **Stage 1 — Hardware Threat Overrides:**
   - If `is_composite_hid_storage` and policy `block_composite_hid_storage == True` -> **`ACTION_BLOCK_ALERT` (`critical`)** even if the device was previously trusted!
   - If `has_serial_collision` -> **`ACTION_BLOCK_ALERT` (`critical`)**.
2. **Stage 2 — USB Interface Class Allowlist:**
   - Compares `device.interface_classes` against `allowed_usb_classes` (default `03, 08, 09`). Any prohibited class (e.g., `e0` Wireless or `ff` Vendor-Specific) -> **`ACTION_BLOCK_ALERT` (`high`)**.
3. **Stage 3 — Explicit Blocklist Check:**
   - `trust.state == TRUST_BLOCKED` -> **`ACTION_BLOCK` (`high`)**.
4. **Stage 4 — Hardware vs. File Security Separation:**
   - If `trust.state == TRUST_RESTRICTED` or a trusted/temporary device has `scan_status in ("infected", "suspicious")` -> **`ACTION_RESTRICT_INVESTIGATE` (`critical`, `allow_storage_access=False`)**.
   - If `TRUST_TRUSTED` -> **`ACTION_ALLOW`** (`requires_file_scan = auto_scan_authorized_storage`).
   - If `TRUST_TEMPORARY` -> **`ACTION_ALLOW_TEMPORARY`** (includes `expires_at` + `requires_file_scan`).
5. **Stage 5 — Unknown Device & Default Deny:**
   - High/Critical risk unknown device -> **`ACTION_BLOCK_ALERT` (`suspicious`)**.
   - Missing serial with `block_missing_serial == True` -> **`ACTION_BLOCK_ALERT` (`suspicious`)**.
   - Standard unknown device with `default_deny == True` -> **`ACTION_BLOCK_ALERT` (`unknown`)**.
- **Fail-Safe Wrapper (`evaluate_device`):** Wraps `_evaluate_internal` in `try...except Exception` so any unexpected runtime error returns `ACTION_BLOCK_ALERT` (`engine_fail_safe_block`) — **never failing open**.

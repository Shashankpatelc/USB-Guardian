# Testing and Evaluation Plan

## 1. Automated Test Suite (`29 Passed` via `pytest`)

Run the complete test suite:

```bash
.venv/bin/pytest -v
```

| Test Module | Tests | Verification Scope |
|---|---|---|
| `tests/test_device_identifier.py` | 3 | Hex VID/PID normalization, generic serial rejection, complete vs. partial identity confidence |
| `tests/test_fingerprint.py` | 2 | Cross-OS fingerprint stability for complete devices; port-bound disambiguation for serial-less drives |
| `tests/test_trust_manager.py` | 4 | Permanent trust, missing-serial guardrails, temporary expiration, blocklist, and malware restriction |
| `tests/test_policy_manager.py` | 2 | Default Zero-Trust seeding, type validation, and administrative audit logging |
| `tests/test_security_engine.py` | 4 | Default Deny, composite HID+Storage BadUSB hard block, serial spoofing detection, infected-trusted downgrade |
| `tests/test_linux_detector.py` | 6 | `pyudev` filtering, **pre-`/dev/sdb` binary USB descriptor (`descriptors`) parsing for `08` & `03+08`**, **monitor pre-`/dev/sdb` -> mounted `/dev/sdb` transition**, **`sysfs` auto-gate HID safety**, `/proc/mounts` prefix/octal decoding, `USBGuard` & `sysfs` vs. unprivileged honesty |
| `tests/test_windows_detector.py` | 4 | Windows PnP ID parsing, CIM sibling class correlation, `Disable-PnpDevice` vs. unprivileged reporting, Windows Defender `WinError 225` malware handling |
| `tests/test_authorization.py` | 4 | In-memory EICAR & controlled signatures, session authentication enforcement, end-to-end quarantine + restriction + report downloads, BadUSB/duration validation guardrails |

## 2. Controlled Physical & Testbench Evaluation Parameters

1. **One-Click Linux Pre-`/dev/sdb` Verification:**
   - Launch via `./start_linux.sh` on Kali Linux or Ubuntu.
   - Insert an unknown USB flash drive and verify `ls /dev/sd*` shows **no new `/dev/sdb` block node** (`cat /sys/bus/usb/devices/<port>/authorized` is `0`), while the USB Guardian dashboard immediately lists the drive as `Blocked Pre-/dev/sdX` and raises a Default-Deny alert.
   - Authorize the drive in the dashboard (`admin` / `usbguardian-admin`) and verify `/dev/sdX` appears, mounts, and triggers an automatic malware scan.
2. **Malware & Quarantine Verification:** Use the harmless 68-byte standard **EICAR** test string or controlled test signature (never live malware) to validate detection, automatic isolation into `quarantine/` (`0400`), and immediate downgrade of trusted media to `restricted`.
3. **Latency Measurement:** Inspect `avg_decision_latency_ms` in `/reports` and `device_events` logs.

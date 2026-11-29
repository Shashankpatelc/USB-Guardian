# Testing and Evaluation Plan

## 1. Automated Test Suite (`pytest`)

Run the complete test suite:

```bash
pytest -v
```

| Test Module | Verification Scope |
|---|---|
| `tests/test_device_identifier.py` | Hex VID/PID normalization, generic serial rejection, complete vs. partial identity confidence |
| `tests/test_fingerprint.py` | Cross-OS fingerprint stability for complete devices; port-bound disambiguation for serial-less drives |
| `tests/test_trust_manager.py` | Permanent trust, missing-serial guardrails, temporary expiration, blocklist, and malware restriction |
| `tests/test_policy_manager.py` | Default Zero-Trust seeding, type validation, and administrative audit logging |
| `tests/test_security_engine.py` | Default Deny, composite HID+Storage BadUSB hard block, serial spoofing detection, infected-trusted downgrade |
| `tests/test_linux_detector.py` | `pyudev` filtering, `/proc/mounts` decoding, sysfs composite classes, `USBGuard` & sysfs vs. unprivileged honesty |
| `tests/test_windows_detector.py` | Windows PnP ID parsing, CIM sibling class correlation, `Disable-PnpDevice` vs. unprivileged reporting |
| `tests/test_authorization.py` | Session authentication enforcement, EICAR + `autorun.inf` scan & quarantine, alert workflow, report downloads |

## 2. Controlled Physical & Testbench Evaluation Parameters

1. **USB Detection Accuracy:** Verify `VID`, `PID`, `Manufacturer`, `Product`, `Serial`, and `Interface Classes` via `python3 -m usb_guardian.platforms.linux.usb_detector` or `POST /api/devices/refresh`.
2. **Blocking Effectiveness:** Confirm `enforced_at_os_level: true` when `usbguard-daemon` (Linux) or elevated PnP service (Windows) is active, and verify the block device cannot be mounted prior to authorization.
3. **Malware & Quarantine Verification:** Use the harmless 68-byte standard **EICAR** test string (never live malware) to validate detection, automatic isolation into `quarantine/`, and immediate downgrade of trusted media to `restricted`.
4. **Latency Measurement:** Inspect `avg_decision_latency_ms` in `/reports` and `device_events` logs.

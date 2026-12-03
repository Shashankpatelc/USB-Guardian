# 08 — Testing Suite (`tests/`), Evaluation Metrics & MCA Viva-Voce Guide

---

## 1. Automated Test Suite Explanation (`29 Passed` in `pytest`)

Run the full suite on Linux or Windows 11:
```bash
pytest -v
```

### Fixture Setup (`tests/conftest.py`)
- **`core_stack`:** Creates a fresh SQLite database inside `pytest`'s isolated `tmp_path` and wires `Repository`, `PolicyManager`, `TrustManager`, `AuthorizationManager`, `DeviceManager`, `EventManager`, and `SecurityEngine`.
- **`app_client`:** Creates a full isolated Flask application (`TESTING=True`, background monitor disabled, temporary `data/`, `logs/`, `quarantine/`, `reports/` folders) and closes `SecurityLogger` file handles on teardown for clean Windows NTFS cleanup.

### Breakdown of All 29 Test Cases

| File | Test Function | What It Verifies |
|---|---|---|
| `test_device_identifier.py` | `test_complete_hardware_identity_normalization` | Hex `0x0781` -> `0781`, underscore cleanup, `has_complete_identity == True`, `confidence == "high"` |
| `test_device_identifier.py` | `test_vid_pid_without_serial_never_counts_as_complete_identity` | `VID:PID` with empty serial yields `has_complete_identity == False` (`partial`) |
| `test_device_identifier.py` | `test_generic_placeholder_serials_are_rejected` | Rejects `00000000`, `12345678`, `FFFFFFFF`, `unknown`, `0` |
| `test_fingerprint.py` | `test_same_complete_device_produces_identical_fingerprint_across_ports_and_os` | Same physical SanDisk drive produces identical 64-char SHA-256 digest on Linux (`/dev/sdb`) and Windows (`PHYSICALDRIVE1`) |
| `test_fingerprint.py` | `test_serial_less_identical_models_on_different_ports_get_distinct_fingerprints` | Two generic drives on ports `1-1` and `1-2` get distinct `is_port_bound=True` fingerprints |
| `test_trust_manager.py` | `test_unknown_by_default_and_permanent_trust_lifecycle` | Unknown -> Permanent Trust -> Revoke back to Unknown |
| `test_trust_manager.py` | `test_missing_serial_cannot_receive_permanent_trust` | `ValueError` raised on permanent trust without serial; temporary bounded trust succeeds |
| `test_trust_manager.py` | `test_expired_temporary_trust_reverts_to_unknown` | Past `expires_at` automatically deactivates trust and reverts to Default Deny |
| `test_trust_manager.py` | `test_blocking_and_malware_restriction_override_trust` | Malware restriction + blocklist + unblock returning to `unknown` (never `trusted`) |
| `test_policy_manager.py` | `test_default_zero_trust_policies_are_seeded` | Verifies all seeded Zero-Trust policies in SQLite |
| `test_policy_manager.py` | `test_policy_updates_validate_types_and_record_audit_log` | Validates bool/int bounds and confirms `policy_updated` audit trail entry |
| `test_security_engine.py` | `test_unknown_usb_device_is_denied_by_default` | Unknown USB storage -> `ACTION_BLOCK_ALERT`, `allow_storage_access == False` |
| `test_security_engine.py` | `test_composite_hid_plus_storage_badusb_is_hard_blocked` | `03h + 08h` BadUSB device is hard-blocked (`critical`) even if mistakenly trusted |
| `test_security_engine.py` | `test_serial_collision_across_different_vid_pid_is_blocked` | Reused serial on mismatched `VID:PID` triggers `serial_spoofing_detected` block |
| `test_security_engine.py` | `test_trusted_device_with_infected_files_is_restricted` | Infected trusted drive immediately switches to `ACTION_RESTRICT_INVESTIGATE` |
| `test_linux_detector.py` | `test_linux_usb_detector_filters_non_usb_and_extracts_interfaces` | Ignores PCIe NVMe `/dev/nvme0n1`, extracts `/dev/sdb` USB attributes & `08` class |
| `test_linux_detector.py` | `test_pre_sdb_locked_pendrive_and_badusb_detected_via_binary_descriptors` | Parses binary `/sys/bus/usb/devices/<port>/descriptors` when `authorized=0` (no `/dev/sdb`), detecting `08` pendrive & `03+08` BadUSB while ignoring pure `03` keyboards |
| `test_linux_detector.py` | `test_monitor_emits_on_pre_sdb_arrival_and_post_authorization_mount` | Verifies `LinuxUSBMonitor` fires at `0 ms` pre-`/dev/sdb` arrival AND fires again when authorized `/dev/sdb` mounts at `/media/kali/USB` |
| `test_linux_detector.py` | `test_proc_mounts_and_sysfs_composite_detection` | Decodes `\040` spaces in `/proc/mounts`, prevents `/dev/sda` vs `/dev/sdaa1` false prefix matches, and detects `["03", "08"]` composite interfaces |
| `test_linux_detector.py` | `test_privileged_enforcer_auto_gate_unlocks_pure_hid_and_holds_pendrives` | Verifies `sysfs` udev `auto-gate` unlocks pure `03h` keyboards while keeping `08h` pendrives & `03h+08h` BadUSB locked at `authorized=0` |
| `test_linux_detector.py` | `test_usbguard_manager_and_honest_linux_controller` | Tests `USBGuard` CLI allow/block, unprivileged `policy_only_unprivileged` honesty, and `sysfs` `authorized=0` |
| `test_windows_detector.py` | `test_parse_windows_pnp_device_ids` | Parses `USB\VID_...` & `USBSTOR\...`, rejecting `&`-synthesized non-serial IDs |
| `test_windows_detector.py` | `test_windows_usb_detector_parses_cim_output_and_composite_siblings` | Extracts Windows `E:` drive letters and `HIDClass` composite siblings |
| `test_windows_detector.py` | `test_windows_controller_distinguishes_pnp_success_from_access_denied` | Verifies `os_windows_pnp` (`True`) vs `Access is denied` -> `policy_only_unprivileged` (`False`) |
| `test_windows_detector.py` | `test_windows_defender_kernel_block_error_is_recorded_as_malware` | Confirms `WinError 225` (`WdFilter.sys` virus lock) records `WindowsDefender.KernelBlocked.Malware` |
| `test_authorization.py` | `test_eicar_and_controlled_signatures_match_in_memory` | Verifies 68-byte EICAR and controlled test signature matching |
| `test_authorization.py` | `test_unauthenticated_admin_actions_are_rejected` | Confirms all 8 HTML views return `200` while unauthenticated `POST`/`PUT` return `401` |
| `test_authorization.py` | `test_authenticated_end_to_end_authorize_eicar_quarantine_and_reports` | Full E2E flow: login -> simulate -> authorize -> malware scan -> quarantine isolation -> `restricted` downgrade -> purge -> alert resolve -> JSON/CSV/MD report download |
| `test_authorization.py` | `test_hard_blocked_badusb_and_invalid_duration_return_clean_400` | Verifies attempting to authorize a `03+08` BadUSB or sending malformed `duration_minutes` returns HTTP `400` without polluting `trusted_devices` |

---

## 2. Measurable Evaluation Benchmarks

| Parameter | Observed Result | How Measured |
|---|---|---|
| **Automated Test Pass Rate** | **100% (`29 / 29` tests)** | `pytest -v` on Linux & Windows 11 (`~0.5s – 5.0s`) |
| **Decision Pipeline Latency** | **`1.5 ms – 30 ms`** | High-resolution `time.perf_counter()` stored in `device_events.latency_ms` |
| **Unknown Device Blocking** | **100% Default-Deny** | Verified across `unknown_drive`, `missing_serial`, and `composite_badusb` |
| **BadUSB Detection** | **100% (`critical` block)** | Tested on Linux `bInterfaceClass` (`03`+`08`) and Windows `HIDClass` sibling containers |
| **Malware & Autorun Isolation** | **100% Quarantined (`0400`)** | Verified with EICAR, controlled payload, `autorun.inf`, and double-extension masquerades |

---

## 3. Top 13 MCA Viva-Voce Questions & Answers

1. **Q: Why is `VID:PID` alone insufficient to authenticate a USB drive?**  
   **A:** Vendor ID and Product ID only identify the device *model*, not the individual physical unit, and inexpensive programmable USB microcontrollers can spoof any `VID:PID` pair. USB Guardian requires a valid, non-generic hardware serial number alongside `VID:PID` and interface classes to grant permanent trust.

2. **Q: How does USB Guardian handle cheap USB drives that have no serial number (`00000000`)?**  
   **A:** `DeviceIdentifier` flags `has_complete_identity = False`. `FingerprintGenerator` binds their SHA-256 fingerprint to the physical `bus_port` (`is_port_bound = True`), and `TrustManager` blocks permanent trust—allowing at most time-bounded temporary access if approved by an administrator.

3. **Q: How does USB Guardian detect a BadUSB / Rubber Ducky attack?**  
   **A:** BadUSB devices often expose both a Mass Storage (`08h`) interface and an HID Keyboard (`03h`) interface on the same physical USB controller. USB Guardian inspects all child USB interfaces (`bInterfaceClass` on Linux `sysfs` and `DEVPKEY_Device_ContainerId` sibling classes on Windows 11), assigns a `+70` (`critical`) risk score, and hard-blocks the device even if its `VID:PID` was previously trusted.

4. **Q: What happens if an already-trusted corporate USB drive gets infected on another PC and is plugged back in?**  
   **A:** Hardware identity and file safety are evaluated separately. When the trusted drive mounts, `ScanningService` automatically scans it; upon finding malware or `autorun.inf`, `QuarantineManager` moves the malicious files into `quarantine/` with `0400` read-only permissions, and `TrustManager` immediately downgrades the trusted drive to `restricted` and revokes storage access.

5. **Q: Why doesn't the Flask web server run as `root` or `Administrator`?**  
   **A:** Running an entire web application as `root` violates the Principle of Least Privilege—any web vulnerability would yield full OS takeover. Instead, Flask runs unprivileged and delegates kernel port control to `USBGuard` IPC or the minimal validated helper `scripts/privileged_enforcer.py`.

6. **Q: How does USB Guardian avoid falsely claiming a device is blocked when running without `USBGuard` or elevation?**  
   **A:** Every controller action returns an `EnforcementResult` with `enforced_at_os_level: bool` and `mode`. When unprivileged, `enforced_at_os_level` is `False` and the UI explicitly displays `Policy DB Only (Unprivileged)` rather than `OS Enforced`.

7. **Q: How do you prevent locking out the user's USB keyboard and mouse when enabling `USBGuard`?**  
   **A:** `USBGuardManager.generate_safe_baseline_rules()` explicitly allows USB Hubs (`09:*:*`) and pure HID devices (`03:*:*` that do **not** also expose `08:*:*`), and an **Input Recovery** button (`POST /api/devices/recovery`) re-authorizes pure HID/Hub devices on demand.

8. **Q: How is Linux `USBGuard` different from Windows `Disable-PnpDevice`?**  
   **A:** Linux `USBGuard` gates devices at the kernel USB core (`authorized=0`) *before* mass-storage drivers bind or partitions mount. Windows `Disable-PnpDevice` disables the PnP driver node post-enumeration, which is why USB Guardian validates and labels them separately (`os_usbguard` vs `os_windows_pnp`).

9. **Q: Why does the malware scanner never execute files, and how does it handle symlinks?**  
   **A:** Executing or importing unknown files could trigger host compromise. `MalwareScanner` uses `clamscan` / static byte reading (`followlinks=False`, skipping `is_symlink()`), preventing both code execution and symlink traversal outside the USB mount.

10. **Q: What happened when Windows Defender intercepted `eicar_test.com` with `Errno 22`, and how did you handle it?**  
    **A:** Windows Defender's kernel minifilter (`WdFilter.sys`) blocks `open()` on virus-flagged files with `WinError 225` (`ERROR_VIRUS_INFECTED`, surfaced as `Errno 22` in Python). We enhanced `MalwareScanner` to recognize `WinError 225` as `WindowsDefender.KernelBlocked.Malware` (`critical`), and added a dedicated controlled test signature for cross-platform simulation tests.

11. **Q: Why did you configure SQLite in `WAL` mode?**  
    **A:** Write-Ahead Logging (`PRAGMA journal_mode=WAL`) allows the background USB monitor thread to write connection events concurrently while the Flask dashboard reads analytics without `database is locked` errors.

12. **Q: How are administrator passwords checked in the API?**  
    **A:** Using `hmac.compare_digest()`, which performs a constant-time byte comparison to prevent timing side-channel attacks, combined with `@admin_required` session verification and immutable `audit_logs`.

13. **Q: When Linux holds a newly inserted pendrive at `authorized = 0` *before* `/dev/sdb` or child `sysfs` interface folders (`2-1:1.0`) exist, how can USB Guardian still know whether it is a pendrive, a BadUSB, or a regular keyboard?**  
    **A:** Even when `authorized = 0`, the Linux kernel populates the world-readable raw binary USB descriptor stream at `/sys/bus/usb/devices/<port>/descriptors`. `parse_usb_binary_descriptors()` parses the USB Type-Length-Value (TLV) Device (`0x01`) and Interface (`0x04`) descriptors directly from bytes to identify Mass Storage (`08h`) and composite HID+Storage (`03h + 08h`) at `0 ms` before `usb-storage` ever binds or `/dev/sdb` is created.

# 04 — Windows 11 Platform Adapter (`usb_guardian/platforms/windows/`) & Cross-Platform Factory

The Windows platform package implements USB storage detection, composite sibling interface discovery, real-time monitoring, and PnP / `USBSTOR` device-control integration on Microsoft Windows 11.

---

## 1. `usb_guardian/platforms/windows/windows_device_info.py`

### Purpose
Parses Windows Plug-and-Play (`PnPDeviceID`) strings and normalizes PowerShell CIM/WMI disk objects into USB Guardian's cross-platform format.

### How Windows PnP ID Parsing Works (`parse_windows_pnp_id`)
Windows exposes two distinct PnP identifier formats for USB flash drives:
1. **Parent USB Bus Node:** `USB\VID_0781&PID_5581\4C53000123456789`
   - Extracted via `VID_PID_RE`: `vendor_id="0781"`, `product_id="5581"`, `serial="4C53000123456789"`.
2. **Child Disk Storage Node:** `USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\4C53000123456789&0`
   - Extracted via `USBSTOR_VEN_PROD_RE`: `manufacturer="SANDISK"`, `product="ULTRA"`.
   - Strips the trailing `&0` Logical Unit Number (LUN) suffix.
   - **Critical Hardware Accuracy Check:** When a cheap USB drive has **no** hardware `iSerialNumber`, Windows synthesizes a bus-instance token containing `&` inside the tail (e.g., `6&2A8B1C4&0&3`). `parse_windows_pnp_id()` detects `"&" in raw_tail` and sets `serial = ""`, preventing Windows-generated port IDs from being mistaken for genuine hardware serial numbers!

### Composite Sibling Correlation (`normalize_windows_disk_entry`)
- Inspects `SiblingClasses` collected across the same physical `DEVPKEY_Device_ContainerId`.
- If any sibling PnP entity on the same USB container belongs to `HIDClass` or `Keyboard`, appends `"03"` alongside `"08"` in `interface_classes` so **BadUSB composite devices are caught on Windows 11 just like on Linux**.

---

## 2. `usb_guardian/platforms/windows/usb_detector.py`

### Purpose
Enumerates connected USB mass-storage drives on Windows 11 using a non-interactive PowerShell CIM pipeline (`POWERSHELL_ENUMERATE_USB_SCRIPT`).

### Step-by-Step PowerShell CIM Pipeline
1. Queries `Get-CimInstance Win32_DiskDrive | Where-Object { $_.InterfaceType -eq 'USB' }`.
2. Correlates each USB disk with its parent `Win32_PnPEntity` (`USB\VID_*`) to obtain exact hexadecimal `VID` and `PID`.
3. Queries `Get-PnpDeviceProperty -KeyName 'DEVPKEY_Device_ContainerId'` to gather all `SiblingClasses` sharing the physical USB housing.
4. Traverses `Win32_DiskPartition` -> `Win32_LogicalDisk` associations to collect mounted Windows drive letters (e.g., `E:`, `F:`) for automated malware scanning.
5. Serializes results via `ConvertTo-Json -Compress` and parses them in Python (`WindowsUSBDetector.get_connected_devices()`).
6. Accepts an injectable `runner` callable so all Windows detection logic is 100% unit-tested on both Linux and Windows (`tests/test_windows_detector.py`).

---

## 3. `usb_guardian/platforms/windows/usb_monitor.py`

### Purpose
Runs a daemon watcher thread (`WindowsUSBMonitor`) polling `WindowsUSBDetector` every `3.0` seconds and firing `add` and `remove` callbacks whenever USB `InstanceId` / `PhysicalDrive` entries arrive or depart.

---

## 4. `usb_guardian/platforms/windows/device_policy_manager.py` & `usb_controller.py`

### Purpose
Provides controlled Windows PnP device enable/disable operations, privilege checking, and `USBSTOR` registry status inspection.

### Key Security & OS Mechanisms
- **Privilege Check (`is_elevated_admin`):** Calls `ctypes.windll.shell32.IsUserAnAdmin()` on `win32`.
- **Per-Instance PnP Control (`set_pnp_device_enabled`):** Validates `instance_id` against command injection (`'` and `;` rejected) and executes `Enable-PnpDevice` or `Disable-PnpDevice -InstanceId '<id>' -Confirm:$false -ErrorAction Stop`.
- **Global `USBSTOR` Inspection & Emergency Recovery:**
  - `get_usbstor_start_mode()`: Reads `HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR` `Start` (`3` = manual/enabled, `4` = disabled globally).
  - `emergency_reenable_usbstor()`: Restores `Start = 3` if removable storage drivers require recovery.
- **Honest Enforcement Reporting (`WindowsUSBController`):** Returns `enforced_at_os_level=True, mode="os_windows_pnp"` **only** when `Enable-PnpDevice` / `Disable-PnpDevice` returns exit code `0`. When run without Administrator elevation (`Access is denied`), returns `enforced_at_os_level=False, mode="policy_only_unprivileged"`.

---

## 5. Cross-Platform Factory (`usb_guardian/platforms/__init__.py`) & OS Comparison

`get_platform_bundle()` inspects `sys.platform` (`win*` vs Linux) and returns a unified `PlatformBundle(platform_name, detector, controller, monitor_factory)` consumed identically by `USBService`.

### Architectural Comparison: Linux `USBGuard` vs. Windows 11 `PnP` / `USBSTOR`

| Capability | Linux (`USBGuard` + `sysfs`) | Windows 11 (`PnP` + `USBSTOR`) |
|---|---|---|
| **Interception Layer** | Kernel USB core authorization (`authorized=0` pre-driver bind) | PnP Manager driver node disablement (`Disable-PnpDevice`) / `USBSTOR` service start |
| **Pre-Enumeration Protection** | Yes — blocks driver binding before block node mounts | Partial — PnP enumerates device first, then disables driver instance |
| **Per-Serial Granularity** | Native in `USBGuard` rule language | Achieved via per-instance `InstanceId` (`USB\VID_...&PID_...\Serial`) |
| **Composite HID+Storage** | Blocked via `with-interface all-of { 03:*:* 08:*:* }` | Detected via `DEVPKEY_Device_ContainerId` sibling classes & disabled |
| **Reported Mode Token** | `os_usbguard` / `os_linux_sysfs` / `os_privileged_helper` | `os_windows_pnp` |

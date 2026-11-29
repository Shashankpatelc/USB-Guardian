# 03 — Linux Platform Adapter (`usb_guardian/platforms/linux/`) Code Explanation

The Linux platform package implements USB mass-storage enumeration, real-time kernel event monitoring, `sysfs`/`procfs` inspection, and `USBGuard` / `sysfs` access-control enforcement on Kali Linux and Ubuntu.

---

## 1. `usb_guardian/platforms/linux/linux_device_info.py`

### Purpose
Reads low-level Linux virtual filesystem attributes from `/sys/bus/usb/devices`, `/sys/class/block`, and `/proc/mounts` without spawning external shell commands.

### Function-by-Function Explanation
- **`read_sysfs_attr(path)`:** Safely reads a single-line kernel attribute file (such as `idVendor` or `bInterfaceClass`), catching `OSError` cleanly if a device is unplugged mid-read.
- **`get_block_mounts(proc_mounts_path="/proc/mounts")`:** Parses active Linux mounts for `/dev/*` block devices and decodes octal space escapes (`\040` -> `" "`) so USB labels with spaces (e.g., `/media/kali/KINGSTON DRIVE`) resolve accurately.
- **`find_mount_for_disk(device_node, mounts)`:** Matches either a whole-disk node (`/dev/sdb`) or any child partition (`/dev/sdb1`, `/dev/sdb2`) to its active filesystem mount directory.
- **`get_block_capacity_bytes(device_name)`:** Reads `/sys/class/block/<dev>/size` (which Linux reports in 512-byte sectors) and multiplies by `512` to return exact byte capacity.
- **`collect_usb_sysfs_details(usb_sys_path)`:**
  - Inspects the parent `usb_device` directory (e.g., `/sys/bus/usb/devices/2-1`).
  - Reads `authorized` (`"1"` or `"0"`), `idVendor`, `idProduct`, `manufacturer`, `product`, and `serial`.
  - Iterates over all child interface subdirectories (`2-1:1.0`, `2-1:1.1`, etc.) and reads `bInterfaceClass` from each interface. This is how USB Guardian detects **composite BadUSB hardware** on Linux where interface `0` is `08` (Mass Storage) and interface `1` is `03` (HID Keyboard).

---

## 2. `usb_guardian/platforms/linux/usb_detector.py`

### Purpose
Enumerates currently attached physical USB mass-storage disks using `pyudev` enriched with `linux_device_info.py`.

### How `USBDetector` Works
1. **Graceful Initialization (`__init__`):** Accepts an injected `context` (for unit testing) or creates `pyudev.Context()`, degrading cleanly to `None` on non-Linux hosts (`win32`) so cross-platform imports never fail.
2. **Block Disk Enumeration (`get_connected_devices`):**
   - Queries `self.context.list_devices(subsystem="block", DEVTYPE="disk")`.
   - Filters `device.get("ID_BUS") == "usb"` so internal SATA/NVMe system drives (`/dev/nvme0n1`, `/dev/sda`) are strictly ignored.
   - Walks up the udev device tree via `device.find_parent("usb", "usb_device")` to inspect the parent USB device in `sysfs`.
   - Extracts interface classes from `sysfs` child interfaces or falls back to `_parse_udev_interfaces(device.get("ID_USB_INTERFACES"))` (which parses udev strings like `":080650:030101:"` into `["03", "08"]`).
   - Returns normalized dictionaries tagged with `platform="linux"` and `source="hardware"`.
3. **Standalone CLI (`if __name__ == "__main__":`):** Allows administrators and evaluators to run `python3 -m usb_guardian.platforms.linux.usb_detector` directly in a terminal to verify physical USB detection.

---

## 3. `usb_guardian/platforms/linux/usb_monitor.py`

### Purpose
Monitors real-time USB disk plug (`add`) and unplug (`remove`) events in a daemon background thread.

### Dual-Mode Resilience (`LinuxUSBMonitor`)
- **Primary Mode (`netlink_udev`):** Binds `pyudev.Monitor.from_netlink(context)` filtered to `(subsystem="block", device_type="disk")` and starts an asynchronous `pyudev.MonitorObserver` thread for sub-millisecond kernel netlink notifications.
- **Fallback Mode (`polling`):** In containerized or restricted environments where netlink sockets are unavailable, automatically falls back to lightweight snapshot diffing every `3.0` seconds, emitting `add` and `remove` callbacks whenever `/dev/sd*` USB nodes appear or disappear.

---

## 4. `usb_guardian/platforms/linux/usbguard_manager.py`

### Purpose
Provides structured programmatic integration with the Linux **`USBGuard`** framework (`usbguard` CLI) for true pre-mount kernel USB authorization and blocking.

### Key Methods & Regex Parsing
- **Regex Rule Parser (`USBGUARD_LINE_RE`, `ID_TOKEN_RE`, `SERIAL_TOKEN_RE`, `PORT_TOKEN_RE`, `IFACE_TOKEN_RE`):** Parses `usbguard list-devices` lines such as:
  ```text
  4: block id 0951:1666 serial "KT9988" name "DataTraveler" via-port "2-1" with-interface 08:06:50
  ```
  into typed `USBGuardDeviceEntry` objects.
- **`allow_device()` / `block_device()`:** Matches the target device's `VID:PID` + `serial` (or `via-port`) to its active `USBGuard` rule ID and executes `usbguard allow-device [-p] <id>` or `usbguard block-device [-p] <id>`.
- **`generate_safe_baseline_rules()`:** Generates initial `/etc/usbguard/rules.conf` policy rules that:
  1. Allow USB Hubs (`09:*:*`).
  2. Allow pure HID keyboards/mice (`allow with-interface all-of { 03:*:* } !08:*:*`) so administrators **never lock out their own keyboard/mouse**.
  3. Block composite HID + Mass Storage (`block with-interface all-of { 03:*:* 08:*:* }`).
  4. Default-deny unknown Mass Storage (`block with-interface one-of { 08:*:* }`).
- **`emergency_recover_input_devices()`:** Scans active `USBGuard` devices and immediately re-authorizes any blocked pure HID/Hub device (`03:` or `09:` without `08:`).

---

## 5. `usb_guardian/platforms/linux/usb_controller.py`

### Purpose
Coordinates Linux USB allow/block enforcement while strictly honoring Rules 12 & 13 of the blueprint: **never claim a device is blocked at the OS level if it was only marked blocked in SQLite**.

### Cascading Enforcement Chain in `LinuxUSBController`
1. **Simulated Check:** If `device.source == "simulated"`, returns `EnforcementResult(enforced_at_os_level=False, mode="simulated_testbench")`.
2. **Isolated Privileged Helper (`_invoke_helper`):** If `USB_GUARDIAN_PRIVILEGED_HELPER` is configured, invokes `scripts/privileged_enforcer.py` and returns `enforced_at_os_level=True, mode="os_privileged_helper"`.
3. **USBGuard Daemon (`self.usbguard`):** If `usbguard` IPC is available, runs `allow_device` / `block_device` and returns `enforced_at_os_level=True, mode="os_usbguard"`.
4. **Linux Kernel Sysfs Fallback (`_write_sysfs_authorized`):** Writes `"1\n"` or `"0\n"` to `/sys/bus/usb/devices/<bus_port>/authorized` if writable, returning `enforced_at_os_level=True, mode="os_linux_sysfs"`.
5. **Honest Unprivileged Fallback:** If none of the OS channels are active/permitted, returns `EnforcementResult(success=False, enforced_at_os_level=False, mode="policy_only_unprivileged")` with a transparent warning message displayed on the dashboard.

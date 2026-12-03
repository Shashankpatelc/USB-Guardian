# 03 — Linux Platform Adapter (`usb_guardian/platforms/linux/`) Code Explanation

The Linux platform package implements **true 0-millisecond pre-`/dev/sdb` USB bus protection**, binary USB descriptor inspection, real-time kernel event monitoring, and `USBGuard` / `sysfs` access-control enforcement on Kali Linux and Ubuntu.

---

## 1. Why Stopping Pendrives *Before* `/dev/sdb` Is Essential

If an operating system allows `usb-storage` / `uas` drivers to bind and create `/dev/sdb` before checking authorization:
- Desktop automounters (`udisks2` / GNOME / XFCE) immediately read partition tables, mount filesystems, and generate thumbnail previews — exposing the kernel and user space to corrupted filesystem exploits or autorun payloads.
- Composite **BadUSB** devices (`03h` HID Keyboard + `08h` Mass Storage) can inject keystrokes within milliseconds of insertion.

USB Guardian prevents `/dev/sdb` creation completely by locking newly inserted USB storage devices at **`authorized = 0`** on the Linux USB bus (`USBGuard` or `sysfs` `authorized_default = 0`) and inspecting raw binary USB descriptors before any storage driver loads.

---

## 2. `usb_guardian/platforms/linux/linux_device_info.py`

### Function-by-Function Explanation
- **`parse_usb_binary_descriptors(raw_bytes)`:**
  - When a pendrive is held at `authorized = 0`, the Linux kernel has **not** created child sysfs interface folders (`2-1:1.0/bInterfaceClass`) or `/dev/sdb` yet.
  - However, `/sys/bus/usb/devices/<port>/descriptors` is already populated and world-readable (`0444`).
  - `parse_usb_binary_descriptors()` walks the USB 2.0/3.x Type-Length-Value (TLV) descriptor stream, extracting `bDeviceClass` from Device Descriptors (`0x01`) and `bInterfaceClass` (`byte[offset + 5]`) from every 9-byte Interface Descriptor (`0x04`).
  - This identifies Mass Storage (`08`) and composite BadUSB (`03` + `08`) at `0 ms` while `/dev/sdb` does not even exist!
- **`is_sysfs_default_deny_active()`:** Checks whether Linux USB root hubs (`usb1`, `usb2`, ...) have `authorized_default == "0"`.
- **`get_block_mounts()` & `find_mount_for_disk()`:** Parses `/proc/mounts` (decoding `\040` space escapes) to map `/dev/sdb` or `/dev/sdb1` to its mounted directory once authorized.
- **`get_block_capacity_bytes()`:** Multiplies `/sys/class/block/<dev>/size` sectors by `512`.
- **`collect_usb_sysfs_details(usb_sys_path)`:** Combines sysfs string descriptors (`idVendor`, `idProduct`, `manufacturer`, `product`, `serial`, `authorized`), child interface directories, and binary `descriptors` TLV parsing.

---

## 3. `usb_guardian/platforms/linux/usb_detector.py`

### Three-Stage Pre-`/dev/sdb` + Post-Authorize Enumeration (`USBDetector.get_connected_devices`)
1. **Stage 1 — Authorized Block Disks (`subsystem="block", DEVTYPE="disk"`):** Captures already-authorized USB drives that have a `/dev/sdX` node, capacity, and optional mount path (filtering `ID_BUS == "usb"` so internal NVMe/SATA drives are ignored).
2. **Stage 2 — Pre-`/dev/sdb` Locked USB Devices (`subsystem="usb", DEVTYPE="usb_device"`):** Inspects USB bus ports not yet bound to a block disk. Uses `collect_usb_sysfs_details()` (including binary `descriptors`) to capture any port exposing class `"08"` (including `"03" + "08"` BadUSB drives) while ignoring pure `"03"` keyboards and `"09"` hubs. Sets `device_node=""`, `kernel_authorized=False`, `blocked_pre_sdb=True`.
3. **Stage 3 — `USBGuard` Active Table Enrichment:** Queries `USBGuardManager.list_devices()` when `usbguard` is active to ensure blocked `"08"` storage devices appear even in minimal environments.

---

## 4. `usb_guardian/platforms/linux/usb_monitor.py`

### Dual-Subsystem Real-Time Reconciliation (`LinuxUSBMonitor`)
- Watches **both `subsystem="usb"` (`usb_device`) and `subsystem="block"` (`disk` / `partition`)** via `pyudev.MonitorObserver` plus a lightweight mount-sync thread:
  1. **On Plug-in (`0 ms`, `authorized=0`):** `usb_device` event fires -> `USBService` immediately displays the blocked pendrive on the dashboard and raises a Default-Deny / BadUSB alert (no `/dev/sdb` exists).
  2. **On Admin Authorization:** Kernel binds `usb-storage` -> `/dev/sdb` and `/media/...` appear -> `_reconcile_snapshot()` detects the `device_node` / `mount_point` transition and fires `("add", info)` -> `USBService` **automatically scans the newly mounted pendrive** for malware!
  3. **On Unplug:** Fires `("remove", info)` and marks the device `disconnected`.

---

## 5. `usbguard_manager.py`, `usb_controller.py` & `scripts/setup_linux_usbguard.sh`

- **`USBGuardManager` (`usbguard_manager.py`):** Parses `usbguard list-devices` (including `name`, `serial`, `via-port`, and `with-interface`), executes `allow-device` / `block-device`, generates safe baseline rules preserving hubs (`09:*:*`) and pure HID keyboards (`03:*:* !08:*:*`), and provides `emergency_recover_input_devices()`.
- **`LinuxUSBController` (`usb_controller.py`):** Cascades through `privileged_enforcer.py` -> `USBGuard` -> `sysfs` `/sys/bus/usb/devices/<port>/authorized`, verifying `authorized == 0` on pre-gated ports and honestly reporting `enforced_at_os_level: True/False`.
- **`scripts/setup_linux_usbguard.sh`:** One-command Kali Linux / Ubuntu setup tool:
  - `sudo bash scripts/setup_linux_usbguard.sh --enable --user $USER` (configures `USBGuard` pre-`/dev/sdb` policy + unprivileged IPC + isolated `sudoers` helper).
  - `sudo bash scripts/setup_linux_usbguard.sh --enable-sysfs --user $USER` (zero-package fallback using native Linux `authorized_default=0` udev rules).
  - `sudo bash scripts/setup_linux_usbguard.sh --disable` (instantly restores normal Linux USB automounting).
- **`start_linux.sh` (One-Click Linux Launcher):** Automates `.venv` setup, desktop shortcut creation (`USB-Guardian.desktop`), one-time `setup_linux_usbguard.sh` activation, server + real-time monitor launch, and automatic browser opening (`http://127.0.0.1:5000`).

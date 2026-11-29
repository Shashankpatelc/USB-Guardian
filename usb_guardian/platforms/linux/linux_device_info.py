"""Linux-specific sysfs, binary USB descriptor, and procfs helpers."""

from __future__ import annotations

from pathlib import Path
from typing import Any


def read_sysfs_attr(path: Path) -> str:
    """Safely read a single-line sysfs attribute file."""
    try:
        if path.exists():
            return path.read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        pass
    return ""


def parse_usb_binary_descriptors(raw_bytes: bytes) -> list[str]:
    """Parse raw USB 2.0/3.x binary descriptors from ``/sys/bus/usb/devices/<port>/descriptors``.

    Why this matters for Zero-Trust pre-``/dev/sdb`` blocking:
    When a USB pendrive is held at ``authorized=0`` by ``USBGuard`` or kernel
    ``authorized_default=0``, the Linux kernel has NOT bound ``usb-storage`` or
    created child sysfs interface folders (``2-1:1.0``) or ``/dev/sdb`` yet.
    However, the raw binary ``descriptors`` file is already populated and world-readable,
    allowing USB Guardian to extract every ``bInterfaceClass`` (e.g., ``08`` Mass Storage
    and ``03`` HID for BadUSB composite drives) before any storage driver loads.
    """
    if not raw_bytes:
        return []

    classes: set[str] = set()
    offset = 0
    total = len(raw_bytes)

    while offset + 2 <= total:
        b_length = raw_bytes[offset]
        b_descriptor_type = raw_bytes[offset + 1]
        if b_length < 2 or offset + b_length > total:
            break

        # Device Descriptor (0x01): bDeviceClass is at byte offset + 4
        if b_descriptor_type == 0x01 and b_length >= 18:
            dev_class = raw_bytes[offset + 4]
            # 0x00 = defined at interface level, 0xef = miscellaneous multi-interface
            if dev_class not in (0x00, 0xEF):
                classes.add(f"{dev_class:02x}")

        # Interface Descriptor (0x04): bInterfaceClass is at byte offset + 5
        elif b_descriptor_type == 0x04 and b_length >= 9:
            iface_class = raw_bytes[offset + 5]
            classes.add(f"{iface_class:02x}")

        offset += b_length

    return sorted(classes)


def is_sysfs_default_deny_active(
    sysfs_usb_root: str | Path = "/sys/bus/usb/devices",
) -> bool:
    """Return True if Linux root hubs have ``authorized_default=0`` (pre-sdb bus gate)."""
    root = Path(sysfs_usb_root)
    if not root.exists():
        return False
    hubs_checked = 0
    locked_hubs = 0
    try:
        for entry in root.iterdir():
            if entry.name.startswith("usb"):
                val = read_sysfs_attr(entry / "authorized_default")
                if val in ("0", "1"):
                    hubs_checked += 1
                    if val == "0":
                        locked_hubs += 1
    except OSError:
        return False
    return hubs_checked > 0 and hubs_checked == locked_hubs


def get_block_mounts(proc_mounts_path: str | Path = "/proc/mounts") -> dict[str, str]:
    """Return mapping of block device path (e.g., '/dev/sdb1', '/dev/sdb') to mount point."""
    mounts: dict[str, str] = {}
    mounts_file = Path(proc_mounts_path)
    if not mounts_file.exists():
        return mounts

    try:
        for line in mounts_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].startswith("/dev/"):
                # Decode octal escapes (\040 space, \011 tab, \012 newline, \134 backslash) in /proc/mounts
                mount_dir = (
                    parts[1]
                    .replace("\\040", " ")
                    .replace("\\011", "\t")
                    .replace("\\012", "\n")
                    .replace("\\134", "\\")
                )
                mounts[parts[0]] = mount_dir
    except OSError:
        pass
    return mounts


def find_mount_for_disk(device_node: str | None, mounts: dict[str, str] | None = None) -> str:
    """Find mount point for *device_node* (e.g., '/dev/sdb') or its partitions ('/dev/sdb1')."""
    if not device_node:
        return ""
    active_mounts = mounts if mounts is not None else get_block_mounts()
    if device_node in active_mounts:
        return active_mounts[device_node]
    for dev_path, mount_point in active_mounts.items():
        if not dev_path.startswith(device_node):
            continue
        suffix = dev_path[len(device_node) :]
        # Match '/dev/sdb1' for '/dev/sdb' or '/dev/mmcblk0p1' for '/dev/mmcblk0',
        # while avoiding false prefix match '/dev/sdaa1' for '/dev/sda'!
        if suffix.isdigit() or (
            len(suffix) >= 2 and suffix[0] == "p" and suffix[1:].isdigit() and device_node[-1].isdigit()
        ):
            return mount_point
    return ""


def get_block_capacity_bytes(
    device_name: str, sys_block_root: str | Path = "/sys/class/block"
) -> int | None:
    """Read block device size in 512-byte sectors from sysfs."""
    if not device_name:
        return None
    size_str = read_sysfs_attr(Path(sys_block_root) / device_name / "size")
    if size_str.isdigit():
        sectors = int(size_str)
        return sectors * 512 if sectors > 0 else None
    return None


def collect_usb_sysfs_details(
    usb_sys_path: str | Path | None,
) -> dict[str, Any]:
    """Extract USB bus-port, authorization flag, and interface classes from sysfs.

    Works both AFTER driver binding (via child ``<port>:1.0/bInterfaceClass`` folders)
    and BEFORE ``/dev/sdb`` creation when ``authorized=0`` (via binary ``descriptors``).
    """
    result: dict[str, Any] = {
        "bus_port": "",
        "authorized": None,
        "interface_classes": [],
        "vendor_id": "",
        "product_id": "",
        "manufacturer": "",
        "product": "",
        "serial": "",
    }
    if not usb_sys_path:
        return result

    sys_dir = Path(usb_sys_path)
    if not sys_dir.exists():
        return result

    result["bus_port"] = sys_dir.name
    auth_val = read_sysfs_attr(sys_dir / "authorized")
    if auth_val in ("0", "1"):
        result["authorized"] = auth_val == "1"

    result["vendor_id"] = read_sysfs_attr(sys_dir / "idVendor")
    result["product_id"] = read_sysfs_attr(sys_dir / "idProduct")
    result["manufacturer"] = read_sysfs_attr(sys_dir / "manufacturer")
    result["product"] = read_sysfs_attr(sys_dir / "product")
    result["serial"] = read_sysfs_attr(sys_dir / "serial")

    classes: set[str] = set()
    dev_class = read_sysfs_attr(sys_dir / "bDeviceClass").lower()
    if len(dev_class) == 2 and dev_class not in ("00", "ef"):
        classes.add(dev_class)

    try:
        for child in sys_dir.iterdir():
            if child.is_dir() and child.name.startswith(
                (f"{sys_dir.name}:", f"{sys_dir.name}_")
            ):
                iface_class = read_sysfs_attr(child / "bInterfaceClass").lower()
                if len(iface_class) == 2:
                    classes.add(iface_class)
    except OSError:
        pass

    # Fallback/augmentation for authorized=0 devices where child interface dirs do not exist yet
    desc_file = sys_dir / "descriptors"
    if desc_file.exists():
        try:
            classes.update(parse_usb_binary_descriptors(desc_file.read_bytes()))
        except OSError:
            pass

    result["interface_classes"] = sorted(classes)
    return result

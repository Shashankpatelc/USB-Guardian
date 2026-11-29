"""Linux-specific sysfs and procfs helpers for USB device inspection."""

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
                # Decode escaped octal spaces (\040) used in /proc/mounts
                mount_dir = parts[1].replace("\\040", " ")
                mounts[parts[0]] = mount_dir
    except OSError:
        pass
    return mounts


def find_mount_for_disk(device_node: str | None, mounts: dict[str, str] | None = None) -> str:
    """Find mount point for *device_node* (e.g., '/dev/sdb') or any of its partitions ('/dev/sdb1')."""
    if not device_node:
        return ""
    active_mounts = mounts if mounts is not None else get_block_mounts()
    if device_node in active_mounts:
        return active_mounts[device_node]
    for dev_path, mount_point in active_mounts.items():
        if dev_path.startswith(device_node):
            return mount_point
    return ""


def get_block_capacity_bytes(device_name: str, sys_block_root: str | Path = "/sys/class/block") -> int | None:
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
    """Extract USB bus-port, authorization flag, and child interface classes from sysfs."""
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

    result["interface_classes"] = sorted(classes)
    return result

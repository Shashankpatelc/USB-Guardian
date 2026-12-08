"""Read USB device facts from sysfs.

This is the unprivileged discovery path: no root, no netlink, no pyudev
required. It is used as the polling fallback and as the ground truth the udev
detector enriches.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from usbguardian.core.models import DeviceInterface, USBDevice


def _read(path: Path, *, default: str | None = None) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return default


def _read_int(path: Path) -> int | None:
    raw = _read(path)
    if raw is None:
        return None
    try:
        return int(raw, 0)
    except ValueError:
        return None


class SysfsResolver:
    """Resolve USB attributes from ``/sys/bus/usb/devices``."""

    def __init__(self, root: str | os.PathLike[str] = "/sys"):
        self.root = Path(root)
        self.usb_devices = self.root / "bus" / "usb" / "devices"

    # ------------------------------------------------------------------
    def available(self) -> bool:
        return self.usb_devices.is_dir()

    def list_sysfs_paths(self) -> list[str]:
        if not self.available():
            return []
        entries: list[str] = []
        try:
            for entry in sorted(self.usb_devices.iterdir()):
                # Root hub entries look like usb1; device entries like 1-2.3
                if entry.name.startswith("usb"):
                    continue
                if (entry / "idVendor").is_file():
                    entries.append(str(entry))
        except OSError:
            return []
        return entries

    def resolve_block_interface(self, sysfs_path: str) -> str | None:
        """Return the ``X-Y:1.0`` interface name that owns mass storage."""

        base = Path(sysfs_path)
        if not base.is_dir():
            return None
        try:
            for entry in sorted(base.iterdir()):
                if ":" not in entry.name:
                    continue
                if (entry / "bInterfaceClass").is_file():
                    class_code = _read(entry / "bInterfaceClass")
                    if class_code == "08":
                        return entry.name
        except OSError:
            return None
        return None

    def interfaces(self, sysfs_path: str) -> list[DeviceInterface]:
        base = Path(sysfs_path)
        result: list[DeviceInterface] = []
        try:
            entries = sorted(base.iterdir())
        except OSError:
            return result
        for entry in entries:
            if not entry.is_dir() or ":" not in entry.name:
                continue
            try:
                number = int(entry.name.rsplit(":", 1)[1].split(".")[0])
            except (ValueError, IndexError):
                number = None
            result.append(
                DeviceInterface(
                    number=number,
                    class_code=_read(entry / "bInterfaceClass"),
                    subclass=_read(entry / "bInterfaceSubClass"),
                    protocol=_read(entry / "bInterfaceProtocol"),
                    driver=(entry / "driver").resolve().name if (entry / "driver").exists() else None,
                )
            )
        return sorted(result, key=lambda i: (i.number is None, i.number or 0))

    def read_device(self, sysfs_path: str) -> USBDevice | None:
        base = Path(sysfs_path)
        vendor = _read(base / "idVendor")
        product = _read(base / "idProduct")
        if not vendor or not product:
            return None
        busnum = _read_int(base / "busnum")
        devnum = _read_int(base / "devnum")
        return USBDevice(
            vendor_id=vendor,
            product_id=product,
            serial=_read(base / "serial"),
            manufacturer=_read(base / "manufacturer"),
            product=_read(base / "product"),
            bcd_device=_read(base / "bcdDevice"),
            interfaces=self.interfaces(sysfs_path),
            sysfs_path=str(base),
            devnode=(f"/dev/bus/usb/{busnum:03d}/{devnum:03d}" if busnum and devnum else None),
            bus_number=busnum,
            device_number=devnum,
            port_path=base.name,
        )

    def scan(self) -> list[USBDevice]:
        devices: list[USBDevice] = []
        for path in self.list_sysfs_paths():
            device = self.read_device(path)
            if device is not None:
                devices.append(device)
        return devices


class BlockDeviceResolver:
    """Map mass-storage USB interfaces to block device nodes and mount points."""

    def __init__(self, root: str | os.PathLike[str] = "/sys", proc_mounts: str | os.PathLike[str] = "/proc/mounts"):
        self.root = Path(root)
        self.proc_mounts = Path(proc_mounts)

    def mounts(self) -> dict[str, str]:
        """Map device node -> mount point from /proc/mounts."""

        mapping: dict[str, str] = {}
        try:
            text = self.proc_mounts.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return mapping
        for line in text.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            mapping[parts[0]] = parts[1].replace("\\040", " ")
        return mapping

    def usb_storage_block_devices(self) -> list[dict[str, Any]]:
        """Enumerate block devices backed by a USB mass-storage interface.

        Reads ``/sys/block/*`` and follows ``device`` links only; device nodes
        are never opened or mounted here.
        """

        block_root = self.root / "block"
        if not block_root.is_dir():
            return []
        found: list[dict[str, Any]] = []
        mounts = self.mounts()
        for entry in sorted(block_root.iterdir()):
            if entry.name.startswith(("loop", "ram", "zram", "dm-", "md", "sr", "nbd")):
                continue
            # Follow the block device's real path, e.g.
            # /sys/devices/pci.../usb1/1-2/1-2:1.0/host4/target4:0:0/4:0:0:0/block/sdb
            real = Path(os.path.realpath(entry))
            parts = real.parts
            bus_index = next((i for i, part in enumerate(parts) if re.fullmatch(r"usb\d+", part)), None)
            if bus_index is None:
                continue
            # A port component such as 1-2 must follow the bus for this to be a
            # real USB device rather than a controller path.
            if bus_index + 1 >= len(parts) or "-" not in parts[bus_index + 1]:
                continue
            node = f"/dev/{entry.name}"
            sectors = _read_int(entry / "size")
            # A whole disk is not usually mounted itself; its partition is.
            mount_point = mounts.get(node)
            if mount_point is None:
                for mount_node, path in mounts.items():
                    if mount_node.startswith(node) and mount_node[len(node):].isdigit():
                        mount_point = path
                        break
            found.append(
                {
                    "block_device": entry.name,
                    "devnode": node,
                    "size_bytes": sectors * 512 if sectors else None,
                    "mount_point": mount_point,
                }
            )
        return found

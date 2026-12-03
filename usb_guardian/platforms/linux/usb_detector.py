"""Linux USB storage detector supporting BOTH block disks and pre-/dev/sdb locked USB devices."""

from __future__ import annotations

from pathlib import Path
from typing import Any

try:
    import pyudev
except ImportError:  # pragma: no cover - non-Linux fallback
    pyudev = None  # type: ignore[assignment]

from usb_guardian.platforms.linux.linux_device_info import (
    collect_usb_sysfs_details,
    find_mount_for_disk,
    get_block_capacity_bytes,
    get_block_mounts,
)
from usb_guardian.platforms.linux.usbguard_manager import USBGuardManager


class USBDetector:
    """Detects connected USB storage devices on Linux — including pre-/dev/sdb blocked drives.

    Two-stage enumeration:
    1. ``subsystem="block", DEVTYPE="disk"`` captures authorized USB drives that already
       have a ``/dev/sdX`` block node, sector capacity, and optional mount point.
    2. ``subsystem="usb", DEVTYPE="usb_device"`` (plus ``USBGuard`` active device table)
       captures newly inserted USB Mass Storage / BadUSB composite drives held at
       ``authorized=0`` **before ``/dev/sdb`` is ever created by the kernel**, so
       administrators can inspect and approve/reject them safely from the dashboard.
    """

    def __init__(
        self,
        context: Any | None = None,
        usbguard: USBGuardManager | None = None,
    ):
        if context is not None:
            self.context = context
        elif pyudev is not None:
            try:
                self.context = pyudev.Context()
            except Exception:
                self.context = None
        else:
            self.context = None

        self.usbguard = usbguard

    def get_connected_devices(self) -> list[dict[str, Any]]:
        """Return list of connected USB mass-storage device dictionaries."""
        devices: list[dict[str, Any]] = []
        seen_ports: set[str] = set()
        seen_vid_pid_serial: set[tuple[str, str, str]] = set()
        mounts = get_block_mounts()

        # Stage 1: Authorized USB block disks (/dev/sdX exists)
        if self.context is not None:
            for device in self.context.list_devices(subsystem="block", DEVTYPE="disk"):
                if device.get("ID_BUS") != "usb":
                    continue

                device_node = getattr(device, "device_node", None) or ""
                sys_name = getattr(device, "sys_name", None) or (
                    Path(device_node).name if device_node else ""
                )

                usb_parent = None
                find_parent = getattr(device, "find_parent", None)
                if callable(find_parent):
                    try:
                        usb_parent = find_parent("usb", "usb_device")
                    except Exception:
                        usb_parent = None

                parent_sys_path = getattr(usb_parent, "sys_path", None) if usb_parent else None
                sysfs_details = collect_usb_sysfs_details(parent_sys_path)

                iface_classes = sysfs_details["interface_classes"] or self._parse_udev_interfaces(
                    device.get("ID_USB_INTERFACES")
                )
                if not iface_classes:
                    iface_classes = ["08"]

                vid = (device.get("ID_VENDOR_ID") or sysfs_details["vendor_id"] or "").lower()
                pid = (device.get("ID_MODEL_ID") or sysfs_details["product_id"] or "").lower()
                serial = device.get("ID_SERIAL_SHORT") or sysfs_details["serial"] or ""
                bus_port = sysfs_details["bus_port"] or (device.get("ID_PATH") or "")

                info: dict[str, Any] = {
                    "device_node": device_node,
                    "vendor_id": vid,
                    "product_id": pid,
                    "manufacturer": (
                        device.get("ID_VENDOR_ENC")
                        or device.get("ID_VENDOR")
                        or sysfs_details["manufacturer"]
                    ),
                    "product": (
                        device.get("ID_MODEL_ENC")
                        or device.get("ID_MODEL")
                        or sysfs_details["product"]
                    ),
                    "serial": serial,
                    "bus": device.get("ID_BUS") or "usb",
                    "bus_port": bus_port,
                    "interface_classes": iface_classes,
                    "mount_point": find_mount_for_disk(device_node, mounts),
                    "capacity_bytes": get_block_capacity_bytes(sys_name),
                    "kernel_authorized": (
                        True
                        if sysfs_details["authorized"] is None
                        else bool(sysfs_details["authorized"])
                    ),
                    "blocked_pre_sdb": False,
                    "platform": "linux",
                    "source": "hardware",
                }
                devices.append(info)
                if bus_port:
                    seen_ports.add(bus_port)
                if vid and pid:
                    seen_vid_pid_serial.add((vid, pid, serial))

            # Stage 2: Pre-/dev/sdb USB devices on subsystem="usb" (e.g., authorized=0)
            for usb_dev in self._iter_usb_bus_devices():
                sys_path = getattr(usb_dev, "sys_path", None)
                sys_name = getattr(usb_dev, "sys_name", None) or (
                    Path(sys_path).name if sys_path else ""
                )
                if not sys_name or sys_name.startswith("usb") or ":" in sys_name:
                    # Skip USB host root hubs (usb1, usb2, ...) and child interfaces (1-2:1.0)
                    continue

                sysfs_details = collect_usb_sysfs_details(sys_path)
                bus_port = sysfs_details["bus_port"] or sys_name
                if bus_port in seen_ports:
                    continue

                iface_classes = sysfs_details["interface_classes"] or self._parse_udev_interfaces(
                    usb_dev.get("ID_USB_INTERFACES")
                )
                # Only track Mass Storage (08h) or composite Storage+X (e.g., 03h+08h BadUSB)
                if "08" not in iface_classes:
                    continue

                vid = (usb_dev.get("ID_VENDOR_ID") or sysfs_details["vendor_id"] or "").lower()
                pid = (usb_dev.get("ID_MODEL_ID") or sysfs_details["product_id"] or "").lower()
                serial = usb_dev.get("ID_SERIAL_SHORT") or sysfs_details["serial"] or ""
                if (vid, pid, serial) in seen_vid_pid_serial and serial:
                    continue

                authorized_flag = sysfs_details["authorized"]
                is_authorized = True if authorized_flag is None else bool(authorized_flag)

                devices.append(
                    {
                        "device_node": "",
                        "vendor_id": vid,
                        "product_id": pid,
                        "manufacturer": (
                            usb_dev.get("ID_VENDOR_ENC")
                            or usb_dev.get("ID_VENDOR")
                            or sysfs_details["manufacturer"]
                        ),
                        "product": (
                            usb_dev.get("ID_MODEL_ENC")
                            or usb_dev.get("ID_MODEL")
                            or sysfs_details["product"]
                        ),
                        "serial": serial,
                        "bus": "usb",
                        "bus_port": bus_port,
                        "interface_classes": iface_classes,
                        "mount_point": "",
                        "capacity_bytes": None,
                        "kernel_authorized": is_authorized,
                        "blocked_pre_sdb": not is_authorized,
                        "platform": "linux",
                        "source": "hardware",
                    }
                )
                seen_ports.add(bus_port)
                if vid and pid:
                    seen_vid_pid_serial.add((vid, pid, serial))

        # Stage 3: Enrich / discover blocked storage devices from USBGuard if active
        ug = self.usbguard
        if ug is not None and ug.is_available():
            for entry in ug.list_devices():
                if "08" not in entry.interface_classes:
                    continue
                if entry.via_port and entry.via_port in seen_ports:
                    continue
                if (entry.vendor_id, entry.product_id, entry.serial) in seen_vid_pid_serial:
                    continue
                devices.append(
                    {
                        "device_node": "",
                        "vendor_id": entry.vendor_id,
                        "product_id": entry.product_id,
                        "manufacturer": "",
                        "product": entry.name or "Blocked USB Storage",
                        "serial": entry.serial,
                        "bus": "usb",
                        "bus_port": entry.via_port,
                        "interface_classes": entry.interface_classes,
                        "mount_point": "",
                        "capacity_bytes": None,
                        "kernel_authorized": entry.target == "allow",
                        "blocked_pre_sdb": entry.target != "allow",
                        "platform": "linux",
                        "source": "hardware",
                    }
                )

        return devices

    def _iter_usb_bus_devices(self) -> list[Any]:
        if self.context is None:
            return []
        try:
            items = list(self.context.list_devices(subsystem="usb", DEVTYPE="usb_device"))
        except TypeError:
            return []
        except Exception:
            return []
        # Filter cleanly in case a test mock ignores keyword filters in list_devices()
        filtered: list[Any] = []
        for item in items:
            if getattr(item, "device_node", "") and str(getattr(item, "device_node", "")).startswith(
                "/dev/sd"
            ):
                continue
            subsys = getattr(item, "subsystem", "usb")
            if subsys != "usb":
                continue
            filtered.append(item)
        return filtered

    @staticmethod
    def _parse_udev_interfaces(raw_interfaces: str | None) -> list[str]:
        """Parse udev ID_USB_INTERFACES format like ':080650:030101:' into ['03', '08']."""
        if not raw_interfaces:
            return []
        classes: set[str] = set()
        for segment in raw_interfaces.strip(":").split(":"):
            if len(segment) >= 2:
                code = segment[:2].lower()
                if all(ch in "0123456789abcdef" for ch in code):
                    classes.add(code)
        return sorted(classes)


if __name__ == "__main__":
    detector = USBDetector(usbguard=USBGuardManager())
    detected_devices = detector.get_connected_devices()

    if not detected_devices:
        print("No USB storage devices detected.")

    for index, dev in enumerate(detected_devices, start=1):
        print(f"\nUSB Storage Device {index}")
        print("-" * 35)
        for key, value in dev.items():
            print(f"{key}: {value}")

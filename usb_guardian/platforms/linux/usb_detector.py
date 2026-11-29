"""Linux USB storage detector using pyudev and sysfs metadata."""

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


class USBDetector:
    """Detects currently connected USB storage devices on Linux."""

    def __init__(self, context: Any | None = None):
        if context is not None:
            self.context = context
        elif pyudev is not None:
            try:
                self.context = pyudev.Context()
            except Exception:
                self.context = None
        else:
            self.context = None

    def get_connected_devices(self) -> list[dict[str, Any]]:
        """Return list of connected USB mass-storage device dictionaries."""
        if self.context is None:
            return []

        devices: list[dict[str, Any]] = []
        mounts = get_block_mounts()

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

            info: dict[str, Any] = {
                "device_node": device_node,
                "vendor_id": device.get("ID_VENDOR_ID") or sysfs_details["vendor_id"],
                "product_id": device.get("ID_MODEL_ID") or sysfs_details["product_id"],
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
                "serial": device.get("ID_SERIAL_SHORT") or sysfs_details["serial"],
                "bus": device.get("ID_BUS"),
                "bus_port": sysfs_details["bus_port"] or (device.get("ID_PATH") or ""),
                "interface_classes": iface_classes,
                "mount_point": find_mount_for_disk(device_node, mounts),
                "capacity_bytes": get_block_capacity_bytes(sys_name),
                "platform": "linux",
                "source": "hardware",
            }

            devices.append(info)

        return devices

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
    detector = USBDetector()
    detected_devices = detector.get_connected_devices()

    if not detected_devices:
        print("No USB storage devices detected.")

    for index, dev in enumerate(detected_devices, start=1):
        print(f"\nUSB Storage Device {index}")
        print("-" * 35)
        for key, value in dev.items():
            print(f"{key}: {value}")

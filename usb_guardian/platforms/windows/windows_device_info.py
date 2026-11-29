"""Windows-specific PnP Device Instance ID parsing and descriptor normalization."""

from __future__ import annotations

import re
from typing import Any

VID_PID_RE = re.compile(
    r"VID_(?P<vid>[0-9A-Fa-f]{4})&PID_(?P<pid>[0-9A-Fa-f]{4})", re.IGNORECASE
)
USBSTOR_VEN_PROD_RE = re.compile(
    r"VEN_(?P<ven>[^&\\]+)&PROD_(?P<prod>[^&\\]+)", re.IGNORECASE
)


def parse_windows_pnp_id(pnp_device_id: str | None) -> dict[str, str]:
    """Extract VID, PID, serial, vendor, and product tokens from Windows PnPDeviceID.

    Supports both ``USB\\VID_0781&PID_5581\\4C53000123456789`` and
    ``USBSTOR\\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\\4C53000123456789&0``.
    """
    result = {
        "vendor_id": "",
        "product_id": "",
        "manufacturer": "",
        "product": "",
        "serial": "",
    }
    if not pnp_device_id:
        return result

    parts = str(pnp_device_id).strip().split("\\")
    if len(parts) >= 2:
        descriptor_segment = parts[1]
        vp_match = VID_PID_RE.search(descriptor_segment)
        if vp_match:
            result["vendor_id"] = vp_match.group("vid").lower()
            result["product_id"] = vp_match.group("pid").lower()

        st_match = USBSTOR_VEN_PROD_RE.search(descriptor_segment)
        if st_match:
            result["manufacturer"] = st_match.group("ven").replace("_", " ").strip()
            result["product"] = st_match.group("prod").replace("_", " ").strip()

    if len(parts) >= 3:
        raw_tail = parts[2].strip()
        # Strip trailing '&0' LUN suffix added by USBSTOR; reject Windows-generated
        # parent-prefix IDs that contain '&' inside the instance token (no USB iSerialNumber)
        if raw_tail.endswith("&0"):
            raw_tail = raw_tail[:-2]
        if "&" not in raw_tail:
            result["serial"] = raw_tail

    return result


def normalize_windows_disk_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """Convert a Windows CIM/WMI disk dictionary into USB Guardian's raw device format."""
    pnp_id = str(entry.get("PNPDeviceID") or "")
    usb_parent_id = str(entry.get("USBParentDeviceID") or "")

    parsed_disk = parse_windows_pnp_id(pnp_id)
    parsed_usb = parse_windows_pnp_id(usb_parent_id)

    vendor_id = parsed_usb["vendor_id"] or parsed_disk["vendor_id"] or str(entry.get("VendorID") or "")
    product_id = parsed_usb["product_id"] or parsed_disk["product_id"] or str(entry.get("ProductID") or "")
    serial = (
        str(entry.get("SerialNumber") or "").strip()
        or parsed_usb["serial"]
        or parsed_disk["serial"]
    )
    if "&" in serial:
        serial = ""

    manufacturer = (
        parsed_disk["manufacturer"]
        or str(entry.get("Manufacturer") or "").replace("(Standard disk drives)", "").strip()
    )
    product = (
        parsed_disk["product"]
        or str(entry.get("Model") or "").replace("USB Device", "").strip()
    )

    classes = ["08"]
    sibling_classes = entry.get("SiblingClasses") or []
    if isinstance(sibling_classes, list):
        for cls_name in sibling_classes:
            lowered = str(cls_name).lower()
            if "hid" in lowered or "keyboard" in lowered:
                classes.append("03")

    drive_letters = entry.get("DriveLetters") or []
    if isinstance(drive_letters, list):
        mount_point = ", ".join(str(d) for d in drive_letters if d)
    else:
        mount_point = str(drive_letters or "")

    return {
        "device_node": str(entry.get("DeviceID") or pnp_id),
        "instance_id": usb_parent_id or pnp_id,
        "bus_port": usb_parent_id or pnp_id,
        "vendor_id": vendor_id.lower(),
        "product_id": product_id.lower(),
        "manufacturer": manufacturer,
        "product": product,
        "serial": serial,
        "interface_classes": sorted(set(classes)),
        "mount_point": mount_point,
        "capacity_bytes": entry.get("Size"),
        "platform": "windows",
        "source": "hardware",
    }

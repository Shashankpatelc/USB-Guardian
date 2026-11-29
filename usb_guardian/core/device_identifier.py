"""Device hardware attribute extraction and normalization."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from usb_guardian.utils.constants import USB_CLASS_MASS_STORAGE
from usb_guardian.utils.validators import (
    is_valid_hex_id,
    is_valid_serial,
    normalize_hex_id,
    normalize_interface_classes,
    normalize_serial,
)


@dataclass
class NormalizedDeviceIdentity:
    """Normalized cross-platform representation of USB hardware descriptors."""

    vendor_id: str
    product_id: str
    manufacturer: str
    product: str
    serial: str
    raw_serial: str
    interface_classes: list[str] = field(default_factory=list)
    device_node: str = ""
    bus_port: str = ""
    mount_point: str = ""
    capacity_bytes: int | None = None
    platform: str = "linux"
    source: str = "hardware"
    has_valid_vid_pid: bool = False
    has_valid_serial: bool = False
    has_complete_identity: bool = False
    identity_confidence: str = "low"


class DeviceIdentifier:
    """Extracts and normalizes USB hardware descriptors from platform adapters."""

    @staticmethod
    def _clean_text(value: Any) -> str:
        if value is None:
            return ""
        text = str(value).replace("_", " ").strip()
        return " ".join(text.split())

    def identify(self, raw_info: dict[str, Any]) -> NormalizedDeviceIdentity:
        """Normalize a raw platform device dictionary into a ``NormalizedDeviceIdentity``."""
        vid = normalize_hex_id(raw_info.get("vendor_id") or raw_info.get("vid"))
        pid = normalize_hex_id(raw_info.get("product_id") or raw_info.get("pid"))

        manufacturer = self._clean_text(
            raw_info.get("manufacturer") or raw_info.get("vendor")
        )
        product = self._clean_text(
            raw_info.get("product") or raw_info.get("model")
        )

        raw_serial = normalize_serial(raw_info.get("serial"))
        valid_serial = is_valid_serial(raw_serial)
        clean_serial = raw_serial if valid_serial else ""

        classes = normalize_interface_classes(raw_info.get("interface_classes"))
        if not classes:
            # Storage detectors target USB mass storage disks when interface list is omitted
            classes = [USB_CLASS_MASS_STORAGE]

        device_node = str(raw_info.get("device_node") or "").strip()
        bus_port = str(
            raw_info.get("bus_port")
            or raw_info.get("instance_id")
            or raw_info.get("devpath")
            or ""
        ).strip()
        mount_point = str(raw_info.get("mount_point") or "").strip()

        raw_cap = raw_info.get("capacity_bytes")
        capacity_bytes: int | None = None
        if raw_cap is not None:
            try:
                parsed_cap = int(raw_cap)
                if parsed_cap > 0:
                    capacity_bytes = parsed_cap
            except (TypeError, ValueError):
                capacity_bytes = None

        platform = str(raw_info.get("platform") or "linux").strip().lower()
        source = str(raw_info.get("source") or "hardware").strip().lower()

        valid_vid_pid = is_valid_hex_id(vid) and is_valid_hex_id(pid)
        # Strict Zero-Trust rule: VID/PID alone is NEVER complete identity
        complete_identity = bool(valid_vid_pid and valid_serial)

        if complete_identity:
            confidence = "high"
        elif valid_vid_pid:
            confidence = "partial"
        else:
            confidence = "low"

        return NormalizedDeviceIdentity(
            vendor_id=vid or "0000",
            product_id=pid or "0000",
            manufacturer=manufacturer,
            product=product,
            serial=clean_serial,
            raw_serial=raw_serial,
            interface_classes=classes,
            device_node=device_node,
            bus_port=bus_port,
            mount_point=mount_point,
            capacity_bytes=capacity_bytes,
            platform=platform,
            source=source,
            has_valid_vid_pid=valid_vid_pid,
            has_valid_serial=valid_serial,
            has_complete_identity=complete_identity,
            identity_confidence=confidence,
        )

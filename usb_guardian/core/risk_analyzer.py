"""Hardware risk scoring and anomaly indicator analysis for USB devices."""

from __future__ import annotations

from dataclasses import dataclass, field

from usb_guardian.core.device_identifier import NormalizedDeviceIdentity
from usb_guardian.database.models import DeviceRecord
from usb_guardian.utils.constants import (
    RISK_CRITICAL,
    RISK_HIGH,
    RISK_LOW,
    RISK_MEDIUM,
    USB_CLASS_HID,
    USB_CLASS_MASS_STORAGE,
    USB_CLASS_VENDOR_SPECIFIC,
    USB_CLASS_WIRELESS,
)


@dataclass
class RiskAssessment:
    """Result of evaluating hardware anomalies on a USB device."""

    score: int
    level: str
    reasons: list[str] = field(default_factory=list)
    is_composite_hid_storage: bool = False
    has_serial_collision: bool = False


class RiskAnalyzer:
    """Evaluates USB hardware descriptors and historical context for threat indicators."""

    def evaluate(
        self,
        identity: NormalizedDeviceIdentity,
        same_serial_devices: list[DeviceRecord] | None = None,
        recent_event_count: int = 0,
    ) -> RiskAssessment:
        score = 0
        reasons: list[str] = []
        classes = set(identity.interface_classes)

        is_composite_hid_storage = (
            USB_CLASS_MASS_STORAGE in classes and USB_CLASS_HID in classes
        )
        if is_composite_hid_storage:
            score += 70
            reasons.append(
                "Composite USB device exposes both Mass Storage (08h) and HID Keyboard/Mouse (03h) interfaces (BadUSB / keystroke-injection risk)."
            )

        if not identity.has_valid_vid_pid:
            score += 45
            reasons.append(
                "Missing or invalid USB Vendor ID / Product ID descriptor."
            )

        if not identity.has_valid_serial:
            score += 35
            if identity.raw_serial:
                reasons.append(
                    f"Generic or unverifiable USB serial descriptor ('{identity.raw_serial}'); hardware authenticity cannot be proven."
                )
            else:
                reasons.append(
                    "Missing USB serial number descriptor; VID/PID alone cannot prove device identity."
                )

        if not identity.manufacturer or not identity.product:
            score += 10
            reasons.append(
                "Incomplete USB string descriptors (missing manufacturer or product name)."
            )

        if USB_CLASS_VENDOR_SPECIFIC in classes and USB_CLASS_MASS_STORAGE in classes:
            score += 20
            reasons.append(
                "Composite device exposes Vendor-Specific (FFh) interface alongside Mass Storage."
            )

        if USB_CLASS_WIRELESS in classes and USB_CLASS_MASS_STORAGE in classes:
            score += 25
            reasons.append(
                "Composite device exposes Wireless Controller (E0h) interface alongside Mass Storage."
            )

        has_serial_collision = False
        if identity.has_valid_serial and same_serial_devices:
            for existing in same_serial_devices:
                if (
                    existing.vendor_id != identity.vendor_id
                    or existing.product_id != identity.product_id
                ):
                    has_serial_collision = True
                    break
        if has_serial_collision:
            score += 65
            reasons.append(
                "Serial number collision detected across mismatched VID/PID pair (possible descriptor spoofing/cloning)."
            )

        if recent_event_count >= 5:
            score += 20
            reasons.append(
                f"Rapid connection flapping detected ({recent_event_count} recent events)."
            )

        bounded_score = min(score, 100)
        if bounded_score >= 70:
            level = RISK_CRITICAL
        elif bounded_score >= 45:
            level = RISK_HIGH
        elif bounded_score >= 20:
            level = RISK_MEDIUM
        else:
            level = RISK_LOW

        return RiskAssessment(
            score=bounded_score,
            level=level,
            reasons=reasons,
            is_composite_hid_storage=is_composite_hid_storage,
            has_serial_collision=has_serial_collision,
        )

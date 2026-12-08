"""Heuristic risk scoring for USB devices.

The score is a *hint* shown to the administrator, never an access-control
decision. Risk signals are additive and capped at 100. Every signal records the
reason so the dashboard can explain itself.

Signals are intentionally conservative about certainty: a composite HID+storage
device is suspicious but is also exactly how some keyboards with firmware
update partitions appear, so it raises risk without alone proving malice.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from usbguardian.core.fingerprint import FingerprintResult, compute_fingerprint
from usbguardian.core.models import USBDevice


@dataclass(frozen=True)
class RiskSignal:
    code: str
    weight: int
    description: str

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "weight": self.weight, "description": self.description}


@dataclass
class RiskAssessment:
    score: int = 0
    level: str = "low"
    signals: list[RiskSignal] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "level": self.level,
            "signals": [s.to_dict() for s in self.signals],
        }


def risk_level_for(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 45:
        return "high"
    if score >= 20:
        return "medium"
    return "low"


def assess_risk(
    device: USBDevice,
    *,
    fingerprint: FingerprintResult | None = None,
    collision_count: int = 0,
    blocked: bool = False,
) -> RiskAssessment:
    fp = fingerprint or compute_fingerprint(device)
    signals: list[RiskSignal] = []

    if fp.serial_quality == "missing":
        signals.append(
            RiskSignal(
                "missing_serial",
                30,
                "No serial number: the device cannot be uniquely identified, so trust covers any look-alike.",
            )
        )
    elif fp.serial_quality == "generic":
        signals.append(
            RiskSignal(
                "generic_serial",
                25,
                "Generic placeholder serial: many devices share it, so it does not identify this device.",
            )
        )

    if collision_count > 1:
        signals.append(
            RiskSignal(
                "serial_collision",
                30,
                f"Serial number is shared by {collision_count} devices (cloned firmware or cheap hardware).",
            )
        )

    if device.contains_storage_and_hid:
        signals.append(
            RiskSignal(
                "composite_hid_storage",
                35,
                "Device exposes keyboard/mouse input and mass storage at once — typical of a badUSB-style device.",
            )
        )
    elif device.is_hid and device.is_composite and not (device.is_keyboard or device.is_mouse):
        signals.append(
            RiskSignal("composite_hid", 10, "Composite HID device with unusual interface combination.")
        )

    if device.is_storage and not device.serial:
        signals.append(RiskSignal("storage_without_serial", 10, "Mass storage device with no serial number."))

    unknown_classes = [c for c in device.interface_classes if c not in {"03", "08", "09", "02", "0a", "e0", "00"}]
    if unknown_classes:
        signals.append(
            RiskSignal(
                "unusual_interface_class",
                10,
                f"Uncommon USB interface classes present: {', '.join(unknown_classes)}.",
            )
        )

    if device.is_hid and device.is_keyboard and device.is_storage is False and fp.serial_quality != "present":
        # Keyboards without serials on their own are noisy; only note it once.
        signals.append(
            RiskSignal("hid_without_identity", 15, "Input device without a usable serial number.")
        )

    if blocked:
        signals.append(RiskSignal("blocked_by_policy", 20, "Administrator blocklist entry exists for this device."))

    score = min(100, sum(signal.weight for signal in signals))
    return RiskAssessment(score=score, level=risk_level_for(score), signals=signals)

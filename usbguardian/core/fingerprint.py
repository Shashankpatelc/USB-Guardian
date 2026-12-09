"""Stable device fingerprinting and identity-quality checks.

A USB descriptor is *not* a cryptographic identity. Vendor/product IDs are
trivially cloneable, and plenty of inexpensive devices ship with no serial
number, a shared placeholder serial, or a serial that changes after a firmware
update. The fingerprint below is a convenience for tracking a *previously seen
descriptor set*; it is explicitly not authentication.

Fingerprint inputs (version ``USBG-FPv1``):

* vendor ID and product ID
* serial number, when one is present and not a known placeholder
* sorted USB interface class/subclass/protocol tuples
* bcdDevice (firmware revision), which helps separate identical models
* for devices with no usable serial: the physical port path, because two
  identical devices cannot otherwise be told apart. Such fingerprints are
  flagged ``stable=False`` and can change if the device is moved to another
  port.

Deliberately excluded: bus/device numbers (they change on every replug),
mount points, device nodes, timestamps, and anything else ephemeral.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

from usbguardian.core.models import USBDevice

FINGERPRINT_VERSION = "USBG-FPv1"

#: Serial numbers that firmware ships when it has no real serial. Compared
#: case-insensitively after stripping whitespace.
GENERIC_SERIALS = frozenset(
    {
        "",
        "0",
        "00",
        "01",
        "abc",
        "abcdef",
        "1234",
        "12345",
        "123456",
        "1234567890",
        "0123456789",
        "0123456789ab",
        "0123456789abcdef",
        "000000000000",
        "0000000000000000",
        "1111111111",
        "9999999999",
        "ffffffff",
        "none",
        "n/a",
        "na",
        "null",
        "unknown",
        "default",
        "serial",
        "serialnumber",
        "usb",
        "usbdevice",
        "generic",
        "chipsb",
        "usbserial",
    }
)

_REPEATED_RE = re.compile(r"^(.)\1+$")
_HEX_ONLY_RE = re.compile(r"^[0-9a-f]+$")


def serial_quality(serial: str | None) -> str:
    """Classify a serial as ``missing``, ``generic`` or ``present``."""

    if serial is None:
        return "missing"
    text = str(serial).strip()
    if not text:
        return "missing"
    lowered = text.lower()
    if lowered in GENERIC_SERIALS:
        return "generic"
    if _REPEATED_RE.match(lowered):
        return "generic"
    if len(lowered) < 4:
        return "generic"
    if _HEX_ONLY_RE.match(lowered) and lowered in {"0" * len(lowered), "f" * len(lowered)}:
        return "generic"
    return "present"


@dataclass(frozen=True)
class FingerprintResult:
    value: str
    version: str
    stable: bool
    identity_complete: bool
    serial_quality: str
    canonical: str
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.value,
            "fingerprint_version": self.version,
            "stable": self.stable,
            "identity_complete": self.identity_complete,
            "serial_quality": self.serial_quality,
            "warnings": list(self.warnings),
        }


def _canonical_interfaces(device: USBDevice) -> list[str]:
    entries: list[str] = []
    for iface in device.interfaces:
        entries.append(
            ":".join(
                [
                    iface.class_code or "??",
                    iface.subclass or "??",
                    iface.protocol or "??",
                ]
            )
        )
    return sorted(set(entries))


def compute_fingerprint(device: USBDevice) -> FingerprintResult:
    """Return the stable fingerprint plus identity-quality metadata."""

    quality = serial_quality(device.serial)
    warnings: list[str] = []
    if quality == "missing":
        warnings.append("Device reports no serial number; identity is not unique.")
    elif quality == "generic":
        warnings.append("Device reports a generic placeholder serial; it is not unique.")

    has_serial = quality == "present"
    interfaces = _canonical_interfaces(device)
    parts = [
        FINGERPRINT_VERSION,
        f"vid={device.vendor_id}",
        f"pid={device.product_id}",
        f"serial={device.serial.casefold() if has_serial else '-'}",
        f"ifaces={','.join(interfaces) if interfaces else '-'}",
        f"bcd={device.bcd_device or '-'}",
    ]
    if not has_serial:
        # Without a serial the only differentiator between two identical models
        # is where they are plugged in. That is a hint, not an identity.
        parts.append(f"port={device.port_path or '-'}")
        warnings.append("Fingerprint uses the physical port; it changes if the device is moved.")
    canonical = "|".join(parts)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    identity_complete = has_serial and bool(interfaces) and bool(device.vendor_id) and bool(device.product_id)
    return FingerprintResult(
        value=f"fp1:{digest}",
        version=FINGERPRINT_VERSION,
        stable=has_serial,
        identity_complete=identity_complete,
        serial_quality=quality,
        canonical=canonical,
        warnings=tuple(warnings),
    )


def short_fingerprint(value: str, *, length: int = 12) -> str:
    """Display form: ``fp1:abcd1234efgh`` -> ``abcd1234efgh``."""

    if not value:
        return ""
    body = value.split(":", 1)[1] if ":" in value else value
    return body[:length]


def fingerprint_for_device(device: USBDevice) -> str:
    return compute_fingerprint(device).value


def identity_summary(device: USBDevice) -> dict[str, Any]:
    """Everything the UI/API needs to describe a device's identity honestly."""

    fp = compute_fingerprint(device)
    return {
        "vendor_id": device.vendor_id,
        "product_id": device.product_id,
        "serial": device.serial,
        "serial_quality": fp.serial_quality,
        "manufacturer": device.manufacturer,
        "product": device.product,
        "interface_classes": device.interface_classes,
        "fingerprint": fp.value,
        "fingerprint_short": short_fingerprint(fp.value),
        "fingerprint_version": fp.version,
        "stable": fp.stable,
        "identity_complete": fp.identity_complete,
        "identity_warnings": list(fp.warnings),
        "note": "Fingerprints are descriptive, not cryptographic proof of identity.",
    }


def detect_serial_collisions(devices: list[USBDevice]) -> list[dict[str, Any]]:
    """Find serial numbers shared by devices that are otherwise different.

    Two devices reporting the same serial is common with cheap hardware and is
    a reason to distrust the serial as an identity. Identical duplicates of the
    same model (same VID/PID/interface set) are reported too, because a trust
    decision for one then silently covers the other.
    """

    by_serial: dict[str, list[USBDevice]] = {}
    for device in devices:
        if serial_quality(device.serial) != "present":
            continue
        assert device.serial is not None
        by_serial.setdefault(device.serial.casefold(), []).append(device)

    collisions: list[dict[str, Any]] = []
    for serial, group in sorted(by_serial.items()):
        if len(group) < 2:
            continue
        models = {(d.vendor_id, d.product_id) for d in group}
        collisions.append(
            {
                "serial": serial,
                "count": len(group),
                "same_model": len(models) == 1,
                "devices": [
                    {
                        "vendor_id": d.vendor_id,
                        "product_id": d.product_id,
                        "product": d.product,
                        "port_path": d.port_path,
                        "fingerprint": fingerprint_for_device(d),
                    }
                    for d in group
                ],
            }
        )
    return collisions

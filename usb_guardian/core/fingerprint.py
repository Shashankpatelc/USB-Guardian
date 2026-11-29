"""Deterministic USB device fingerprinting with missing/duplicate serial handling."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from usb_guardian.core.device_identifier import NormalizedDeviceIdentity


@dataclass(frozen=True)
class FingerprintResult:
    """Generated SHA-256 fingerprint along with stability metadata."""

    fingerprint: str
    canonical_material: str
    is_port_bound: bool
    identity_confidence: str


class FingerprintGenerator:
    """Generates cryptographic device fingerprints from normalized USB attributes.

    Design principles:
    1. When a device has complete hardware identity (valid VID, PID, and non-generic
       serial), the fingerprint is derived from ``vid|pid|serial|interface_classes``
       so the same physical device keeps one deterministic fingerprint across ports
       and across Linux/Windows hosts.
    2. When a device lacks a valid serial number (or has a generic placeholder like
       ``00000000``), VID/PID alone is insufficient to distinguish two physical drives
       of the same model. The generator binds the fingerprint to ``bus_port`` (or
       ``device_node``) and marks ``is_port_bound=True`` so duplicate serial-less
       devices are never conflated and cannot receive permanent trust.
    """

    VERSION_PREFIX = "usbg-fp-v1"

    def generate(self, identity: NormalizedDeviceIdentity) -> FingerprintResult:
        classes_token = ",".join(sorted(identity.interface_classes)) or "08"

        if identity.has_complete_identity:
            material = (
                f"{self.VERSION_PREFIX}|complete"
                f"|vid={identity.vendor_id}"
                f"|pid={identity.product_id}"
                f"|serial={identity.serial}"
                f"|classes={classes_token}"
            )
            is_port_bound = False
        else:
            disambiguator = (
                identity.bus_port
                or identity.device_node
                or f"{identity.manufacturer}:{identity.product}:{identity.raw_serial or 'noserial'}"
            )
            material = (
                f"{self.VERSION_PREFIX}|partial"
                f"|vid={identity.vendor_id}"
                f"|pid={identity.product_id}"
                f"|raw_serial={identity.raw_serial or 'missing'}"
                f"|classes={classes_token}"
                f"|port={disambiguator}"
            )
            is_port_bound = True

        digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
        return FingerprintResult(
            fingerprint=digest,
            canonical_material=material,
            is_port_bound=is_port_bound,
            identity_confidence=identity.identity_confidence,
        )

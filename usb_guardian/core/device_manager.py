"""Connected USB device registration, lookup, and lifecycle state management."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from usb_guardian.core.device_identifier import DeviceIdentifier, NormalizedDeviceIdentity
from usb_guardian.core.fingerprint import FingerprintGenerator, FingerprintResult
from usb_guardian.core.risk_analyzer import RiskAnalyzer, RiskAssessment
from usb_guardian.database.models import DeviceRecord
from usb_guardian.database.repository import Repository
from usb_guardian.utils.helpers import parse_iso_timestamp, utc_now, utc_now_iso


class DeviceManager:
    """Coordinates device identification, fingerprinting, risk analysis, and persistence."""

    def __init__(
        self,
        repository: Repository,
        identifier: DeviceIdentifier | None = None,
        fingerprint_generator: FingerprintGenerator | None = None,
        risk_analyzer: RiskAnalyzer | None = None,
    ):
        self.repository = repository
        self.identifier = identifier or DeviceIdentifier()
        self.fingerprint_generator = fingerprint_generator or FingerprintGenerator()
        self.risk_analyzer = risk_analyzer or RiskAnalyzer()

    def register_raw_device(
        self, raw_info: dict[str, Any], connection_state: str = "connected"
    ) -> tuple[DeviceRecord, NormalizedDeviceIdentity, FingerprintResult, RiskAssessment]:
        """Identify, fingerprint, score risk, and persist a raw platform device dictionary."""
        identity = self.identifier.identify(raw_info)
        fp_result = self.fingerprint_generator.generate(identity)

        same_serial = (
            self.repository.find_devices_by_serial(identity.serial)
            if identity.has_valid_serial
            else []
        )
        recent_events = self.repository.list_device_events(
            fingerprint=fp_result.fingerprint, limit=15
        )
        cutoff = utc_now() - timedelta(seconds=60)
        flapping_count = sum(
            1
            for ev in recent_events
            if ev.event_type in ("device_connected", "device_disconnected")
            and (ts := parse_iso_timestamp(ev.timestamp)) is not None
            and ts >= cutoff
        )
        risk = self.risk_analyzer.evaluate(
            identity=identity,
            same_serial_devices=same_serial,
            recent_event_count=flapping_count,
        )

        now = utc_now_iso()
        record = DeviceRecord(
            fingerprint=fp_result.fingerprint,
            vendor_id=identity.vendor_id,
            product_id=identity.product_id,
            manufacturer=identity.manufacturer,
            product=identity.product,
            serial=identity.serial or identity.raw_serial,
            interface_classes=identity.interface_classes,
            device_node=identity.device_node,
            bus_port=identity.bus_port,
            mount_point=identity.mount_point,
            capacity_bytes=identity.capacity_bytes,
            platform=identity.platform,
            source=identity.source,
            identity_confidence=identity.identity_confidence,
            has_complete_identity=identity.has_complete_identity,
            risk_level=risk.level,
            risk_score=risk.score,
            risk_reasons=risk.reasons,
            connection_state=connection_state,
            first_seen=now,
            last_seen=now,
        )
        saved = self.repository.upsert_device(record)
        return saved, identity, fp_result, risk

    def mark_disconnected(self, fingerprint: str) -> DeviceRecord | None:
        """Mark a device as disconnected while retaining its historical identity record."""
        self.repository.update_device_connection_state(
            fingerprint=fingerprint,
            connection_state="disconnected",
            device_node="",
            mount_point="",
        )
        return self.repository.get_device(fingerprint)

    def sync_connected_hardware_devices(
        self, active_fingerprints: set[str]
    ) -> list[DeviceRecord]:
        """Mark previously connected *hardware* devices absent from *active_fingerprints* as disconnected."""
        disconnected_now: list[DeviceRecord] = []
        for device in self.repository.list_devices(connection_state="connected"):
            if device.source == "hardware" and device.fingerprint not in active_fingerprints:
                updated = self.mark_disconnected(device.fingerprint)
                if updated:
                    disconnected_now.append(updated)
        return disconnected_now

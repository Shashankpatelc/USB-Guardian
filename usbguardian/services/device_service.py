"""Device registry and the policy pipeline.

This is where a raw :class:`USBDevice` becomes a fully described record:

1. fingerprint it,
2. look up trust and serial collisions,
3. score risk,
4. ask the policy engine for a decision,
5. persist device + decision + event, raise alerts when warranted.

A denial is *applied* to the OS when a real backend is active (USBGuard or the
privileged helper), the device is not simulated, and
``policy.auto_enforce_denials`` is on — otherwise a default-deny policy would
only be a label in a table while the operating system still mounted the drive.
Every attempt is logged with its outcome (applied / failed / not available) and
the backend's own words, and a protected input device or hub is never passed to
a backend. Administrator actions in :mod:`usbguardian.services.trust_service`
remain the only path for allow actions and for anything beyond a denial.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Iterable

from usbguardian.core.config import Config
from usbguardian.core.fingerprint import (
    compute_fingerprint,
    detect_serial_collisions,
    identity_summary,
    short_fingerprint,
)
from usbguardian.core.models import (
    AlertSeverity,
    EnforcementLevel,
    EventType,
    TrustState,
    USBDevice,
)
from usbguardian.core.policy import PolicyDecision, evaluate_device
from usbguardian.core.util import isoformat_z, utcnow
from usbguardian.database.repositories import (
    AlertRepository,
    DeviceRepository,
    EventRepository,
    ScanRepository,
    TrustRepository,
)
from usbguardian.linux.detector import DetectionEvent
from usbguardian.linux.sysfs import BlockDeviceResolver, SysfsResolver

log = logging.getLogger(__name__)


@dataclass
class DeviceRecord:
    """A device enriched with policy, trust, risk and enforcement context."""

    device: USBDevice
    fingerprint: str
    decision: PolicyDecision
    trust: dict[str, Any] | None
    identity: dict[str, Any]
    connected: bool
    enforcement_level: EnforcementLevel
    enforcement_active: bool
    scan: dict[str, Any] | None = None
    alerts: list[dict[str, Any]] = field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None
    simulated: bool = False
    mount_point: str | None = None

    def to_dict(self) -> dict[str, Any]:
        trust_state = self.trust["effective_state"] if self.trust else "untrusted"
        return {
            "fingerprint": self.fingerprint,
            "fingerprint_short": short_fingerprint(self.fingerprint),
            "device": self.device.to_dict(),
            "display_name": self.device.display_name,
            "identity": self.identity,
            "connected": self.connected,
            "simulated": self.simulated,
            "mount_point": self.mount_point,
            "risk": self.decision.risk.to_dict(),
            "decision": self.decision.to_dict(),
            "trust": self.trust,
            "trust_state": trust_state,
            "enforcement": {
                "level": self.enforcement_level.value,
                "active": self.enforcement_active,
                "label": _enforcement_label(self.enforcement_level, self.enforcement_active),
            },
            "scan": self.scan,
            "alerts": self.alerts,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }


def _enforcement_label(level: EnforcementLevel, active: bool) -> str:
    if level == EnforcementLevel.NONE:
        return "Database policy only — not enforced by the OS"
    if level == EnforcementLevel.SIMULATED:
        return "Simulated device — no enforcement applies"
    if active:
        return f"Enforced by {level.value}"
    return f"{level.value} available but not applied to this device"


class DeviceService:
    def __init__(
        self,
        config: Config,
        *,
        devices: DeviceRepository,
        trust: TrustRepository,
        events: EventRepository,
        alerts: AlertRepository,
        scans: ScanRepository,
        resolver: SysfsResolver | None = None,
        blocks: BlockDeviceResolver | None = None,
    ):
        self.config = config
        self.devices = devices
        self.trust = trust
        self.events = events
        self.alerts = alerts
        self.scans = scans
        self.resolver = resolver or SysfsResolver()
        self.blocks = blocks or BlockDeviceResolver()
        #: Set by the app factory once the enforcement manager is built.
        self.enforcement_level = EnforcementLevel.NONE
        self.enforcement_explanation = "No enforcement backend active."
        #: Backend object used to apply denials to the OS. ``None`` means the
        #: pipeline is record-only (tests, CLI inspection, no backend).
        self.enforcement_backend = None
        #: Live policy accessor; replaced by the app factory with the policy
        #: service so runtime changes take effect immediately.
        self.policy_provider = lambda: self.config.policy

    def policy(self):
        return self.policy_provider()

    # ------------------------------------------------------------------
    def set_enforcement(self, level: EnforcementLevel, explanation: str) -> None:
        self.enforcement_level = level
        self.enforcement_explanation = explanation

    def _current_devices(self) -> list[USBDevice]:
        return self.resolver.scan()

    def _collision_counts(self, devices: Iterable[USBDevice] | None = None) -> dict[str, int]:
        pool = list(devices) if devices is not None else self._current_devices()
        counts: dict[str, int] = {}
        for collision in detect_serial_collisions(pool):
            for item in collision["devices"]:
                counts[item["fingerprint"]] = collision["count"]
        return counts

    def evaluate(self, device: USBDevice, *, collision_count: int | None = None) -> DeviceRecord:
        fp = compute_fingerprint(device)
        trust_record = self.trust.get(fp.value)
        if collision_count is None:
            collision_count = self._collision_counts().get(fp.value, 0)
        decision = evaluate_device(
            device,
            policy=self.policy(),
            trust=trust_record,
            enforcement=self.enforcement_level,
            collision_count=collision_count,
            fingerprint=fp,
        )
        stored = self.devices.get(fp.value)
        scan_row = self.scans.latest_for_device(fp.value)
        mount_point = device.mount_point or (stored or {}).get("last_mount_point")
        trust_payload = None
        if trust_record is not None:
            trust_payload = trust_record.to_dict()
            trust_payload["fingerprint_short"] = short_fingerprint(trust_record.fingerprint)
        return DeviceRecord(
            device=device,
            fingerprint=fp.value,
            decision=decision,
            trust=trust_payload,
            identity=identity_summary(device),
            connected=device.connected,
            enforcement_level=self.enforcement_level,
            enforcement_active=trust_record is not None and trust_record.state == TrustState.BLOCKED
            and self.enforcement_level in (EnforcementLevel.USBGUARD, EnforcementLevel.SYSFS),
            scan=scan_row,
            first_seen=(stored or {}).get("first_seen"),
            last_seen=(stored or {}).get("last_seen"),
            simulated=device.simulated,
            mount_point=mount_point,
        )

    # ------------------------------------------------------------------
    def ingest(
        self,
        device: USBDevice,
        *,
        source: str = "udev",
        actor: str = "monitor",
    ) -> DeviceRecord:
        """Persist a newly connected device and evaluate policy."""

        fp = compute_fingerprint(device)
        device.first_seen = (self.devices.get(fp.value) or {}).get("first_seen") or device.first_seen
        device.last_seen = isoformat_z(utcnow())
        collisions = self._collision_counts()
        collision_count = collisions.get(fp.value, 0)
        # Attach an already-mounted filesystem if one exists for this device.
        if device.is_storage and not device.mount_point:
            for block in self.blocks.usb_storage_block_devices():
                if block.get("mount_point"):
                    device.mount_point = block["mount_point"]
                    device.block_device = block["devnode"]
                    break
        record = self.evaluate(device, collision_count=collision_count)
        self.devices.upsert(
            device,
            fp.value,
            identity_complete=fp.identity_complete,
            serial_quality=fp.serial_quality,
            risk_score=record.decision.risk.score,
            risk_level=record.decision.risk.level,
            connected=device.connected,
        )
        self.events.add(
            EventType.DEVICE_CONNECTED.value,
            f"Device connected: {device.display_name} ({device.vendor_id}:{device.product_id}).",
            fingerprint=fp.value,
            device_name=device.display_name,
            actor=actor,
            metadata={"source": source, "identity": record.identity, "decision": record.decision.to_dict()},
        )
        self.events.add(
            EventType.POLICY_DECISION.value,
            f"Policy: {record.decision.action.value} — {record.decision.explanation}",
            severity="info" if record.decision.allowed else "medium",
            fingerprint=fp.value,
            device_name=device.display_name,
            actor="policy-engine",
            metadata=record.decision.to_dict(),
        )
        if record.decision.denied:
            self._apply_denial(device, record, fp.value, actor=actor)
        self._raise_identity_alerts(device, fp, collision_count)
        if record.decision.reason.value == "composite_hid_storage":
            self.alerts.raise_alert(
                severity=AlertSeverity.HIGH,
                kind="composite_hid_storage",
                title="Composite HID + storage device blocked",
                message=(
                    f"{device.display_name} exposes keyboard/mouse input and mass storage at the same time. "
                    "Review it before granting access."
                ),
                fingerprint=fp.value,
                device_name=device.display_name,
                metadata={"vendor_id": device.vendor_id, "product_id": device.product_id},
            )
            self.events.add(
                EventType.ALERT_RAISED.value,
                "High-severity alert: composite HID + storage device detected.",
                severity="high",
                fingerprint=fp.value,
                device_name=device.display_name,
                actor="policy-engine",
            )
        return record

    def _apply_denial(self, device: USBDevice, record: DeviceRecord, fingerprint: str, *, actor: str) -> None:
        """Ask the active backend to deny a device the policy just refused.

        Three honest outcomes are recorded separately: applied, backend failed,
        or no backend at all. Nothing here can raise: a failing backend must not
        take down the monitor thread.
        """

        decision = record.decision
        name = device.display_name
        if device.simulated:
            # Simulated devices are fixture data; touching the OS would be wrong.
            return
        if decision.protected:
            # Belt and braces: the policy survives its own restart rule too.
            self.events.add(
                EventType.POLICY_DECISION.value,
                f"{name} was not passed to the enforcement backend because it is a "
                "protected keyboard, mouse or hub.",
                severity="info",
                fingerprint=fingerprint,
                device_name=name,
                actor="policy-engine",
            )
            return
        backend = self.enforcement_backend
        if not self.policy().auto_enforce_denials:
            self.events.add(
                EventType.ENFORCEMENT_NOT_AVAILABLE.value,
                "Denied in the database only: automatic enforcement is disabled by policy "
                "(policy.auto_enforce_denials = false).",
                severity="medium",
                fingerprint=fingerprint,
                device_name=name,
                actor="policy-engine",
            )
            return
        if backend is None or self.enforcement_level == EnforcementLevel.NONE:
            self.events.add(
                EventType.ENFORCEMENT_NOT_AVAILABLE.value,
                "Denied in the database only: no OS-level enforcement backend is active, "
                "so the operating system still exposes this device. See docs/RECOVERY.md "
                "and install USBGuard or the privileged helper.",
                severity="medium",
                fingerprint=fingerprint,
                device_name=name,
                actor="policy-engine",
            )
            self.alerts.raise_alert(
                severity=AlertSeverity.MEDIUM,
                kind="enforcement_not_available",
                title="Denied device not blocked by the OS",
                message=(
                    f"{name} is denied by policy but no enforcement backend is active, so the OS still "
                    "allows it. Install USBGuard or the privileged helper to actually block it."
                ),
                fingerprint=fingerprint,
                device_name=name,
                metadata={"enforcement": decision.enforcement.value},
            )
            return
        try:
            result = backend.deny(device)
        except Exception as exc:  # noqa: BLE001 - the monitor thread must survive
            log.exception("enforcement backend raised while denying a device")
            self.events.add(
                EventType.ENFORCEMENT_FAILED.value,
                f"Enforcement backend raised an error while denying {name}: {exc}",
                severity="high",
                fingerprint=fingerprint,
                device_name=name,
                actor="policy-engine",
                metadata={"error": str(exc)[:300]},
            )
            return
        if result.applied:
            self.events.add(
                EventType.ENFORCEMENT_APPLIED.value,
                f"Policy denial applied to the OS for {name}: {result.message}",
                severity="medium",
                fingerprint=fingerprint,
                device_name=name,
                actor="policy-engine",
                metadata=result.to_dict(),
            )
            return
        self.events.add(
            EventType.ENFORCEMENT_FAILED.value,
            f"Policy denial could NOT be applied for {name}: {result.message}",
            severity="high",
            fingerprint=fingerprint,
            device_name=name,
            actor="policy-engine",
            metadata=result.to_dict(),
        )
        self.alerts.raise_alert(
            severity=AlertSeverity.HIGH,
            kind="enforcement_failed",
            title="Device denied by policy but still exposed",
            message=f"The enforcement backend could not block {name}: {result.message}",
            fingerprint=fingerprint,
            device_name=name,
            metadata=result.to_dict(),
        )

    def _raise_identity_alerts(self, device: USBDevice, fp, collision_count: int) -> None:
        if fp.serial_quality in ("missing", "generic") and device.is_storage:
            self.alerts.raise_alert(
                severity=AlertSeverity.MEDIUM,
                kind=f"{fp.serial_quality}_serial",
                title=f"Storage device with {fp.serial_quality} serial number",
                message=(
                    f"{device.display_name} has no unique serial number, so its identity cannot be verified. "
                    "Temporary authorization is the safest option."
                ),
                fingerprint=fp.value,
                device_name=device.display_name,
                metadata={"serial_quality": fp.serial_quality},
            )
        if collision_count > 1:
            self.alerts.raise_alert(
                severity=AlertSeverity.MEDIUM,
                kind="serial_collision",
                title="Serial number shared by multiple devices",
                message=(
                    f"Serial number on {device.display_name} is used by {collision_count} devices. "
                    "Trust granted to one may apply to all of them."
                ),
                fingerprint=fp.value,
                device_name=device.display_name,
                metadata={"count": collision_count, "serial": device.serial},
            )

    def mark_disconnected(self, device: USBDevice, *, source: str = "udev", actor: str = "monitor") -> None:
        fp = compute_fingerprint(device)
        self.devices.set_connected(fp.value, False)
        self.events.add(
            EventType.DEVICE_DISCONNECTED.value,
            f"Device disconnected: {device.display_name} ({device.vendor_id}:{device.product_id}).",
            fingerprint=fp.value,
            device_name=device.display_name,
            actor=actor,
            metadata={"source": source},
        )

    # ------------------------------------------------------------------
    def refresh(self) -> list[DeviceRecord]:
        """Re-sync connected state from sysfs (used by the polling loop and UI)."""

        seen: set[str] = set()
        records: list[DeviceRecord] = []
        devices = self._current_devices()
        collisions = self._collision_counts(devices)
        for device in devices:
            fp = compute_fingerprint(device)
            seen.add(fp.value)
            records.append(self.evaluate(device, collision_count=collisions.get(fp.value, 0)))
        for stored in self.devices.list(connected=True, limit=10000):
            if stored["fingerprint"] not in seen:
                self.devices.set_connected(stored["fingerprint"], False)
        return records

    def list_records(
        self,
        *,
        include_disconnected: bool = True,
        status_filter: str | None = None,
        search: str | None = None,
    ) -> list[DeviceRecord]:
        records = self.refresh()
        if include_disconnected:
            known = {r.fingerprint for r in records}
            for stored in self.devices.list(connected=False, limit=500):
                if stored["fingerprint"] in known:
                    continue
                records.append(self._record_from_stored(stored))
        if status_filter and status_filter not in ("all", ""):
            records = [r for r in records if self._matches_filter(r, status_filter)]
        if search:
            needle = search.strip().lower()[:128]
            records = [
                r
                for r in records
                if needle in r.device.display_name.lower()
                or needle in r.fingerprint.lower()
                or needle in (r.device.serial or "").lower()
                or needle in f"{r.device.vendor_id}:{r.device.product_id}"
            ]
        records.sort(key=lambda r: (not r.connected, -r.decision.risk.score, r.device.display_name.lower()))
        return records

    @staticmethod
    def _matches_filter(record: DeviceRecord, status_filter: str) -> bool:
        if status_filter == "connected":
            return record.connected
        if status_filter == "storage":
            return record.device.is_storage
        if status_filter == "denied":
            return record.decision.denied
        if status_filter == "trusted":
            return record.trust is not None and record.trust["effective_state"] in ("trusted", "temporary")
        if status_filter == "blocked":
            return record.trust is not None and record.trust["state"] == "blocked"
        if status_filter == "untrusted":
            return record.trust is None or record.trust["effective_state"] == "untrusted"
        return True

    def _record_from_stored(self, stored: dict[str, Any]) -> DeviceRecord:
        from usbguardian.core.util import json_loads

        # Interface descriptors are persisted so a disconnected device keeps its
        # class: a hub must never reappear as an unprotected unknown device.
        interfaces = json_loads(stored.get("interfaces"), []) or []
        device = USBDevice(
            vendor_id=stored["vendor_id"],
            product_id=stored["product_id"],
            serial=stored["serial"],
            manufacturer=stored["manufacturer"],
            product=stored["product"],
            bcd_device=stored["bcd_device"],
            interfaces=interfaces,
            port_path=stored["port_path"],
            sysfs_path=stored["sysfs_path"],
            connected=False,
            simulated=bool(stored["simulated"]),
            first_seen=stored["first_seen"],
            last_seen=stored["last_seen"],
            mount_point=stored.get("last_mount_point"),
            block_device=stored.get("block_device"),
        )
        fp = compute_fingerprint(device)
        trust_record = self.trust.get(fp.value)
        decision = evaluate_device(
            device,
            policy=self.policy(),
            trust=trust_record,
            enforcement=self.enforcement_level,
            collision_count=0,
            fingerprint=fp,
        )
        return DeviceRecord(
            device=device,
            fingerprint=fp.value,
            decision=decision,
            trust=trust_record.to_dict() if trust_record else None,
            identity=identity_summary(device),
            connected=False,
            enforcement_level=self.enforcement_level,
            enforcement_active=False,
            scan=self.scans.latest_for_device(fp.value),
            first_seen=stored["first_seen"],
            last_seen=stored["last_seen"],
            simulated=bool(stored["simulated"]),
            mount_point=stored.get("last_mount_point"),
        )

    def get_record(self, fingerprint: str) -> DeviceRecord | None:
        for record in self.list_records():
            if record.fingerprint == fingerprint:
                return record
        return None

    # ------------------------------------------------------------------
    def summary(self) -> dict[str, Any]:
        records = self.list_records()
        connected = [r for r in records if r.connected]
        by_class: dict[str, int] = {}
        for record in connected:
            key = record.device.device_class.value
            by_class[key] = by_class.get(key, 0) + 1
        risk_counts = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        for record in connected:
            risk_counts[record.decision.risk.level] = risk_counts.get(record.decision.risk.level, 0) + 1
        denied = sum(1 for r in connected if r.decision.denied)
        trusted = sum(1 for r in connected if r.trust and r.trust["effective_state"] == "trusted")
        temporary = sum(1 for r in connected if r.trust and r.trust["effective_state"] == "temporary")
        blocked = sum(1 for r in connected if r.trust and r.trust["state"] == "blocked")
        simulated = sum(1 for r in connected if r.simulated)
        storage = sum(1 for r in connected if r.device.is_storage)
        return {
            "connected_total": len(connected),
            "known_total": len(records),
            "storage": storage,
            "denied": denied,
            "trusted": trusted,
            "temporary": temporary,
            "blocked": blocked,
            "simulated": simulated,
            "by_class": by_class,
            "risk_counts": risk_counts,
            "enforcement": {
                "level": self.enforcement_level.value,
                "explanation": self.enforcement_explanation,
            },
        }

    def scan_status_map(self) -> dict[str, str]:
        return {fp: row["status"] for fp, row in self.scans.status_map().items()}

    def record_from_event(self, device: USBDevice, event: DetectionEvent) -> DeviceRecord:
        return self.ingest(device, source=event.source)

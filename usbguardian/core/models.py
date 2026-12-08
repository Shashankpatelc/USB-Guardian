"""Domain models for USB Guardian.

These dataclasses are deliberately plain: they can be serialised to JSON and
stored in SQLite without depending on Flask or on any Linux API. Metadata from
device firmware is untrusted input and is normalised on construction.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from usbguardian.core.util import (
    isoformat_z,
    normalize_hex_id,
    normalize_text,
    parse_iso8601,
    utcnow,
)


class TrustState(str, Enum):
    UNTRUSTED = "untrusted"
    TEMPORARY = "temporary"
    TRUSTED = "trusted"
    BLOCKED = "blocked"
    # Granted (or revoked) but the operating system did not accept the change.
    PENDING = "pending"


class EnforcementLevel(str, Enum):
    """How (if at all) a device is actually controlled by the kernel.

    * ``none``        database-only policy, nothing is enforced by the kernel.
    * ``usbguard``    USBGuard daemon denies/allows the device.
    * ``sysfs``       an explicitly configured, root-only sysfs allow-list.
    * ``simulated``   the device was injected by a test/simulation harness.
    """

    NONE = "none"
    USBGUARD = "usbguard"
    SYSFS = "sysfs"
    SIMULATED = "simulated"


class DeviceClass(str, Enum):
    STORAGE = "storage"
    HID = "hid"
    HUB = "hub"
    NETWORK = "network"
    OTHER = "other"


class ScanStatus(str, Enum):
    NOT_SCANNED = "not_scanned"
    PENDING = "pending"
    RUNNING = "running"
    CLEAN = "clean"
    THREATS_FOUND = "threats_found"
    ERROR = "error"
    UNAVAILABLE = "unavailable"


class ScanEngine(str, Enum):
    CLAMAV = "clamav"
    BUILTIN = "builtin"


class AlertSeverity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def weight(self) -> int:
        return {
            AlertSeverity.INFO: 1,
            AlertSeverity.LOW: 2,
            AlertSeverity.MEDIUM: 3,
            AlertSeverity.HIGH: 4,
            AlertSeverity.CRITICAL: 5,
        }[self]


class AlertStatus(str, Enum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"


class EventType(str, Enum):
    DEVICE_CONNECTED = "device_connected"
    DEVICE_DISCONNECTED = "device_disconnected"
    POLICY_DECISION = "policy_decision"
    TRUST_GRANTED = "trust_granted"
    TRUST_TEMPORARY = "trust_temporary"
    TRUST_REVOKED = "trust_revoked"
    DEVICE_BLOCKED = "device_blocked"
    DEVICE_UNBLOCKED = "device_unblocked"
    ENFORCEMENT_APPLIED = "enforcement_applied"
    ENFORCEMENT_FAILED = "enforcement_failed"
    ENFORCEMENT_NOT_AVAILABLE = "enforcement_not_available"
    SCAN_STARTED = "scan_started"
    SCAN_FINISHED = "scan_finished"
    SCAN_ERROR = "scan_error"
    FILE_QUARANTINED = "file_quarantined"
    QUARANTINE_RESTORED = "quarantine_restored"
    QUARANTINE_DELETED = "quarantine_deleted"
    ALERT_RAISED = "alert_raised"
    ALERT_ACKNOWLEDGED = "alert_acknowledged"
    ALERT_RESOLVED = "alert_resolved"
    ADMIN_LOGIN = "admin_login"
    ADMIN_LOGIN_FAILED = "admin_login_failed"
    ADMIN_LOGOUT = "admin_logout"
    POLICY_CHANGED = "policy_changed"
    REPORT_EXPORTED = "report_exported"
    MONITOR_STARTED = "monitor_started"
    MONITOR_STOPPED = "monitor_stopped"
    MONITOR_ERROR = "monitor_error"


def _normalize_byte(value: Any) -> str | None:
    """Normalise a one-byte USB field (class/subclass/protocol) to two hex digits.

    Vendor/product IDs are 16-bit and padded to four digits; interface class
    bytes are 8-bit, so padding them to four would change the fingerprint when a
    device is reloaded from the database.
    """

    if value is None:
        return None
    text = str(value).strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if not re.fullmatch(r"[0-9a-f]{1,2}", text):
        return None
    return text.zfill(2)


@dataclass
class DeviceInterface:
    """One USB interface descriptor as reported by sysfs/udev."""

    number: int | None = None
    class_code: str | None = None
    subclass: str | None = None
    protocol: str | None = None
    driver: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "number": self.number,
            "class_code": self.class_code,
            "subclass": self.subclass,
            "protocol": self.protocol,
            "driver": self.driver,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "DeviceInterface":
        data = data or {}
        try:
            number = int(data["number"]) if data.get("number") is not None else None
        except (TypeError, ValueError):
            number = None
        return cls(
            number=number,
            class_code=_normalize_byte(data.get("class_code")),
            subclass=_normalize_byte(data.get("subclass")),
            protocol=_normalize_byte(data.get("protocol")),
            driver=normalize_text(data.get("driver"), max_length=64),
        )


@dataclass
class USBDevice:
    """A USB device as observed on this host.

    ``bus_number``/``device_number`` are ephemeral kernel identifiers and are
    intentionally excluded from the fingerprint. ``port_path`` is only used to
    disambiguate devices that have no usable serial number.
    """

    vendor_id: str
    product_id: str
    serial: str | None = None
    manufacturer: str | None = None
    product: str | None = None
    bcd_device: str | None = None
    interfaces: list[DeviceInterface] = field(default_factory=list)
    sysfs_path: str | None = None
    devnode: str | None = None
    bus_number: int | None = None
    device_number: int | None = None
    port_path: str | None = None
    simulated: bool = False
    first_seen: str | None = None
    last_seen: str | None = None
    connected: bool = True
    mount_point: str | None = None
    block_device: str | None = None

    def __post_init__(self) -> None:
        self.vendor_id = normalize_hex_id(self.vendor_id) or (self.vendor_id or "0000").lower()
        self.product_id = normalize_hex_id(self.product_id) or (self.product_id or "0000").lower()
        self.serial = normalize_text(self.serial, max_length=128)
        self.manufacturer = normalize_text(self.manufacturer, max_length=128)
        self.product = normalize_text(self.product, max_length=128)
        self.bcd_device = normalize_hex_id(self.bcd_device)
        self.port_path = normalize_text(self.port_path, max_length=64)
        converted: list[DeviceInterface] = []
        for item in self.interfaces or []:
            converted.append(item if isinstance(item, DeviceInterface) else DeviceInterface.from_dict(item))
        self.interfaces = converted
        if self.first_seen is None:
            self.first_seen = isoformat_z(utcnow())

    # -- classification ---------------------------------------------------
    @property
    def interface_classes(self) -> list[str]:
        seen: list[str] = []
        for iface in self.interfaces:
            if iface.class_code and iface.class_code not in seen:
                seen.append(iface.class_code)
        return seen

    @property
    def is_storage(self) -> bool:
        # 0x08 = mass storage; 0x0b = smart card is not storage.
        return "08" in self.interface_classes

    @property
    def is_hid(self) -> bool:
        return "03" in self.interface_classes

    @property
    def is_hub(self) -> bool:
        return "09" in self.interface_classes

    @property
    def is_keyboard(self) -> bool:
        for iface in self.interfaces:
            if iface.class_code == "03" and iface.protocol == "01":
                return True
        return False

    @property
    def is_mouse(self) -> bool:
        for iface in self.interfaces:
            if iface.class_code == "03" and iface.protocol == "02":
                return True
        return False

    @property
    def is_composite(self) -> bool:
        return len(self.interfaces) > 1

    @property
    def contains_storage_and_hid(self) -> bool:
        """Composite device exposing both HID and mass storage (badUSB-ish)."""

        return self.is_storage and self.is_hid

    @property
    def device_class(self) -> DeviceClass:
        if self.is_storage:
            return DeviceClass.STORAGE
        if self.is_hub:
            return DeviceClass.HUB
        if self.is_hid:
            return DeviceClass.HID
        if "02" in self.interface_classes or "0a" in self.interface_classes:
            return DeviceClass.NETWORK
        return DeviceClass.OTHER

    @property
    def display_name(self) -> str:
        if self.product:
            return self.product
        if self.manufacturer:
            return self.manufacturer
        if self.simulated:
            # Simulated devices are operator-invented and may have no names.
            return f"Simulated device {self.vendor_id}:{self.product_id}"
        return f"USB device {self.vendor_id}:{self.product_id}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "vendor_id": self.vendor_id,
            "product_id": self.product_id,
            "serial": self.serial,
            "manufacturer": self.manufacturer,
            "product": self.product,
            "bcd_device": self.bcd_device,
            "interfaces": [i.to_dict() for i in self.interfaces],
            "interface_classes": self.interface_classes,
            "sysfs_path": self.sysfs_path,
            "devnode": self.devnode,
            "bus_number": self.bus_number,
            "device_number": self.device_number,
            "port_path": self.port_path,
            "simulated": self.simulated,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "connected": self.connected,
            "mount_point": self.mount_point,
            "block_device": self.block_device,
            "device_class": self.device_class.value,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "USBDevice":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        payload = {k: v for k, v in (data or {}).items() if k in known}
        payload["vendor_id"] = payload.get("vendor_id") or "0000"
        payload["product_id"] = payload.get("product_id") or "0000"
        return cls(**payload)


@dataclass
class TrustRecord:
    fingerprint: str
    vendor_id: str
    product_id: str
    serial: str | None
    state: TrustState
    granted_by: str
    granted_at: str
    expires_at: str | None = None
    label: str | None = None
    notes: str | None = None
    identity_complete: bool = False
    last_device_name: str | None = None
    id: int | None = None
    revoked_at: str | None = None

    @property
    def is_expired(self) -> bool:
        moment = parse_iso8601(self.expires_at)
        return moment is not None and moment <= utcnow()

    def effective_state(self) -> TrustState:
        if self.state == TrustState.BLOCKED:
            return TrustState.BLOCKED
        if self.state in (TrustState.TRUSTED, TrustState.TEMPORARY, TrustState.PENDING):
            if self.is_expired:
                return TrustState.UNTRUSTED
            return self.state
        return TrustState.UNTRUSTED

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "fingerprint": self.fingerprint,
            "vendor_id": self.vendor_id,
            "product_id": self.product_id,
            "serial": self.serial,
            "state": self.state.value,
            "effective_state": self.effective_state().value,
            "granted_by": self.granted_by,
            "granted_at": self.granted_at,
            "expires_at": self.expires_at,
            "label": self.label,
            "notes": self.notes,
            "identity_complete": bool(self.identity_complete),
            "last_device_name": self.last_device_name,
            "revoked_at": self.revoked_at,
            "expired": self.is_expired,
        }


@dataclass
class Alert:
    severity: AlertSeverity
    kind: str
    title: str
    message: str
    fingerprint: str | None = None
    device_name: str | None = None
    status: AlertStatus = AlertStatus.OPEN
    created_at: str | None = None
    acknowledged_at: str | None = None
    acknowledged_by: str | None = None
    resolved_at: str | None = None
    resolved_by: str | None = None
    resolution_note: str | None = None
    id: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "severity": self.severity.value,
            "kind": self.kind,
            "title": self.title,
            "message": self.message,
            "fingerprint": self.fingerprint,
            "device_name": self.device_name,
            "status": self.status.value,
            "created_at": self.created_at,
            "acknowledged_at": self.acknowledged_at,
            "acknowledged_by": self.acknowledged_by,
            "resolved_at": self.resolved_at,
            "resolved_by": self.resolved_by,
            "resolution_note": self.resolution_note,
            "metadata": self.metadata,
        }


@dataclass
class ScanResult:
    fingerprint: str
    engine: ScanEngine
    status: ScanStatus
    started_at: str
    finished_at: str | None = None
    files_scanned: int = 0
    threats_found: int = 0
    mount_point: str | None = None
    error: str | None = None
    details: list[dict[str, Any]] = field(default_factory=list)
    id: int | None = None
    triggered_by: str = "monitor"
    duration_seconds: float | None = None

    @property
    def is_clean(self) -> bool:
        return self.status == ScanStatus.CLEAN

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "fingerprint": self.fingerprint,
            "engine": self.engine.value,
            "status": self.status.value,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "files_scanned": self.files_scanned,
            "threats_found": self.threats_found,
            "mount_point": self.mount_point,
            "error": self.error,
            "details": self.details,
            "triggered_by": self.triggered_by,
            "duration_seconds": self.duration_seconds,
        }


@dataclass
class QuarantinedFile:
    fingerprint: str
    original_path: str
    stored_name: str
    sha256: str
    size: int
    detection: str | None
    engine: str
    status: str = "quarantined"
    quarantined_at: str | None = None
    restored_to: str | None = None
    deleted_at: str | None = None
    id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "fingerprint": self.fingerprint,
            "original_path": self.original_path,
            "stored_name": self.stored_name,
            "sha256": self.sha256,
            "size": self.size,
            "detection": self.detection,
            "engine": self.engine,
            "status": self.status,
            "quarantined_at": self.quarantined_at,
            "restored_to": self.restored_to,
            "deleted_at": self.deleted_at,
        }

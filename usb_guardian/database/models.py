"""Data entity models for USB Guardian."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class DeviceRecord:
    """Hardware identity and runtime state of a discovered USB device."""

    fingerprint: str
    vendor_id: str
    product_id: str
    manufacturer: str = ""
    product: str = ""
    serial: str = ""
    interface_classes: list[str] = field(default_factory=list)
    device_node: str = ""
    bus_port: str = ""
    mount_point: str = ""
    capacity_bytes: int | None = None
    platform: str = "linux"
    source: str = "hardware"  # 'hardware' or 'simulated'
    identity_confidence: str = "high"  # 'high', 'partial', 'low'
    has_complete_identity: bool = True
    risk_level: str = "low"
    risk_score: int = 0
    risk_reasons: list[str] = field(default_factory=list)
    connection_state: str = "connected"  # 'connected' or 'disconnected'
    enforcement_mode: str = "policy_only_unprivileged"
    enforced_at_os_level: bool = False
    scan_status: str = "not_scanned"
    first_seen: str = ""
    last_seen: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TrustedDeviceRecord:
    """Explicit authorization entry for a known device fingerprint."""

    fingerprint: str
    label: str = ""
    authorized_by: str = "admin"
    authorization_type: str = "permanent"  # 'permanent', 'temporary', 'restricted'
    created_at: str = ""
    expires_at: str | None = None
    notes: str = ""
    active: bool = True
    id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BlockedDeviceRecord:
    """Explicit deny entry for a blocked or malicious USB device."""

    fingerprint: str
    reason: str
    blocked_by: str = "system"
    severity: str = "high"
    created_at: str = ""
    active: bool = True
    id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DeviceEventRecord:
    """Audit event for USB arrival, removal, decision, or OS enforcement."""

    fingerprint: str
    event_type: str
    platform: str = "linux"
    device_node: str = ""
    decision_action: str = ""
    enforcement_mode: str = ""
    enforced_at_os_level: bool = False
    latency_ms: float = 0.0
    details: str = ""
    timestamp: str = ""
    id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SecurityAlertRecord:
    """Security incident raised by policy violations, risk indicators, or malware."""

    fingerprint: str
    alert_type: str
    severity: str
    title: str
    description: str
    status: str = "open"  # 'open', 'acknowledged', 'resolved'
    created_at: str = ""
    acknowledged_by: str | None = None
    resolved_at: str | None = None
    id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResultRecord:
    """Malware and file-threat scan record for an authorized storage volume."""

    fingerprint: str
    target_path: str
    scanner_engine: str
    status: str
    files_scanned: int = 0
    infected_count: int = 0
    suspicious_count: int = 0
    threats: list[dict[str, Any]] = field(default_factory=list)
    duration_ms: float = 0.0
    started_at: str = ""
    completed_at: str = ""
    id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PolicyRecord:
    """Configurable security policy setting."""

    key: str
    value: str
    value_type: str = "bool"  # 'bool', 'int', 'str', 'list'
    description: str = ""
    updated_by: str = "system"
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditLogRecord:
    """Immutable administrative audit trail entry."""

    actor: str
    action: str
    target_fingerprint: str = ""
    details: str = ""
    ip_address: str = ""
    timestamp: str = ""
    id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class QuarantinedFileRecord:
    """Isolated malicious or suspicious file removed from USB storage."""

    fingerprint: str
    original_path: str
    quarantine_path: str
    sha256: str
    threat_name: str
    file_size: int = 0
    scan_id: int | None = None
    status: str = "quarantined"  # 'quarantined', 'restored', 'deleted'
    quarantined_at: str = ""
    restored_at: str | None = None
    id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

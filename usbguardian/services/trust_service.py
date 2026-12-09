"""Trust, temporary authorization, blocklist and OS enforcement actions.

Every method here is an administrator action: it writes an audit row, raises the
relevant event, and reports exactly what the OS did or did not do.

Key distinction maintained throughout the application:

* trusting a device changes *policy* (the trust table)
* applying enforcement changes *the kernel* (via USBGuard or the helper)

An action can succeed at the first and fail at the second. The API returns both
outcomes separately and the UI shows them separately. A trust record whose
enforcement failed is stored with state ``pending`` only when the device is
currently denied OS-side; otherwise the trust is still valid in the database and
the response says enforcement was not applied.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from usbguardian.core.config import Config
from usbguardian.core.errors import ConflictError, NotFound, ValidationError
from usbguardian.core.fingerprint import compute_fingerprint
from usbguardian.core.models import (
    AlertSeverity,
    EnforcementLevel,
    EventType,
    TrustRecord,
    TrustState,
    USBDevice,
)
from usbguardian.core.policy import can_grant_permanent_trust, validate_auth_minutes
from usbguardian.core.util import isoformat_z, utcnow
from usbguardian.database.repositories import (
    AlertRepository,
    AuditRepository,
    DeviceRepository,
    EventRepository,
    TrustRepository,
)
from usbguardian.linux.enforcement import EnforcementManager, EnforcementResult
from usbguardian.linux.sysfs import SysfsResolver
from usbguardian.security.validation import (
    validate_label,
    validate_minutes,
    validate_notes,
)


@dataclass
class TrustActionResult:
    fingerprint: str
    state: str
    enforcement: dict[str, Any]
    warnings: list[str] = field(default_factory=list)
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "state": self.state,
            "enforcement": self.enforcement,
            "warnings": self.warnings,
            "message": self.message,
        }


class TrustService:
    def __init__(
        self,
        config: Config,
        *,
        trust: TrustRepository,
        devices: DeviceRepository,
        events: EventRepository,
        alerts: AlertRepository,
        audit: AuditRepository,
        enforcement: EnforcementManager,
        resolver: SysfsResolver | None = None,
    ):
        self.config = config
        self.trust = trust
        self.devices = devices
        self.events = events
        self.alerts = alerts
        self.audit = audit
        self.enforcement = enforcement
        self.resolver = resolver or SysfsResolver()
        #: Live policy accessor, set by the app factory.
        self.policy_provider = lambda: self.config.policy

    def policy(self):
        return self.policy_provider()

    # ------------------------------------------------------------------
    def _device_for(self, fingerprint: str) -> tuple[USBDevice, dict[str, Any]]:
        stored = self.devices.get(fingerprint)
        if stored is None:
            device = self._find_live(fingerprint)
            if device is None:
                raise NotFound("device not found in the registry")
            fp = compute_fingerprint(device)
            self.devices.upsert(
                device,
                fp.value,
                identity_complete=fp.identity_complete,
                serial_quality=fp.serial_quality,
                risk_score=0,
                risk_level="low",
                connected=True,
            )
            stored = self.devices.get(fingerprint) or {}
        device = self._find_live(fingerprint)
        if device is None:
            from usbguardian.core.util import json_loads

            device = USBDevice(
                vendor_id=stored["vendor_id"],
                product_id=stored["product_id"],
                serial=stored["serial"],
                manufacturer=stored["manufacturer"],
                product=stored["product"],
                bcd_device=stored["bcd_device"],
                interfaces=json_loads(stored.get("interfaces"), []) or [],
                port_path=stored["port_path"],
                sysfs_path=stored["sysfs_path"],
                connected=False,
                simulated=bool(stored.get("simulated")),
            )
        return device, stored

    def _find_live(self, fingerprint: str) -> USBDevice | None:
        for device in self.resolver.scan():
            if compute_fingerprint(device).value == fingerprint:
                return device
        return None

    def _backend_result(self, action: str, device: USBDevice) -> EnforcementResult:
        from flask import current_app, has_app_context

        if has_app_context():
            backend = current_app.extensions["usbguardian"].enforcement_backend
            _, explanation = self.enforcement.active_backend()
        else:
            backend, explanation = self.enforcement.active_backend()
        if device.simulated:
            return EnforcementResult(
                applied=False,
                backend=EnforcementLevel.SIMULATED,
                message="Simulated device: no OS change was made (this is test/demo data).",
            )
        result = backend.deny(device) if action == "deny" else backend.allow(device)
        result.details = {**result.details, "backend_explanation": explanation}
        return result

    # ------------------------------------------------------------------
    def grant_trust(
        self,
        fingerprint: str,
        *,
        actor: str,
        label: str | None = None,
        notes: str | None = None,
        source_ip: str | None = None,
    ) -> TrustActionResult:
        device, stored = self._device_for(fingerprint)
        fp = compute_fingerprint(device)
        allowed, explanation = can_grant_permanent_trust(fp, self.policy())
        if not allowed:
            self.audit.record(
                actor=actor,
                action="trust_granted",
                target=fingerprint,
                outcome="denied",
                detail={"explanation": explanation},
                source_ip=source_ip,
            )
            raise ConflictError(explanation)
        label_result = validate_label(label)
        notes_result = validate_notes(notes)
        if not label_result.valid or not notes_result.valid:
            raise ValidationError(
                "invalid trust details",
                details={"problems": label_result.problems + notes_result.problems},
            )
        now = isoformat_z(utcnow())
        record = TrustRecord(
            fingerprint=fingerprint,
            vendor_id=device.vendor_id,
            product_id=device.product_id,
            serial=device.serial,
            state=TrustState.TRUSTED,
            granted_by=actor,
            granted_at=now,
            expires_at=None,
            label=label_result.value,
            notes=notes_result.value,
            identity_complete=fp.identity_complete,
            last_device_name=device.display_name,
        )
        saved = self.trust.upsert(record)
        result = self._backend_result("allow", device)
        self.events.add(
            EventType.TRUST_GRANTED.value,
            f"Permanent trust granted for {device.display_name}.",
            fingerprint=fingerprint,
            device_name=device.display_name,
            actor=actor,
            metadata={"enforcement": result.to_dict()},
        )
        self.audit.record(
            actor=actor,
            action="trust_granted",
            target=fingerprint,
            detail={"device": device.display_name, "label": label_result.value, "enforcement": result.to_dict()},
            source_ip=source_ip,
        )
        self.alerts.resolve_for_device(fingerprint, actor, "Device was permanently trusted by an administrator.")
        warnings = list(fp.warnings)
        if not result.applied:
            warnings.append(
                "Trust was recorded in the database, but the operating system was not changed: " + result.message
            )
        return TrustActionResult(
            fingerprint=fingerprint,
            state=saved.state.value,
            enforcement=result.to_dict(),
            warnings=warnings,
            message="Device permanently trusted.",
        )

    def grant_temporary(
        self,
        fingerprint: str,
        *,
        minutes: int | None = None,
        actor: str,
        label: str | None = None,
        notes: str | None = None,
        source_ip: str | None = None,
    ) -> TrustActionResult:
        device, _ = self._device_for(fingerprint)
        fp = compute_fingerprint(device)
        duration = minutes if minutes is not None else self.policy().temporary_auth_default_minutes
        validated = validate_minutes(duration, minimum=1, maximum=self.policy().temporary_auth_max_minutes)
        if not validated.valid:
            raise ValidationError("invalid authorization duration", details={"problems": validated.problems})
        try:
            validate_auth_minutes(validated.value, self.policy())
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc
        label_result = validate_label(label)
        notes_result = validate_notes(notes)
        if not label_result.valid or not notes_result.valid:
            raise ValidationError(
                "invalid authorization details",
                details={"problems": label_result.problems + notes_result.problems},
            )
        expires = utcnow() + timedelta(minutes=validated.value)
        record = TrustRecord(
            fingerprint=fingerprint,
            vendor_id=device.vendor_id,
            product_id=device.product_id,
            serial=device.serial,
            state=TrustState.TEMPORARY,
            granted_by=actor,
            granted_at=isoformat_z(utcnow()),
            expires_at=isoformat_z(expires),
            label=label_result.value,
            notes=notes_result.value,
            identity_complete=fp.identity_complete,
            last_device_name=device.display_name,
        )
        saved = self.trust.upsert(record)
        result = self._backend_result("allow", device)
        self.events.add(
            EventType.TRUST_TEMPORARY.value,
            f"Temporary authorization granted for {device.display_name} until {saved.expires_at}.",
            fingerprint=fingerprint,
            device_name=device.display_name,
            actor=actor,
            metadata={"minutes": validated.value, "enforcement": result.to_dict()},
        )
        self.audit.record(
            actor=actor,
            action="trust_temporary",
            target=fingerprint,
            detail={"minutes": validated.value, "expires_at": saved.expires_at, "enforcement": result.to_dict()},
            source_ip=source_ip,
        )
        warnings = list(fp.warnings)
        warnings.append(
            "USBGuard has no expiry concept. USB Guardian revokes this authorization when it expires or on restart, "
            "but a device authorized directly with USBGuard stays authorized until something changes it."
        )
        if not result.applied:
            warnings.append("OS-level enforcement was not changed: " + result.message)
        return TrustActionResult(
            fingerprint=fingerprint,
            state=saved.state.value,
            enforcement=result.to_dict(),
            warnings=warnings,
            message=f"Temporary authorization granted for {validated.value} minutes.",
        )

    def block_device(
        self,
        fingerprint: str,
        *,
        actor: str,
        reason: str | None = None,
        source_ip: str | None = None,
    ) -> TrustActionResult:
        device, _ = self._device_for(fingerprint)
        fp = compute_fingerprint(device)
        notes_result = validate_notes(reason, maximum=256)
        if not notes_result.valid:
            raise ValidationError("invalid reason", details={"problems": notes_result.problems})
        record = TrustRecord(
            fingerprint=fingerprint,
            vendor_id=device.vendor_id,
            product_id=device.product_id,
            serial=device.serial,
            state=TrustState.BLOCKED,
            granted_by=actor,
            granted_at=isoformat_z(utcnow()),
            label=None,
            notes=notes_result.value,
            identity_complete=fp.identity_complete,
            last_device_name=device.display_name,
        )
        saved = self.trust.upsert(record)
        result = self._backend_result("deny", device)
        self.events.add(
            EventType.DEVICE_BLOCKED.value,
            f"Device added to the blocklist: {device.display_name}.",
            severity="medium",
            fingerprint=fingerprint,
            device_name=device.display_name,
            actor=actor,
            metadata={"reason": notes_result.value, "enforcement": result.to_dict()},
        )
        self.audit.record(
            actor=actor,
            action="device_blocked",
            target=fingerprint,
            detail={"reason": notes_result.value, "enforcement": result.to_dict()},
            source_ip=source_ip,
        )
        warnings = []
        if not result.applied:
            warnings.append(
                "Block recorded in the database only. The OS was not changed: " + result.message
            )
        return TrustActionResult(
            fingerprint=fingerprint,
            state=saved.state.value,
            enforcement=result.to_dict(),
            warnings=warnings,
            message="Device blocked.",
        )

    def revoke(
        self,
        fingerprint: str,
        *,
        actor: str,
        also_block: bool = False,
        source_ip: str | None = None,
    ) -> TrustActionResult:
        record = self.trust.get(fingerprint)
        if record is None:
            raise NotFound("no trust or blocklist record exists for this device")
        device, _ = self._device_for(fingerprint)
        if also_block:
            return self.block_device(fingerprint, actor=actor, reason="Revoked and blocked", source_ip=source_ip)
        record.state = TrustState.UNTRUSTED
        record.revoked_at = isoformat_z(utcnow())
        record.expires_at = None
        saved = self.trust.upsert(record)
        result = self._backend_result("deny", device)
        self.events.add(
            EventType.TRUST_REVOKED.value,
            f"Trust revoked for {device.display_name}.",
            severity="medium",
            fingerprint=fingerprint,
            device_name=device.display_name,
            actor=actor,
            metadata={"enforcement": result.to_dict()},
        )
        self.audit.record(
            actor=actor,
            action="trust_revoked",
            target=fingerprint,
            detail={"enforcement": result.to_dict()},
            source_ip=source_ip,
        )
        warnings = []
        if not result.applied:
            warnings.append(
                "Trust revoked in the database only; the device stays usable until the OS is updated: " + result.message
            )
        return TrustActionResult(
            fingerprint=fingerprint,
            state=saved.state.value,
            enforcement=result.to_dict(),
            warnings=warnings,
            message="Trust revoked.",
        )

    def unblock(self, fingerprint: str, *, actor: str, source_ip: str | None = None) -> TrustActionResult:
        record = self.trust.get(fingerprint)
        if record is None or record.state != TrustState.BLOCKED:
            raise NotFound("device is not on the blocklist")
        device, _ = self._device_for(fingerprint)
        record.state = TrustState.UNTRUSTED
        record.revoked_at = isoformat_z(utcnow())
        self.trust.upsert(record)
        result = self._backend_result("allow", device)
        self.events.add(
            EventType.DEVICE_UNBLOCKED.value,
            f"Device removed from the blocklist: {device.display_name}.",
            severity="medium",
            fingerprint=fingerprint,
            device_name=device.display_name,
            actor=actor,
            metadata={"enforcement": result.to_dict()},
        )
        self.audit.record(
            actor=actor, action="device_unblocked", target=fingerprint, detail={"enforcement": result.to_dict()},
            source_ip=source_ip,
        )
        warnings = []
        if not result.applied:
            warnings.append(
                "Removed from the blocklist; no OS change was required or possible: " + result.message
            )
        return TrustActionResult(
            fingerprint=fingerprint,
            state="untrusted",
            enforcement=result.to_dict(),
            warnings=warnings,
            message="Device removed from the blocklist. It is now untrusted, not trusted.",
        )

    # ------------------------------------------------------------------
    def list_trusted(self) -> list[dict[str, Any]]:
        return [self._decorate(r) for r in self.trust.trusted()]

    def list_temporary(self) -> list[dict[str, Any]]:
        return [self._decorate(r) for r in self.trust.temporary() if not r.is_expired]

    def list_blocked(self) -> list[dict[str, Any]]:
        return [self._decorate(r) for r in self.trust.blocked()]

    def _decorate(self, record: TrustRecord) -> dict[str, Any]:
        payload = record.to_dict()
        payload["device"] = self.devices.get(record.fingerprint)
        return payload

    def expire_due(self, *, actor: str = "system") -> list[str]:
        changed = self.trust.expire_temporary()
        expired: list[str] = []
        for record in changed:
            expired.append(record.fingerprint)
            device = self.devices.get(record.fingerprint)
            live = self._find_live(record.fingerprint)
            result = None
            if live is not None:
                result = self._backend_result("deny", live)
            self.events.add(
                EventType.TRUST_REVOKED.value,
                f"Temporary authorization expired for {record.last_device_name or record.fingerprint}.",
                severity="medium",
                fingerprint=record.fingerprint,
                device_name=record.last_device_name,
                actor=actor,
                metadata={"enforcement": result.to_dict() if result else None},
            )
            self.alerts.raise_alert(
                severity=AlertSeverity.LOW,
                kind="temporary_auth_expired",
                title="Temporary authorization expired",
                message=(
                    f"The temporary authorization for {record.last_device_name or record.fingerprint} has expired "
                    "and the device is untrusted again."
                ),
                fingerprint=record.fingerprint,
                device_name=record.last_device_name,
            )
            del device
        return expired

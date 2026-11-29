"""Administrator authorization workflow and audit trail recording."""

from __future__ import annotations

from usb_guardian.core.trust_manager import TrustManager
from usb_guardian.database.models import (
    AuditLogRecord,
    BlockedDeviceRecord,
    DeviceEventRecord,
    TrustedDeviceRecord,
)
from usb_guardian.database.repository import Repository


class AuthorizationManager:
    """Coordinates explicit administrator device approvals, revocations, and blocks."""

    def __init__(self, repository: Repository, trust_manager: TrustManager):
        self.repository = repository
        self.trust_manager = trust_manager

    def authorize_device(
        self,
        fingerprint: str,
        mode: str = "permanent",
        duration_minutes: int | None = None,
        label: str = "",
        notes: str = "",
        actor: str = "admin",
        ip_address: str = "",
    ) -> TrustedDeviceRecord:
        device = self.repository.get_device(fingerprint)
        if not device:
            raise LookupError(f"Device '{fingerprint}' is not registered.")

        normalized_mode = mode.strip().lower()
        if normalized_mode == "temporary":
            record = self.trust_manager.grant_temporary_trust(
                device=device,
                duration_minutes=duration_minutes,
                label=label,
                authorized_by=actor,
                notes=notes,
            )
            action_name = "authorize_temporary"
            detail = f"Temporary authorization granted until {record.expires_at}"
        elif normalized_mode == "permanent":
            record = self.trust_manager.grant_permanent_trust(
                device=device,
                label=label,
                authorized_by=actor,
                notes=notes,
            )
            action_name = "authorize_permanent"
            detail = f"Permanent authorization granted ({record.label})"
        else:
            raise ValueError("Authorization mode must be 'permanent' or 'temporary'.")

        # Reset prior file-level restriction on explicit fresh admin review if requested
        if device.scan_status in ("infected", "suspicious"):
            detail += " (Note: device previously had flagged files; re-scan required)"

        self.repository.add_audit_log(
            AuditLogRecord(
                actor=actor,
                action=action_name,
                target_fingerprint=fingerprint,
                details=detail,
                ip_address=ip_address,
            )
        )
        self.repository.add_device_event(
            DeviceEventRecord(
                fingerprint=fingerprint,
                event_type=action_name,
                platform=device.platform,
                device_node=device.device_node,
                decision_action="allow_temporary" if normalized_mode == "temporary" else "allow",
                details=detail,
            )
        )
        return record

    def block_device(
        self,
        fingerprint: str,
        reason: str = "Manually blocked by administrator",
        severity: str = "high",
        actor: str = "admin",
        ip_address: str = "",
    ) -> BlockedDeviceRecord:
        device = self.repository.get_device(fingerprint)
        if not device:
            raise LookupError(f"Device '{fingerprint}' is not registered.")

        record = self.trust_manager.block_device(
            fingerprint=fingerprint,
            reason=reason,
            blocked_by=actor,
            severity=severity,
        )
        self.repository.add_audit_log(
            AuditLogRecord(
                actor=actor,
                action="block_device",
                target_fingerprint=fingerprint,
                details=reason,
                ip_address=ip_address,
            )
        )
        self.repository.add_device_event(
            DeviceEventRecord(
                fingerprint=fingerprint,
                event_type="device_blocked",
                platform=device.platform,
                device_node=device.device_node,
                decision_action="block",
                details=reason,
            )
        )
        return record

    def revoke_device(
        self,
        fingerprint: str,
        actor: str = "admin",
        ip_address: str = "",
    ) -> dict[str, bool]:
        was_trusted = self.trust_manager.revoke_trust(fingerprint)
        was_blocked = self.trust_manager.unblock_device(fingerprint)
        detail = (
            "Trust revoked; device returned to unknown Default-Deny state."
            if was_trusted
            else "Block removed; device returned to unknown Default-Deny state."
        )
        self.repository.add_audit_log(
            AuditLogRecord(
                actor=actor,
                action="revoke_device_status",
                target_fingerprint=fingerprint,
                details=detail,
                ip_address=ip_address,
            )
        )
        return {"was_trusted": was_trusted, "was_blocked": was_blocked}

"""Trust verification, temporary expiration checks, and device restriction handling."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from usb_guardian.core.policy_manager import PolicyManager
from usb_guardian.database.models import (
    BlockedDeviceRecord,
    DeviceRecord,
    TrustedDeviceRecord,
)
from usb_guardian.database.repository import Repository
from usb_guardian.utils.constants import (
    TRUST_BLOCKED,
    TRUST_RESTRICTED,
    TRUST_TEMPORARY,
    TRUST_TRUSTED,
    TRUST_UNKNOWN,
)
from usb_guardian.utils.helpers import parse_iso_timestamp, utc_now, utc_now_iso


@dataclass
class TrustEvaluation:
    """Resolved trust state of a device at evaluation time."""

    state: str
    reason: str
    trusted_record: TrustedDeviceRecord | None = None
    blocked_record: BlockedDeviceRecord | None = None
    expired: bool = False


class TrustManager:
    """Manages trusted/blocked USB device lists and enforces expiration & identity rules."""

    def __init__(self, repository: Repository, policy_manager: PolicyManager):
        self.repository = repository
        self.policy_manager = policy_manager

    def evaluate_trust(self, fingerprint: str) -> TrustEvaluation:
        """Check whether *fingerprint* is blocked, trusted, temporary, restricted, or unknown."""
        blocked = self.repository.get_blocked_device(fingerprint, active_only=True)
        if blocked:
            return TrustEvaluation(
                state=TRUST_BLOCKED,
                reason=f"Explicitly blocked: {blocked.reason}",
                blocked_record=blocked,
            )

        trusted = self.repository.get_trusted_device(fingerprint, active_only=True)
        if not trusted:
            return TrustEvaluation(
                state=TRUST_UNKNOWN,
                reason="Device fingerprint is not registered in the trusted list.",
            )

        if trusted.authorization_type == "restricted":
            return TrustEvaluation(
                state=TRUST_RESTRICTED,
                reason=trusted.notes
                or "Trusted device restricted due to suspicious or malicious file findings.",
                trusted_record=trusted,
            )

        if trusted.authorization_type == "temporary":
            expires_dt = parse_iso_timestamp(trusted.expires_at)
            if not expires_dt or expires_dt <= utc_now():
                self.repository.deactivate_trusted_device(fingerprint)
                return TrustEvaluation(
                    state=TRUST_UNKNOWN,
                    reason="Temporary authorization has expired; reverted to Default Deny.",
                    trusted_record=trusted,
                    expired=True,
                )
            return TrustEvaluation(
                state=TRUST_TEMPORARY,
                reason=f"Temporarily authorized until {trusted.expires_at}.",
                trusted_record=trusted,
            )

        return TrustEvaluation(
            state=TRUST_TRUSTED,
            reason=f"Permanently trusted ({trusted.label or 'Authorized USB Device'}).",
            trusted_record=trusted,
        )

    def grant_permanent_trust(
        self,
        device: DeviceRecord,
        label: str = "",
        authorized_by: str = "admin",
        notes: str = "",
    ) -> TrustedDeviceRecord:
        """Grant permanent authorization if policy permits the device's identity quality."""
        if (
            self.policy_manager.get_bool("require_full_identity_for_permanent_trust", True)
            and not device.has_complete_identity
        ):
            raise ValueError(
                "Permanent trust requires complete hardware identity (valid VID, PID, and non-generic Serial Number). Use temporary authorization or reject this device."
            )

        record = TrustedDeviceRecord(
            fingerprint=device.fingerprint,
            label=label or f"{device.manufacturer} {device.product}".strip() or "Trusted USB",
            authorized_by=authorized_by,
            authorization_type="permanent",
            created_at=utc_now_iso(),
            expires_at=None,
            notes=notes,
            active=True,
        )
        return self.repository.upsert_trusted_device(record)

    def grant_temporary_trust(
        self,
        device: DeviceRecord,
        duration_minutes: int | None = None,
        label: str = "",
        authorized_by: str = "admin",
        notes: str = "",
    ) -> TrustedDeviceRecord:
        """Grant time-limited authorization that expires automatically."""
        if not self.policy_manager.get_bool("allow_temporary_authorization", True):
            raise ValueError(
                "Temporary device authorization is currently disabled by security policy."
            )

        minutes = duration_minutes or self.policy_manager.get_int(
            "default_temporary_duration_minutes", 60
        )
        if minutes < 1 or minutes > 10080:
            raise ValueError("Temporary authorization duration must be between 1 and 10080 minutes.")

        expires_at = (utc_now() + timedelta(minutes=minutes)).isoformat(timespec="seconds")
        record = TrustedDeviceRecord(
            fingerprint=device.fingerprint,
            label=label or f"{device.manufacturer} {device.product}".strip() or "Temp USB",
            authorized_by=authorized_by,
            authorization_type="temporary",
            created_at=utc_now_iso(),
            expires_at=expires_at,
            notes=notes or f"Approved for {minutes} minutes",
            active=True,
        )
        return self.repository.upsert_trusted_device(record)

    def restrict_trusted_device(self, fingerprint: str, reason: str) -> None:
        """Restrict a previously trusted device when suspicious/malicious files are found."""
        trusted = self.repository.get_trusted_device(fingerprint, active_only=True)
        if trusted:
            self.repository.set_trusted_device_type(fingerprint, "restricted", notes=reason)

    def revoke_trust(self, fingerprint: str) -> bool:
        """Deactivate trust for *fingerprint*."""
        return self.repository.deactivate_trusted_device(fingerprint)

    def block_device(
        self,
        fingerprint: str,
        reason: str,
        blocked_by: str = "admin",
        severity: str = "high",
    ) -> BlockedDeviceRecord:
        """Place *fingerprint* on the explicit blocklist and revoke any prior trust."""
        record = BlockedDeviceRecord(
            fingerprint=fingerprint,
            reason=reason or "Blocked by administrator",
            blocked_by=blocked_by,
            severity=severity,
            created_at=utc_now_iso(),
            active=True,
        )
        return self.repository.upsert_blocked_device(record)

    def unblock_device(self, fingerprint: str) -> bool:
        """Remove active block entry (device reverts to unknown Default-Deny, NOT trusted)."""
        return self.repository.deactivate_blocked_device(fingerprint)

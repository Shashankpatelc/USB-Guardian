"""Policy engine: decides what should happen to a USB device.

This module is pure: it takes a :class:`USBDevice`, the device's :class:`TrustRecord`
(if any) and the :class:`PolicyConfig`, and returns a :class:`PolicyDecision`.
Nothing here touches the kernel — that is the job of the enforcement backends.
This separation is what lets the dashboard say honestly whether a decision was
"enforced by the OS" or "database policy only".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from usbguardian.core.config import PolicyConfig
from usbguardian.core.fingerprint import FingerprintResult, compute_fingerprint
from usbguardian.core.models import EnforcementLevel, TrustRecord, TrustState, USBDevice
from usbguardian.core.risk import RiskAssessment, assess_risk
from usbguardian.core.util import parse_iso8601, utcnow


class Action(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    #: Temporary authorisation exists and is still valid.
    ALLOW_TEMPORARY = "allow_temporary"


class Reason(str, Enum):
    PROTECTED_INPUT = "protected_input_device"
    PROTECTED_HUB = "protected_hub"
    BLOCKED_DEVICE = "blocked_device"
    TRUSTED_DEVICE = "trusted_device"
    TEMPORARY_AUTH = "temporary_authorization"
    EXPIRED_TEMPORARY_AUTH = "expired_temporary_authorization"
    UNKNOWN_DEVICE = "unknown_device"
    COMPOSITE_HID_STORAGE = "composite_hid_storage"
    HIGH_RISK = "high_risk_device"
    ENFORCEMENT_UNAVAILABLE = "enforcement_unavailable"


PROTECTED_REASONS = {Reason.PROTECTED_INPUT, Reason.PROTECTED_HUB}


@dataclass
class PolicyDecision:
    action: Action
    reason: Reason
    enforcement: EnforcementLevel
    explanation: str
    fingerprint: str
    risk: RiskAssessment
    identity_complete: bool = False
    trust_state: TrustState = TrustState.UNTRUSTED
    warnings: list[str] = field(default_factory=list)
    protected: bool = False
    requires_admin: bool = False
    expires_at: str | None = None

    @property
    def allowed(self) -> bool:
        return self.action in (Action.ALLOW, Action.ALLOW_TEMPORARY)

    @property
    def denied(self) -> bool:
        return self.action == Action.DENY

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action.value,
            "reason": self.reason.value,
            "enforcement": self.enforcement.value,
            "explanation": self.explanation,
            "fingerprint": self.fingerprint,
            "risk": self.risk.to_dict(),
            "identity_complete": self.identity_complete,
            "trust_state": self.trust_state.value,
            "warnings": self.warnings,
            "protected": self.protected,
            "requires_admin": self.requires_admin,
            "expires_at": self.expires_at,
            "allowed": self.allowed,
        }


def is_protected_device(device: USBDevice, policy: PolicyConfig) -> tuple[bool, Reason | None]:
    """Essential devices that must never be locked out by a policy change."""

    if policy.protect_hubs and device.is_hub:
        return True, Reason.PROTECTED_HUB
    if policy.protect_input_devices and (device.is_keyboard or device.is_mouse):
        # A keyboard that also exposes storage is NOT automatically protected:
        # that is the classic badUSB shape and it must go through review.
        if policy.block_composite_hid_storage and device.contains_storage_and_hid:
            return False, None
        return True, Reason.PROTECTED_INPUT
    return False, None


def evaluate_device(
    device: USBDevice,
    *,
    policy: PolicyConfig,
    trust: TrustRecord | None = None,
    enforcement: EnforcementLevel = EnforcementLevel.NONE,
    collision_count: int = 0,
    fingerprint: FingerprintResult | None = None,
    now=None,
) -> PolicyDecision:
    """Decide the policy action for one device."""

    fp = fingerprint or compute_fingerprint(device)
    blocked = trust is not None and trust.state == TrustState.BLOCKED
    risk = assess_risk(
        device,
        fingerprint=fp,
        collision_count=collision_count,
        blocked=blocked,
    )
    warnings: list[str] = list(fp.warnings)
    now = now or utcnow()

    def decision(action: Action, reason: Reason, explanation: str, **extra: Any) -> PolicyDecision:
        extras = {
            "identity_complete": fp.identity_complete,
            "trust_state": trust.effective_state() if trust else TrustState.UNTRUSTED,
            "protected": False,
            "expires_at": None,
            "warnings": list(warnings),
        }
        extras.update(extra)
        return PolicyDecision(
            action=action,
            reason=reason,
            enforcement=enforcement,
            explanation=explanation,
            fingerprint=fp.value,
            risk=risk,
            **extras,
        )

    # 1. Explicit blocklist always wins.
    if blocked:
        return decision(
            Action.DENY,
            Reason.BLOCKED_DEVICE,
            "Device is on the administrator blocklist.",
            requires_admin=True,
        )

    # 2. Essential input devices and hubs stay available (with warnings).
    protected, protected_reason = is_protected_device(device, policy)
    if protected and protected_reason is not None:
        if policy.default_deny:
            note = "Protected essential device (default-deny does not apply)."
        else:
            note = "Protected essential device."
        result = decision(Action.ALLOW, protected_reason, note, protected=True)
        if device.contains_storage_and_hid:
            result.warnings.append("Protected input device also exposes storage: review it manually.")
        return result

    # 3. Trust records.
    if trust is not None:
        expires = parse_iso8601(trust.expires_at)
        if trust.state == TrustState.TRUSTED:
            return decision(Action.ALLOW, Reason.TRUSTED_DEVICE, "Device is permanently trusted.")
        if trust.state == TrustState.TEMPORARY:
            if expires is None or expires > now:
                return decision(
                    Action.ALLOW_TEMPORARY,
                    Reason.TEMPORARY_AUTH,
                    "Device has a valid temporary authorization.",
                    expires_at=trust.expires_at,
                )
            return decision(
                Action.DENY,
                Reason.EXPIRED_TEMPORARY_AUTH,
                "Temporary authorization has expired; the device must be authorized again.",
                requires_admin=True,
            )
        if trust.state == TrustState.PENDING:
            return decision(
                Action.DENY,
                Reason.UNKNOWN_DEVICE,
                "A policy change was requested but the operating system did not confirm it.",
                requires_admin=True,
            )

    # 4. Suspicious composite HID+storage devices.
    if policy.block_composite_hid_storage and device.contains_storage_and_hid:
        return decision(
            Action.DENY,
            Reason.COMPOSITE_HID_STORAGE,
            "Device exposes both input (HID) and mass storage; blocked until an administrator reviews it.",
            requires_admin=True,
        )

    # 5. Default deny for anything unknown (settings can flip this).
    if policy.default_deny:
        explanation = "Unknown device; default-deny policy applies."
        if risk.score > policy.max_risk_score_for_auto_trust:
            return decision(Action.DENY, Reason.HIGH_RISK, explanation + " Risk score is elevated.", requires_admin=True)
        return decision(Action.DENY, Reason.UNKNOWN_DEVICE, explanation, requires_admin=True)

    return decision(Action.ALLOW, Reason.UNKNOWN_DEVICE, "Unknown device allowed because default-deny is disabled.")


def can_grant_permanent_trust(fingerprint: FingerprintResult, policy: PolicyConfig) -> tuple[bool, str]:
    """Permanent trust needs a complete, non-ambiguous identity."""

    if not policy.require_complete_identity_for_permanent_trust:
        return True, "Permanent trust allowed (identity requirement disabled by policy)."
    if not fingerprint.identity_complete:
        return (
            False,
            "Permanent trust requires a vendor ID, product ID, interfaces and a real serial number. "
            "Use a temporary authorization instead.",
        )
    return True, "Identity is complete."


def validate_auth_minutes(minutes: int, policy: PolicyConfig) -> int:
    if minutes <= 0:
        raise ValueError("authorization duration must be positive")
    if minutes > policy.temporary_auth_max_minutes:
        raise ValueError(f"authorization duration exceeds the configured maximum of {policy.temporary_auth_max_minutes} minutes")
    return minutes

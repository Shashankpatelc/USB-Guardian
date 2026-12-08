"""Policy decisions: trust, default deny, protected devices, risk, enforcement."""

from __future__ import annotations

from datetime import timedelta

import pytest
from conftest import make_device

from usbguardian.core.config import PolicyConfig
from usbguardian.core.fingerprint import compute_fingerprint
from usbguardian.core.models import EnforcementLevel, TrustRecord, TrustState
from usbguardian.core.policy import (
    Action,
    Reason,
    can_grant_permanent_trust,
    evaluate_device,
    validate_auth_minutes,
)
from usbguardian.core.risk import assess_risk
from usbguardian.core.util import isoformat_z, utcnow

DEFAULT_POLICY = PolicyConfig()


def trust(state: TrustState, *, expires_in_minutes: int | None = None, fingerprint: str = "fp") -> TrustRecord:
    expires = None
    if expires_in_minutes is not None:
        expires = isoformat_z(utcnow() + timedelta(minutes=expires_in_minutes))
    return TrustRecord(
        fingerprint=fingerprint,
        vendor_id="0781",
        product_id="5567",
        serial="4C530001230509116391",
        state=state,
        granted_by="tester",
        granted_at=isoformat_z(utcnow()),
        expires_at=expires,
    )


# ---------------------------------------------------------------- default deny
def test_unknown_storage_device_is_denied_by_default(storage_device):
    decision = evaluate_device(storage_device, policy=DEFAULT_POLICY)
    assert decision.action == Action.DENY
    assert decision.reason == Reason.UNKNOWN_DEVICE
    assert decision.denied and not decision.allowed


def test_default_deny_can_be_disabled():
    device = make_device()
    policy = PolicyConfig(default_deny=False)
    decision = evaluate_device(device, policy=policy)
    assert decision.action == Action.ALLOW


# ---------------------------------------------------------------- trust
def test_trusted_device_is_allowed(storage_device):
    decision = evaluate_device(storage_device, policy=DEFAULT_POLICY, trust=trust(TrustState.TRUSTED))
    assert decision.action == Action.ALLOW
    assert decision.reason == Reason.TRUSTED_DEVICE


def test_valid_temporary_authorization_is_allowed(storage_device):
    record = trust(TrustState.TEMPORARY, expires_in_minutes=30)
    decision = evaluate_device(storage_device, policy=DEFAULT_POLICY, trust=record)
    assert decision.action == Action.ALLOW_TEMPORARY
    assert decision.expires_at == record.expires_at


def test_expired_temporary_authorization_is_denied(storage_device):
    record = trust(TrustState.TEMPORARY, expires_in_minutes=-1)
    decision = evaluate_device(storage_device, policy=DEFAULT_POLICY, trust=record)
    assert decision.action == Action.DENY
    assert decision.reason == Reason.EXPIRED_TEMPORARY_AUTH


def test_blocklisted_device_is_always_denied(keyboard_device):
    # Even a protected input device is denied when explicitly blocklisted.
    record = TrustRecord(
        fingerprint="fp",
        vendor_id=keyboard_device.vendor_id,
        product_id=keyboard_device.product_id,
        serial=None,
        state=TrustState.BLOCKED,
        granted_by="tester",
        granted_at=isoformat_z(utcnow()),
    )
    decision = evaluate_device(keyboard_device, policy=DEFAULT_POLICY, trust=record)
    assert decision.action == Action.DENY
    assert decision.reason == Reason.BLOCKED_DEVICE


# ---------------------------------------------------------------- protection
def test_keyboard_and_hub_are_protected_even_under_default_deny(keyboard_device, hub_device):
    keyboard = evaluate_device(keyboard_device, policy=DEFAULT_POLICY)
    hub = evaluate_device(hub_device, policy=DEFAULT_POLICY)
    assert keyboard.action == Action.ALLOW and keyboard.protected
    assert keyboard.reason == Reason.PROTECTED_INPUT
    assert hub.action == Action.ALLOW and hub.reason == Reason.PROTECTED_HUB


def test_protection_can_be_disabled(monkeypatch):
    policy = PolicyConfig(protect_input_devices=False, protect_hubs=False)
    device = make_device(vid="046d", pid="c31c", serial=None, classes=("03",))
    decision = evaluate_device(device, policy=policy)
    assert decision.reason != Reason.PROTECTED_INPUT


# ---------------------------------------------------------------- badUSB
def test_composite_hid_storage_is_denied_and_not_protected(badusb_device):
    decision = evaluate_device(badusb_device, policy=DEFAULT_POLICY)
    assert decision.action == Action.DENY
    assert decision.reason == Reason.COMPOSITE_HID_STORAGE
    assert decision.protected is False
    assert any(s.code == "composite_hid_storage" for s in decision.risk.signals)


def test_composite_hid_storage_rule_can_be_disabled(badusb_device):
    policy = PolicyConfig(block_composite_hid_storage=False)
    decision = evaluate_device(badusb_device, policy=policy)
    assert decision.reason != Reason.COMPOSITE_HID_STORAGE


# ---------------------------------------------------------------- risk
def test_missing_serial_raises_risk_and_identity_flag():
    device = make_device(serial=None)
    result = assess_risk(device)
    assert result.score >= 30
    assert any(signal.code == "missing_serial" for signal in result.signals)
    assert compute_fingerprint(device).identity_complete is False


def test_risk_score_is_capped():
    device = make_device(serial="unknown", classes=("03", "08", "ff"))
    result = assess_risk(device, collision_count=5, blocked=True)
    assert 0 <= result.score <= 100
    assert result.level in ("high", "critical")


def test_high_risk_denial_reason_uses_policy_ceiling(storage_device):
    policy = PolicyConfig(max_risk_score_for_auto_trust=5)
    decision = evaluate_device(storage_device, policy=policy, collision_count=3)
    assert decision.action == Action.DENY
    assert decision.reason == Reason.HIGH_RISK


# ---------------------------------------------------------------- identity rules
def test_permanent_trust_requires_complete_identity():
    complete = compute_fingerprint(make_device())
    incomplete = compute_fingerprint(make_device(serial=None))
    assert can_grant_permanent_trust(complete, DEFAULT_POLICY)[0] is True
    allowed, explanation = can_grant_permanent_trust(incomplete, DEFAULT_POLICY)
    assert allowed is False
    assert "temporary" in explanation.lower()
    assert can_grant_permanent_trust(incomplete, PolicyConfig(require_complete_identity_for_permanent_trust=False))[0] is True


def test_authorization_duration_bounds():
    assert validate_auth_minutes(60, DEFAULT_POLICY) == 60
    with pytest.raises(ValueError):
        validate_auth_minutes(0, DEFAULT_POLICY)
    with pytest.raises(ValueError):
        validate_auth_minutes(DEFAULT_POLICY.temporary_auth_max_minutes + 1, DEFAULT_POLICY)


# ---------------------------------------------------------------- honesty
def test_decision_reports_enforcement_level_separately_from_action(storage_device):
    decision = evaluate_device(storage_device, policy=DEFAULT_POLICY, enforcement=EnforcementLevel.NONE)
    assert decision.denied is True
    assert decision.enforcement == EnforcementLevel.NONE
    payload = decision.to_dict()
    assert payload["enforcement"] == "none"
    assert payload["action"] == "deny"


def test_pending_trust_state_is_not_treated_as_allowed(storage_device):
    decision = evaluate_device(storage_device, policy=DEFAULT_POLICY, trust=trust(TrustState.PENDING))
    assert decision.action == Action.DENY

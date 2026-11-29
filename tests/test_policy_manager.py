"""Unit tests for PolicyManager validation and audit logging."""

import pytest


def test_default_zero_trust_policies_are_seeded(core_stack):
    policy_mgr = core_stack["policy_mgr"]
    policies = policy_mgr.get_all_as_dict()

    assert policies["default_deny"] is True
    assert policies["block_composite_hid_storage"] is True
    assert policies["require_full_identity_for_permanent_trust"] is True
    assert "08" in policies["allowed_usb_classes"]


def test_policy_updates_validate_types_and_record_audit_log(core_stack):
    policy_mgr = core_stack["policy_mgr"]
    repo = core_stack["repo"]

    updated = policy_mgr.update_policy(
        "default_temporary_duration_minutes", 120, actor="sec_admin", ip_address="10.0.0.5"
    )
    assert updated.value == "120"
    assert policy_mgr.get_int("default_temporary_duration_minutes") == 120

    audits = repo.list_audit_logs(limit=5)
    assert any(a.action == "policy_updated" and a.actor == "sec_admin" for a in audits)

    with pytest.raises(ValueError):
        policy_mgr.update_policy("default_deny", "not-a-bool")

    with pytest.raises(ValueError):
        policy_mgr.update_policy("default_temporary_duration_minutes", 0)

    with pytest.raises(KeyError):
        policy_mgr.update_policy("nonexistent_policy", "true")

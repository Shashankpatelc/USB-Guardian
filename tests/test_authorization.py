"""Authorization: trust, temporary expiry, revocation, blocklist and enforcement.

The enforcement backend is faked so these tests prove the *service* contract:
database state, audit rows, events, and the separate report of what the OS did.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from conftest import make_device

from usbguardian.core.errors import ConflictError, NotFound, ValidationError
from usbguardian.core.models import TrustState
from usbguardian.core.util import isoformat_z, utcnow


@pytest.fixture
def state(app_factory):
    app, state, resolver, detector = app_factory(enforcement_backend="fake")
    resolver.devices = [make_device(), make_device(serial=None, vid="1111", pid="2222", port_path="1-1.9")]
    state.device_service.refresh()
    return state


def fingerprint_of(state, device):
    from usbguardian.core.fingerprint import compute_fingerprint

    return compute_fingerprint(device).value


def test_permanent_trust_is_recorded_audited_and_allowed(state):
    device = make_device()
    fp = fingerprint_of(state, device)
    result = state.trust_service.grant_trust(fp, actor="alice", label="Work stick")
    assert result.state == "trusted"
    assert result.enforcement["applied"] is True
    assert result.enforcement["backend"] == "usbguard"
    record = state.trust_repo.get(fp)
    assert record is not None and record.state == TrustState.TRUSTED
    assert record.label == "Work stick"
    audit = state.audit.list(limit=10)
    assert any(row["action"] == "trust_granted" and row["actor"] == "alice" for row in audit)
    events = [e["type"] for e in state.events.list(limit=20)]
    assert "trust_granted" in events


def test_permanent_trust_refused_for_incomplete_identity(state):
    device = make_device(serial=None, vid="1111", pid="2222", port_path="1-1.9")
    fp = fingerprint_of(state, device)
    with pytest.raises(ConflictError) as excinfo:
        state.trust_service.grant_trust(fp, actor="alice")
    assert "temporary" in excinfo.value.message.lower()
    assert state.trust_repo.get(fp) is None
    audit = state.audit.list(limit=5)
    assert audit[0]["outcome"] == "denied"


def test_temporary_authorization_expires(state):
    device = make_device()
    fp = fingerprint_of(state, device)
    result = state.trust_service.grant_temporary(fp, minutes=1, actor="alice")
    assert result.state == "temporary"
    record = state.trust_repo.get(fp)
    assert record.expires_at is not None
    # Force expiry into the past, then run the sweep.
    with state.db.session() as conn:
        conn.execute(
            "UPDATE trust SET expires_at = ? WHERE fingerprint = ?",
            (isoformat_z(utcnow() - timedelta(minutes=5)), fp),
        )
    expired = state.trust_service.expire_due(actor="system")
    assert fp in expired
    assert state.trust_repo.get(fp).state == TrustState.UNTRUSTED
    alerts = state.alerts.list(limit=10)
    assert any(alert.kind == "temporary_auth_expired" for alert in alerts)


def test_temporary_duration_is_bounded_by_policy(state):
    device = make_device()
    fp = fingerprint_of(state, device)
    with pytest.raises(ValidationError):
        state.trust_service.grant_temporary(fp, minutes=999999, actor="alice")
    with pytest.raises(ValidationError):
        state.trust_service.grant_temporary(fp, minutes="soon", actor="alice")


def test_revoke_removes_authorization_and_denies(state):
    device = make_device()
    fp = fingerprint_of(state, device)
    state.trust_service.grant_trust(fp, actor="alice")
    result = state.trust_service.revoke(fp, actor="alice")
    assert result.state == "untrusted"
    assert state.fake_enforcement.denied  # OS-level deny was attempted
    assert state.trust_repo.get(fp).state == TrustState.UNTRUSTED


def test_block_then_unblock_returns_to_untrusted(state):
    device = make_device()
    fp = fingerprint_of(state, device)
    blocked = state.trust_service.block_device(fp, actor="alice", reason="lost device")
    assert blocked.state == "blocked"
    assert any(a.kind == "temporary_auth_expired" for a in state.alerts.list()) is False
    records = state.trust_service.list_blocked()
    assert [r["fingerprint"] for r in records] == [fp]
    unblocked = state.trust_service.unblock(fp, actor="alice")
    assert unblocked.state == "untrusted"
    assert state.trust_repo.get(fp).state == TrustState.UNTRUSTED
    assert state.trust_service.list_blocked() == []


def test_unblock_requires_a_blocked_record(state):
    device = make_device()
    fp = fingerprint_of(state, device)
    with pytest.raises(NotFound):
        state.trust_service.unblock(fp, actor="alice")


def test_revoke_requires_a_record(state):
    device = make_device()
    fp = fingerprint_of(state, device)
    with pytest.raises(NotFound):
        state.trust_service.revoke(fp, actor="alice")


def test_unknown_fingerprint_is_not_found(state):
    with pytest.raises(NotFound):
        state.trust_service.grant_trust("fp1:" + "0" * 64, actor="alice")


def test_failed_enforcement_still_records_trust_and_says_so(state):
    device = make_device()
    fp = fingerprint_of(state, device)
    state.fake_enforcement.fail = True
    result = state.trust_service.grant_trust(fp, actor="alice")
    assert result.state == "trusted"  # the database decision is real
    assert result.enforcement["applied"] is False
    assert any("operating system was not changed" in w for w in result.warnings)


def test_no_backend_means_database_only_wording(app_factory):
    app, plain_state, resolver, detector = app_factory(enforcement_backend="none")
    resolver.devices = [make_device()]
    plain_state.device_service.refresh()
    device = make_device()
    fp = fingerprint_of(plain_state, device)
    plain_state.trust_repo.upsert(
        __import__("usbguardian.core.models", fromlist=["TrustRecord"]).TrustRecord(
            fingerprint=fp,
            vendor_id=device.vendor_id,
            product_id=device.product_id,
            serial=device.serial,
            state=TrustState.TRUSTED,
            granted_by="alice",
            granted_at=isoformat_z(utcnow()),
        )
    )
    result = plain_state.trust_service.revoke(fp, actor="alice")
    assert result.enforcement["backend"] == "none"
    assert result.enforcement["applied"] is False
    assert any("database only" in w.lower() for w in result.warnings)


def test_simulated_device_reports_no_os_change(app_factory):
    app, sim_state, resolver, detector = app_factory(enforcement_backend="fake")
    simulated = make_device(simulated=True)
    resolver.devices = [simulated]
    sim_state.device_service.refresh()
    fp = fingerprint_of(sim_state, simulated)
    result = sim_state.trust_service.grant_trust(fp, actor="alice")
    assert result.enforcement["backend"] == "simulated"
    assert result.enforcement["applied"] is False
    assert "simulated" in result.enforcement["message"].lower()

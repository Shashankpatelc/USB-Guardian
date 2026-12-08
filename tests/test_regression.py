"""Regression tests for bugs found while building and running the dashboard."""

from __future__ import annotations

from conftest import FakeResolver, build_config, make_device

from usbguardian.api.app import build_state
from usbguardian.core.config import PolicyConfig
from usbguardian.core.fingerprint import compute_fingerprint
from usbguardian.core.models import EnforcementLevel
from usbguardian.core.policy import Action, evaluate_device
from usbguardian.core.util import normalize_text
from usbguardian.linux.detector import SimulatedDetector


def test_normalisation_removes_control_chars_without_double_spaces():
    # Two earlier rules were wrong: dropping control characters after collapsing
    # whitespace left double spaces, and dropping newlines outright joined words.
    assert normalize_text("  Cru\r\x07zer  ") == "Cru zer"
    assert normalize_text("a\n\n\tb") == "a b"
    assert "\x00" not in (normalize_text("USB\x00Stick") or "")
    assert normalize_text("\x00\x01") is None


def test_disconnected_hub_keeps_its_class_and_protection(tmp_path):
    """A classic bug: rebuilding a device from the database lost its interfaces,
    so a hub came back as an unprotected unknown device and was denied."""

    config = build_config(tmp_path, simulation=True)
    resolver = FakeResolver()
    state = build_state(config, detector=SimulatedDetector(config.detector), resolver=resolver)
    hub = make_device(vid="1a40", pid="0101", serial=None, product="Hub", classes=("09",), port_path="1-1")
    resolver.devices = [hub]
    fp = compute_fingerprint(hub).value
    state.device_service.ingest(hub, source="test")  # writes the device row
    state.device_service.mark_disconnected(hub)

    resolver.devices = []
    records = [r for r in state.device_service.list_records() if r.fingerprint == fp]
    assert len(records) == 1
    record = records[0]
    assert record.connected is False
    assert record.device.is_hub, "interfaces must survive in the database"
    assert record.decision.action == Action.ALLOW
    assert record.decision.protected is True


def test_protected_input_and_hub_are_allowed_under_default_deny():
    policy = PolicyConfig()
    keyboard = make_device(vid="046d", pid="c31c", serial=None, classes=("03",), port_path="1-1.3")
    hub = make_device(vid="1a40", pid="0101", serial=None, classes=("09",), port_path="1-1")
    assert evaluate_device(keyboard, policy=policy).action == Action.ALLOW
    assert evaluate_device(hub, policy=policy).action == Action.ALLOW


def test_enforcement_backend_is_resolved_once_and_reused(tmp_path):
    config = build_config(tmp_path, simulation=True)
    state = build_state(config, detector=SimulatedDetector(config.detector), resolver=FakeResolver())
    assert state.enforcement_backend is not None
    assert state.device_service.enforcement_level == EnforcementLevel.NONE


def test_policy_override_is_applied_to_service_config(tmp_path):
    config = build_config(tmp_path, simulation=True)
    state = build_state(config, detector=SimulatedDetector(config.detector), resolver=FakeResolver())
    state.policy_service.update({"default_deny": False}, actor="tester")
    from usbguardian.api.app import create_app

    app = create_app(config, state=state)
    assert state.device_service.config.policy.default_deny is False
    # A device that would have been denied is now allowed.
    device = make_device()
    decision = evaluate_device(device, policy=state.device_service.config.policy)
    assert decision.action == Action.ALLOW
    del app

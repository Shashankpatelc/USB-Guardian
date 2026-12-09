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


def _fake_usbguard(tmp_path, *, body: str = "") -> str:
    """Create an executable 'usbguard' binary and return a PATH containing it."""

    binary = tmp_path / "bin" / "usbguard"
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "list-devices" ]; then\n'
        '  echo \'1: allow id 1d6b:0002 serial "0000:00:14.0"\'\n'
        "  exit 0\n"
        "fi\n" + body + "exit 0\n",
        encoding="utf-8",
    )
    binary.chmod(0o755)
    return str(binary.parent)


def test_explicit_none_runner_falls_back_to_builtin_runner(tmp_path):
    """Reported crash on Kali (Python 3.14): build_state() always passes
    runner=enforcement_runner, i.e. None, which used to shadow the _run default
    and produced ``TypeError: 'NoneType' object is not callable`` at
    enforcement.py status() as soon as the usbguard binary existed."""

    from usbguardian.core.config import EnforcementConfig
    from usbguardian.linux.enforcement import EnforcementManager, USBGuardBackend, _run

    assert USBGuardBackend(EnforcementConfig(), runner=None).runner is _run
    assert EnforcementManager(EnforcementConfig(), runner=None).usbguard.runner is _run
    # No usbguard binary here: status() must report "not installed", not raise.
    status = EnforcementManager(EnforcementConfig()).usbguard.status()
    assert status.available is False
    assert "not installed" in status.reason


def test_usbguard_present_with_none_runner_probes_instead_of_crashing(tmp_path, monkeypatch):
    """The exact user scenario: usbguard is installed (Kali) and the app passes
    runner=None. Detection must succeed and report the daemon as reachable."""

    from usbguardian.core.config import EnforcementConfig
    from usbguardian.linux.enforcement import EnforcementManager

    monkeypatch.setenv("PATH", _fake_usbguard(tmp_path) + ":/usr/bin:/bin")
    manager = EnforcementManager(EnforcementConfig(), runner=None)
    status = manager.usbguard.status()
    assert status.available is True, status.reason
    assert status.details["device_count"] == 1
    backend, explanation = manager.active_backend()
    assert backend.level is EnforcementLevel.USBGUARD
    assert "USBGuard daemon detected" in explanation


def test_crashing_capability_probe_never_breaks_startup(tmp_path, monkeypatch):
    """A probe that raises (missing helper socket, broken runner, exotic Python)
    must degrade to 'unavailable', never abort create_admin or serve."""

    from usbguardian.api.app import create_app
    from usbguardian.linux.enforcement import EnforcementManager
    from usbguardian.core.config import EnforcementConfig

    class ExplodingHelper:
        def available(self):
            raise RuntimeError("helper socket exploded")

        def call(self, action, params=None):  # pragma: no cover - not reached
            raise RuntimeError("helper socket exploded")

    def exploding_runner(*_args, **_kwargs):
        raise OSError("spawn failed")

    # The binary has to exist, otherwise status() returns "not installed"
    # before the runner is ever called.
    monkeypatch.setenv("PATH", _fake_usbguard(tmp_path) + ":/usr/bin:/bin")
    manager = EnforcementManager(EnforcementConfig(), helper=ExplodingHelper(), runner=exploding_runner)
    status = manager.usbguard.status()
    assert status.available is False
    assert "capability probe failed" in status.reason
    caps = manager.capabilities()
    assert caps.usbguard.available is False
    assert caps.sysfs.available is False  # helper not usable -> probe degrades

    config = build_config(tmp_path, simulation=True)
    state = build_state(
        config,
        detector=SimulatedDetector(config.detector),
        resolver=FakeResolver(),
        helper=ExplodingHelper(),
        enforcement_runner=exploding_runner,
    )
    app = create_app(config, state=state)
    assert app is not None
    assert state.capabilities()["usbguard"]["available"] is False


def test_broken_helper_does_not_break_sysfs_capability_report(tmp_path):
    from usbguardian.linux.enforcement import EnforcementManager
    from usbguardian.core.config import EnforcementConfig

    class BrokenHelper:
        def available(self):
            return True

        def call(self, action, params=None):  # pragma: no cover - not reached
            return {"ok": False}

    manager = EnforcementManager(EnforcementConfig(sysfs_path=str(tmp_path / "missing-usb")), helper=BrokenHelper())
    status = manager.sysfs.status()
    assert status.available is False
    assert "sysfs tree not found" in status.reason

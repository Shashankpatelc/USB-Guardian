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


def _fake_usbguard(tmp_path, *, body: str = "", support_brief: bool = True) -> str:
    """Create an executable 'usbguard' binary and return a PATH containing it.

    By default it rejects options it does not know (``--brief`` included), the
    way the real CLI does. The earlier version of this fake accepted anything,
    which hid a bug that made every real install look unreachable.
    """

    binary = tmp_path / "bin" / "usbguard"
    binary.parent.mkdir(parents=True, exist_ok=True)
    reject = "" if support_brief else (
        "  case \"$*\" in *--brief*)\n"
        "    echo \"list-devices: unrecognized option '--brief'\" >&2; exit 1 ;;\n"
        "  esac\n"
    )
    binary.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "list-devices" ]; then\n'
        + reject
        + '  echo \'1: allow id 1d6b:0002 serial "0000:00:14.0" name "xHCI Host Controller"\'\n'
        '  echo \'14: block id 0781:5583 serial "4C530001230509116391" name "Ultra Fit"\'\n'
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
    assert status.details["device_count"] == 2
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
    # The runner raised: reported as an unreachable daemon, carrying the cause.
    assert "could not be queried" in status.reason
    assert "spawn failed" in status.reason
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


def _fake_backend(applied: bool = True, message: str = "blocked by fake backend"):
    from usbguardian.linux.enforcement import BackendStatus, EnforcementResult

    class FakeBackend:
        level = EnforcementLevel.USBGUARD

        def __init__(self):
            self.denied = []
            self.allowed = []

        def status(self):
            return BackendStatus(self.level, True, "fake", {})

        def deny(self, device):
            self.denied.append(device.vendor_id)
            return EnforcementResult(applied, self.level, message, verified=applied)

        def allow(self, device):
            self.allowed.append(device.vendor_id)
            return EnforcementResult(applied, self.level, message, verified=applied)

    return FakeBackend()


def _storage_state(tmp_path, backend):
    """App state with a fake backend attached, as the app factory would do."""

    from usbguardian.api.app import build_state

    config = build_config(tmp_path, simulation=False)
    state = build_state(config, detector=SimulatedDetector(config.detector), resolver=FakeResolver())
    state.device_service.enforcement_backend = backend
    state.device_service.set_enforcement(EnforcementLevel.USBGUARD, "fake backend")
    return state


def test_denial_is_applied_to_the_os_not_just_recorded(tmp_path):
    """A default-deny policy that never reaches the backend is only a label in a
    table while the OS still mounts the drive — the exact complaint this fixes."""

    backend = _fake_backend()
    state = _storage_state(tmp_path, backend)
    device = make_device()  # SanDisk storage, no trust record -> denied

    record = state.device_service.ingest(device, source="udev")

    assert record.decision.action == Action.DENY
    assert backend.denied == [device.vendor_id], "the denial must reach the backend"
    kinds = [e["type"] for e in state.events.list(limit=20)]
    assert "enforcement_applied" in kinds


def test_protected_input_and_hub_are_never_sent_to_the_backend(tmp_path):
    backend = _fake_backend()
    state = _storage_state(tmp_path, backend)

    keyboard = make_device(vid="046d", pid="c31c", serial=None, classes=("03",), port_path="1-1.3")
    hub = make_device(vid="1a40", pid="0101", serial=None, product="Hub", classes=("09",), port_path="1-1")
    for device in (keyboard, hub):
        record = state.device_service.ingest(device, source="udev")
        assert record.decision.action == Action.ALLOW
    assert backend.denied == [], "protecting input devices must survive into enforcement"


def test_no_backend_reports_database_only_and_raises_an_alert(tmp_path):
    backend = _fake_backend()
    state = _storage_state(tmp_path, backend)
    state.device_service.enforcement_backend = None
    state.device_service.set_enforcement(EnforcementLevel.NONE, "nothing available")

    state.device_service.ingest(make_device(), source="udev")

    assert backend.denied == []
    kinds = [a.kind for a in state.alerts.list(limit=20)]
    assert "enforcement_not_available" in kinds
    events = state.events.list(limit=20)
    assert any(e["type"] == "enforcement_not_available" for e in events)


def test_failed_backend_denial_is_reported_not_swallowed(tmp_path):
    backend = _fake_backend(applied=False, message="usbguard: permission denied")
    state = _storage_state(tmp_path, backend)

    state.device_service.ingest(make_device(), source="udev")

    assert backend.denied, "the backend was asked"
    events = state.events.list(limit=20)
    failed = [e for e in events if e["type"] == "enforcement_failed"]
    assert failed, "a refused denial must be an event, not a silent success"
    assert "permission denied" in failed[0]["message"]
    kinds = [a.kind for a in state.alerts.list(limit=20)]
    assert "enforcement_failed" in kinds


def test_backend_exception_does_not_kill_the_monitor_thread(tmp_path):
    class Exploding:
        level = EnforcementLevel.USBGUARD

        def status(self):  # pragma: no cover - not queried here
            from usbguardian.linux.enforcement import BackendStatus

            return BackendStatus(self.level, True, "fake", {})

        def deny(self, device):
            raise RuntimeError("backend exploded")

        def allow(self, device):  # pragma: no cover - not used
            return None

    state = _storage_state(tmp_path, Exploding())
    record = state.device_service.ingest(make_device(), source="udev")
    assert record.decision.action == Action.DENY
    assert any(e["type"] == "enforcement_failed" for e in state.events.list(limit=20))


def test_auto_enforcement_can_be_disabled_explicitly(tmp_path):
    backend = _fake_backend()
    state = _storage_state(tmp_path, backend)
    state.policy_service.update({"auto_enforce_denials": False}, actor="tester")

    state.device_service.ingest(make_device(), source="udev")

    assert backend.denied == []
    assert any(e["type"] == "enforcement_not_available" for e in state.events.list(limit=20))


def test_simulated_devices_never_reach_the_backend(tmp_path):
    backend = _fake_backend()
    state = _storage_state(tmp_path, backend)
    device = make_device()
    device.simulated = True

    state.device_service.ingest(device, source="simulated")

    assert backend.denied == []


def test_usbguard_output_is_parsed_without_brief_flag(tmp_path, monkeypatch):
    """The user's Kali box rejected ``usbguard list-devices --brief``: that option
    does not exist in any release, so a healthy daemon was reported unreachable
    and enforcement silently fell back to database-only."""

    from usbguardian.core.config import EnforcementConfig
    from usbguardian.linux.enforcement import EnforcementManager

    monkeypatch.setenv("PATH", _fake_usbguard(tmp_path, support_brief=False) + ":/usr/bin:/bin")
    manager = EnforcementManager(EnforcementConfig())
    status = manager.usbguard.status()

    assert status.available is True, status.reason
    assert status.details["device_count"] == 2
    assert status.details["blocked_count"] == 1
    assert manager.active_backend()[0].level is EnforcementLevel.USBGUARD


def test_list_devices_parser_handles_real_output_shapes():
    from usbguardian.linux.enforcement import parse_list_devices

    output = (
        '1: allow id 1d6b:0002 serial "0000:00:14.0" name "xHCI Host Controller" '
        'hash "JDOb0BiktYs2ct3mSQKopnOOV2h9MGYADwhT+oUtF2s=" parent-hash "4PHG=" via-port "usb1" with-interface 09:00:00\n'
        '14: block id 0781:5583 serial "4C5300" name "Ultra Fit" hash "jReWv" '
        'with-interface { 08:06:50 } via-port "1-3"\n'
        "not a device line\n"
    )
    devices = parse_list_devices(output)
    assert [d.device_id for d in devices] == ["1", "14"]
    assert devices[1].target == "block"
    assert devices[1].vendor_id == "0781"
    assert devices[1].serial == "4C5300"


def test_permission_denied_is_reported_with_the_add_user_hint(tmp_path, monkeypatch):
    """An unprivileged dashboard usually may not query the daemon. That must be
    explained once, with the exact fix, instead of a generic failure."""

    binary = tmp_path / "bin" / "usbguard"
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_text(
        "#!/bin/sh\n"
        'echo "You are not authorized to perform this operation." >&2\n'
        "exit 1\n",
        encoding="utf-8",
    )
    binary.chmod(0o755)
    monkeypatch.setenv("PATH", str(binary.parent) + ":/usr/bin:/bin")

    from usbguardian.core.config import EnforcementConfig
    from usbguardian.linux.enforcement import EnforcementManager

    status = EnforcementManager(EnforcementConfig()).usbguard.status()
    assert status.available is False
    assert status.details["permission_denied"] is True
    assert "add-user" in status.reason
    assert "denied by USBGuard's own rules" in status.reason

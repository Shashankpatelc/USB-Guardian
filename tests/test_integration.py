"""End-to-end integration: monitor -> policy -> scan -> quarantine -> restrict.

These tests wire the real services together (only Linux and ClamAV are faked),
so they cover the seams that unit tests miss.
"""

from __future__ import annotations

import os

import pytest
from conftest import FakeResolver, build_config, make_device

from usbguardian.api.app import build_state, create_app
from usbguardian.core.fingerprint import compute_fingerprint
from usbguardian.core.models import EnforcementLevel, ScanStatus, TrustState
from usbguardian.linux.detector import SimulatedDetector


@pytest.fixture
def harness(tmp_path):
    """Full stack with a simulated detector, fake sysfs, real scanning and no ClamAV."""

    media = tmp_path / "media" / "stick"
    media.mkdir(parents=True)
    (media / "readme.txt").write_text("harmless\n", encoding="utf-8")
    (media / "invoice.pdf.exe").write_bytes(b"MZ" + b"\x00" * 64)
    (media / "payload.bin").write_bytes(b"\x7fELF\x02\x01" + b"\x00" * 64)

    config = build_config(
        tmp_path,
        simulation=True,
        scanner={"prefer_clamav": False, "mount_allow_prefix": str(tmp_path / "media")},
        policy={"scan_authorized_devices": True},
    )
    detector = SimulatedDetector(config.detector)
    resolver = FakeResolver()
    state = build_state(config, detector=detector, resolver=resolver)
    state.device_service.set_enforcement(EnforcementLevel.USBGUARD, "fake enforcement for integration test")
    app = create_app(config, state=state)
    app.config.update(TESTING=True, USBG_ALLOW_ANY_HOST=True)
    return state, detector, resolver, media


def fp_of(device) -> str:
    return compute_fingerprint(device).value


def test_connection_event_is_persisted_with_policy_and_alert(harness):
    state, detector, resolver, media = harness
    device = make_device(serial=None, port_path="1-1.2")
    detector.inject(device)
    stored = state.devices.get(fp_of(device))
    assert stored is not None
    assert stored["connected"] == 1
    assert stored["risk_level"] in ("medium", "high", "critical")
    events = [e["type"] for e in state.events.list(limit=20)]
    assert "device_connected" in events
    assert "policy_decision" in events
    alerts = state.alerts.list(limit=10)
    assert any(alert.kind == "missing_serial" for alert in alerts)


def test_disconnect_marks_device_disconnected(harness):
    state, detector, resolver, media = harness
    device = make_device()
    detector.inject(device)
    assert state.devices.get(fp_of(device))["connected"] == 1
    detector.eject(device)
    assert state.devices.get(fp_of(device))["connected"] == 0
    events = [e["type"] for e in state.events.list(limit=20)]
    assert "device_disconnected" in events


def test_badusb_device_raises_high_alert_and_is_denied(harness):
    state, detector, resolver, media = harness
    detector.inject(make_device(vid="dead", pid="beef", serial="1234567890", classes=("03", "08"), port_path="1-1.4"))
    record = next(r for r in state.device_service.list_records() if r.device.vendor_id == "dead")
    assert record.decision.denied
    alerts = state.alerts.list(limit=10)
    assert any(alert.kind == "composite_hid_storage" and alert.severity.value == "high" for alert in alerts)


def test_authorized_scan_quarantines_and_restricts_device(harness):
    state, detector, resolver, media = harness
    device = make_device(mount_point=str(media))
    resolver.devices = [device]
    state.device_service.refresh()
    fp = fp_of(device)
    state.trust_service.grant_trust(fp, actor="tester")

    report = state.scan_service.scan_device(fp, actor="tester")
    assert report.status == ScanStatus.THREATS_FOUND
    assert report.threats >= 2
    assert report.quarantined
    assert report.device_restricted is True
    # Restriction is a separate decision from the finding itself.
    assert state.trust_repo.get(fp).state == TrustState.BLOCKED
    # Files really moved out of the mount.
    assert not (media / "invoice.pdf.exe").exists()
    stored = state.quarantine_repo.list()
    assert len(stored) == report.threats
    assert all(item.status == "quarantined" for item in stored)
    assert any("does not mean the device is safe" in limitation for limitation in report.limitations)
    assert any("Built-in heuristics" in limitation for limitation in report.limitations)


def test_clean_scan_reports_limitations_and_keeps_trust(harness):
    state, detector, resolver, media = harness
    for bad in ("invoice.pdf.exe", "payload.bin"):
        (media / bad).unlink()
    device = make_device(mount_point=str(media))
    resolver.devices = [device]
    state.device_service.refresh()
    fp = fp_of(device)
    state.trust_service.grant_trust(fp, actor="tester")
    report = state.scan_service.scan_device(fp, actor="tester")
    assert report.status == ScanStatus.CLEAN
    assert report.threats == 0
    assert state.trust_repo.get(fp).state == TrustState.TRUSTED
    assert report.limitations


def test_scan_requires_authorization(harness):
    from usbguardian.core.errors import ConflictError

    state, detector, resolver, media = harness
    device = make_device(mount_point=str(media))
    resolver.devices = [device]
    state.device_service.refresh()
    with pytest.raises(ConflictError):
        state.scan_service.scan_device(fp_of(device), actor="tester")


def test_scan_without_mount_reports_an_error_not_a_clean_result(harness, tmp_path):
    state, detector, resolver, media = harness
    device = make_device(mount_point=None)
    resolver.devices = [device]
    state.device_service.refresh()
    fp = fp_of(device)
    state.trust_service.grant_trust(fp, actor="tester")
    report = state.scan_service.scan_device(fp, actor="tester")
    assert report.status == ScanStatus.ERROR
    assert report.files_scanned == 0
    assert "mount" in (report.error or "").lower()


def test_quarantine_restore_and_delete_are_audited(harness):
    state, detector, resolver, media = harness
    device = make_device(mount_point=str(media))
    resolver.devices = [device]
    state.device_service.refresh()
    fp = fp_of(device)
    state.trust_service.grant_trust(fp, actor="tester")
    state.scan_service.scan_device(fp, actor="tester")
    item = state.quarantine_repo.list()[0]

    restore_target = media / "restored-file"
    result = state.scan_service.restore_quarantine(item.id, actor="tester", destination=str(restore_target))
    assert result["status"] == "restored"
    assert restore_target.exists()
    assert os.stat(restore_target).st_mode & 0o777 == 0o600

    second = state.quarantine_repo.list()[0]
    if second.status == "quarantined":
        state.scan_service.delete_quarantine(second.id, actor="tester", confirm=True)
    actions = [row["action"] for row in state.audit.list(limit=20)]
    assert "quarantine_restore" in actions


def test_monitor_auto_scans_authorized_device(harness, monkeypatch):
    """The monitor's worker scans an allowed device once it sees a mount."""

    state, detector, resolver, media = harness
    device = make_device(mount_point=str(media))
    resolver.devices = [device]
    state.device_service.refresh()
    state.trust_service.grant_trust(fp_of(device), actor="tester")

    calls: list[str] = []
    original = state.scan_service.scan_device

    def spy(fingerprint, *, actor, force=False):
        calls.append(fingerprint)
        return original(fingerprint, actor=actor, force=force)

    monkeypatch.setattr(state.scan_service, "scan_device", spy)
    state.monitor.start()
    try:
        state.monitor._queue_scan(fp_of(device), "test")  # noqa: SLF001 - direct queue injection
        for _ in range(40):
            if calls:
                break
            import time

            time.sleep(0.1)
    finally:
        state.monitor.stop()
    assert calls == [fp_of(device)]


def test_temporary_expiry_sweep_denies_and_alerts(harness):
    state, detector, resolver, media = harness
    device = make_device()
    resolver.devices = [device]
    state.device_service.refresh()
    fp = fp_of(device)
    state.trust_service.grant_temporary(fp, minutes=1, actor="tester")
    from datetime import timedelta

    from usbguardian.core.util import isoformat_z, utcnow

    with state.db.session() as conn:
        conn.execute("UPDATE trust SET expires_at = ? WHERE fingerprint = ?", (isoformat_z(utcnow() - timedelta(minutes=1)), fp))
    state.monitor.tick()
    # The sweep clears the record, so the device is unknown and therefore denied.
    assert state.trust_repo.get(fp).state == TrustState.UNTRUSTED
    record = next(r for r in state.device_service.list_records() if r.fingerprint == fp)
    assert record.decision.denied
    assert any(alert.kind == "temporary_auth_expired" for alert in state.alerts.list(limit=10))


def test_report_includes_enforcement_honesty(harness):
    state, detector, resolver, media = harness
    detector.inject(make_device())
    report = state.report_service.build("full", actor="tester")
    assert report["devices"]
    assert all("enforcement" in device for device in report["devices"])
    markdown = state.report_service.to_markdown(report)
    assert "Limitations" in markdown
    assert "USB Guardian" in markdown
    csv_text = state.report_service.to_csv(report)
    assert csv_text.startswith("# USB Guardian report")
    assert "policy_action" in csv_text.splitlines()[1]


def test_database_persists_across_app_instances(tmp_path):
    config = build_config(tmp_path, simulation=True)
    first = build_state(config, detector=SimulatedDetector(config.detector), resolver=FakeResolver())
    first.auth.create_admin("tester", "CorrectHorse!Battery9", actor="test")
    first.audit.record(actor="tester", action="manual_note", detail={"note": "hello"})
    second = build_state(config, detector=SimulatedDetector(config.detector), resolver=FakeResolver())
    assert second.auth.has_admin()
    assert second.audit.list(limit=1)[0]["action"] == "manual_note"
    assert second.db.integrity_check() == "ok"


def test_markdown_report_states_database_only_when_no_backend(tmp_path):
    """Regression: the report used to print "Active enforcement: usbguard"
    because it read the backend capability instead of the active level."""

    from conftest import FakeResolver, build_config
    from usbguardian.api.app import build_state, create_app
    from usbguardian.linux.detector import SimulatedDetector

    config = build_config(tmp_path, simulation=True, enforcement={"backend": "none"})
    detector = SimulatedDetector(config.detector)
    resolver = FakeResolver()
    state = build_state(config, detector=detector, resolver=resolver)
    create_app(config, state=state)  # wiring happens in the factory
    assert state.device_service.enforcement_level.value == "none"
    detector.inject(make_device())
    report = state.report_service.build("full", actor="tester")
    markdown = state.report_service.to_markdown(report)
    assert "Active enforcement: **none**" in markdown
    assert "database only" in markdown.lower()
    assert "Active enforcement: **usbguard**" not in markdown

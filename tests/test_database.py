"""Database: schema, persistence, repositories and configuration validation."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from usbguardian.core.config import load_config
from usbguardian.core.errors import ConfigError
from usbguardian.core.models import (
    AlertSeverity,
    ScanEngine,
    ScanResult,
    ScanStatus,
    TrustRecord,
    TrustState,
)
from usbguardian.core.util import isoformat_z, utcnow
from usbguardian.database.db import Database
from usbguardian.database.repositories import (
    AlertRepository,
    AuditRepository,
    DeviceRepository,
    EventRepository,
    ScanRepository,
    SettingsRepository,
    TrustRepository,
)


@pytest.fixture
def db(tmp_path) -> Database:
    database = Database(tmp_path / "test.db")
    database.initialize()
    return database


def test_schema_creates_all_tables(db):
    with db.reader() as conn:
        names = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    for table in ("devices", "trust", "events", "alerts", "scans", "quarantine", "settings", "audit_log", "admins"):
        assert table in names
    assert db.schema_version() == "1"
    assert db.integrity_check() == "ok"


def test_initialize_is_idempotent(tmp_path):
    database = Database(tmp_path / "twice.db")
    database.initialize()
    database.initialize()
    assert database.table_counts()["devices"] == 0


def test_trust_state_has_a_check_constraint(db):
    with pytest.raises(sqlite3.IntegrityError):
        with db.session() as conn:
            conn.execute(
                "INSERT INTO trust (fingerprint, vendor_id, product_id, state, granted_by, granted_at)"
                " VALUES ('fp','0000','0000','superuser','x','2024-01-01T00:00:00Z')"
            )


def test_trust_repository_upsert_and_effective_state(db):
    repo = TrustRepository(db)
    record = TrustRecord(
        fingerprint="fp1:" + "a" * 64,
        vendor_id="0781",
        product_id="5567",
        serial="SERIAL",
        state=TrustState.TEMPORARY,
        granted_by="tester",
        granted_at=isoformat_z(utcnow()),
        expires_at=isoformat_z(utcnow()),
        label="first",
    )
    saved = repo.upsert(record)
    assert saved.id is not None
    assert repo.get(saved.fingerprint).is_expired
    record.state = TrustState.TRUSTED
    record.expires_at = None
    updated = repo.upsert(record)
    assert updated.state == TrustState.TRUSTED
    assert updated.label == "first", "upsert must not wipe an existing label when none is supplied"
    assert repo.counts()["trusted"] == 1


def test_expire_temporary_only_touches_expired_rows(db):
    repo = TrustRepository(db)
    now = utcnow()
    for index, offset in enumerate([-10, 10]):
        repo.upsert(
            TrustRecord(
                fingerprint=f"fp1:{index:064x}",
                vendor_id="0781",
                product_id="5567",
                serial=None,
                state=TrustState.TEMPORARY,
                granted_by="tester",
                granted_at=isoformat_z(now),
                expires_at=isoformat_z(now.replace(microsecond=0) + __import__("datetime").timedelta(minutes=offset)),
            )
        )
    changed = repo.expire_temporary()
    assert len(changed) == 1
    assert repo.counts()["temporary"] == 1


def test_alert_dedupe_and_lifecycle(db):
    repo = AlertRepository(db)
    first = repo.raise_alert(
        severity=AlertSeverity.HIGH, kind="malware_detected", title="t", message="m", fingerprint="fp1:" + "b" * 64
    )
    second = repo.raise_alert(
        severity=AlertSeverity.HIGH, kind="malware_detected", title="t", message="m", fingerprint="fp1:" + "b" * 64
    )
    assert first.id == second.id, "an open alert of the same kind must not be duplicated"
    acked = repo.acknowledge(first.id, "tester")
    assert acked.status.value == "acknowledged"
    resolved = repo.resolve(first.id, "tester", "done")
    assert resolved.status.value == "resolved"
    assert repo.counts()["resolved"] == 1
    # A new alert may now be raised for the same device.
    third = repo.raise_alert(
        severity=AlertSeverity.LOW, kind="malware_detected", title="t", message="m", fingerprint="fp1:" + "b" * 64
    )
    assert third.id != first.id


def test_event_repository_series_and_filters(db):
    repo = EventRepository(db)
    repo.add("device_connected", "one", fingerprint="fp1:" + "c" * 64)
    repo.add("policy_decision", "two", severity="medium")
    assert len(repo.list(limit=10)) == 2
    assert len(repo.list(event_type="device_connected")) == 1
    assert repo.count_by_type()["policy_decision"] == 1
    series = repo.activity_series(days=7)
    assert len(series) == 7
    assert series[-1]["count"] >= 2


def test_scan_repository_status_map_returns_latest(db):
    repo = ScanRepository(db)
    fingerprint = "fp1:" + "d" * 64
    repo.add(ScanResult(fingerprint=fingerprint, engine=ScanEngine.BUILTIN, status=ScanStatus.CLEAN, started_at=isoformat_z(utcnow())))
    repo.add(
        ScanResult(
            fingerprint=fingerprint,
            engine=ScanEngine.CLAMAV,
            status=ScanStatus.THREATS_FOUND,
            started_at=isoformat_z(utcnow()),
            threats_found=2,
        )
    )
    latest = repo.latest_for_device(fingerprint)
    assert latest["status"] == "threats_found"
    assert repo.status_map()[fingerprint]["engine"] == "clamav"


def test_settings_repository_persists(db):
    repo = SettingsRepository(db)
    repo.set_many({"default_deny": "False"}, actor="tester")
    assert repo.get_all() == {"default_deny": "False"}


def test_audit_repository_records_detail(db):
    repo = AuditRepository(db)
    repo.record(actor="tester", action="trust_granted", target="fp", detail={"enforcement": {"applied": False}})
    row = repo.list(limit=1)[0]
    assert row["detail"]["enforcement"]["applied"] is False
    assert row["outcome"] == "success"


def test_device_upsert_preserves_first_seen_and_scopes_columns(db):
    repo = DeviceRepository(db)
    from conftest import make_device

    from usbguardian.core.fingerprint import compute_fingerprint

    device = make_device()
    fp = compute_fingerprint(device).value
    repo.upsert(device, fp, identity_complete=True, serial_quality="present", risk_score=5, risk_level="low")
    first = repo.get(fp)
    repo.upsert(device, fp, identity_complete=True, serial_quality="present", risk_score=70, risk_level="critical")
    second = repo.get(fp)
    assert second["first_seen"] == first["first_seen"]
    assert second["risk_score"] == 70


# ------------------------------------------------------------ configuration
def test_config_defaults_are_safe(tmp_path):
    # use_default_file=False: assert the *documented* defaults, not whatever
    # config.toml a developer happens to have in the checkout.
    config = load_config(base_dir=Path.cwd(), data_dir=tmp_path / "data", use_default_file=False)
    assert config.policy.default_deny is True
    assert config.policy.protect_input_devices is True
    assert config.detector.allow_simulation is False
    assert config.session.cookie_secure is False
    assert config.enforcement.backend == "auto"
    assert config.app.host == "127.0.0.1"


def test_config_rejects_invalid_values(tmp_path):
    with pytest.raises(ConfigError):
        load_config(base_dir=Path.cwd(), data_dir=tmp_path / "d", overrides={"app": {"port": 99999}})
    with pytest.raises(ConfigError):
        load_config(base_dir=Path.cwd(), data_dir=tmp_path / "d", overrides={"policy": {"default_deny": "maybe"}})
    with pytest.raises(ConfigError):
        load_config(base_dir=Path.cwd(), data_dir=tmp_path / "d", overrides={"enforcement": {"backend": "magic"}})


def test_config_file_is_parsed(tmp_path):
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        """
[app]
host = "127.0.0.1"
port = 9001

[policy]
default_deny = false
temporary_auth_default_minutes = 15
""",
        encoding="utf-8",
    )
    config = load_config(config_file, base_dir=Path.cwd(), data_dir=tmp_path / "data")
    assert config.app.port == 9001
    assert config.policy.default_deny is False
    assert config.policy.temporary_auth_default_minutes == 15


def test_missing_explicit_config_file_is_an_error(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "nope.toml", base_dir=Path.cwd(), data_dir=tmp_path / "data")


def test_secret_key_is_generated_and_reused(tmp_path):
    from usbguardian.core.config import generate_secret_key

    path = tmp_path / "secret_key"
    first = generate_secret_key(path)
    second = generate_secret_key(path)
    assert first == second
    assert len(first) >= 32
    assert path.stat().st_mode & 0o777 == 0o600

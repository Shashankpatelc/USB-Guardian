"""Shared pytest fixtures for USB Guardian unit and integration tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from app import create_app
from usb_guardian.core import (
    AuthorizationManager,
    DeviceIdentifier,
    DeviceManager,
    EventManager,
    FingerprintGenerator,
    PolicyManager,
    RiskAnalyzer,
    SecurityEngine,
    TrustManager,
)
from usb_guardian.database import DatabaseManager, Repository


@pytest.fixture()
def core_stack(tmp_path: Path):
    """Provide an isolated SQLite-backed core security engine stack."""
    db = DatabaseManager(tmp_path / "test_usb_guardian.db")
    repo = Repository(db)
    policy_mgr = PolicyManager(repo)
    trust_mgr = TrustManager(repo, policy_mgr)
    auth_mgr = AuthorizationManager(repo, trust_mgr)
    dev_mgr = DeviceManager(
        repository=repo,
        identifier=DeviceIdentifier(),
        fingerprint_generator=FingerprintGenerator(),
        risk_analyzer=RiskAnalyzer(),
    )
    event_mgr = EventManager(repository=repo)
    engine = SecurityEngine(
        device_manager=dev_mgr,
        trust_manager=trust_mgr,
        policy_manager=policy_mgr,
    )
    return {
        "db": db,
        "repo": repo,
        "policy_mgr": policy_mgr,
        "trust_mgr": trust_mgr,
        "auth_mgr": auth_mgr,
        "dev_mgr": dev_mgr,
        "event_mgr": event_mgr,
        "engine": engine,
        "tmp_path": tmp_path,
    }


@pytest.fixture()
def app_client(tmp_path: Path):
    """Provide an isolated Flask test client with temporary data/quarantine/report folders."""
    app = create_app(
        {
            "TESTING": True,
            "ENABLE_BACKGROUND_MONITOR": False,
            "ENABLE_SIMULATION_TESTBENCH": True,
            "DATA_DIR": tmp_path / "data",
            "LOGS_DIR": tmp_path / "logs",
            "QUARANTINE_DIR": tmp_path / "quarantine",
            "REPORTS_DIR": tmp_path / "reports",
            "DATABASE_PATH": tmp_path / "data" / "test.db",
            "LOG_FILE_PATH": tmp_path / "logs" / "test.log",
            "ADMIN_USERNAME": "admin",
            "ADMIN_PASSWORD": "test-password-123",
        }
    )
    with app.test_client() as client:
        yield client, app
    app.extensions["usb_guardian"]["security_logger"].close()

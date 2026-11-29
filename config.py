"""Configuration settings for USB Guardian."""

from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _default_privileged_helper_cmd() -> str:
    """Auto-wire the isolated privileged helper on Linux once setup_linux_usbguard.sh has configured sudoers."""
    explicit = os.environ.get("USB_GUARDIAN_PRIVILEGED_HELPER")
    if explicit is not None:
        return explicit
    enforcer = BASE_DIR / "scripts" / "privileged_enforcer.py"
    if sys.platform.startswith("linux") and Path("/etc/sudoers.d/usb-guardian").exists() and enforcer.exists():
        return f"sudo -n {sys.executable} {enforcer}"
    return ""


class Config:
    """Base configuration shared across environments."""

    APP_NAME = "USB Guardian"
    APP_VERSION = "1.0.0"

    SECRET_KEY = os.environ.get("USB_GUARDIAN_SECRET_KEY") or secrets.token_hex(32)

    DATA_DIR = Path(os.environ.get("USB_GUARDIAN_DATA_DIR", BASE_DIR / "data"))
    LOGS_DIR = Path(os.environ.get("USB_GUARDIAN_LOGS_DIR", BASE_DIR / "logs"))
    QUARANTINE_DIR = Path(
        os.environ.get("USB_GUARDIAN_QUARANTINE_DIR", BASE_DIR / "quarantine")
    )
    REPORTS_DIR = Path(
        os.environ.get("USB_GUARDIAN_REPORTS_DIR", BASE_DIR / "reports")
    )

    DATABASE_PATH = Path(
        os.environ.get("USB_GUARDIAN_DB_PATH", DATA_DIR / "usb_guardian.db")
    )
    LOG_FILE_PATH = Path(
        os.environ.get("USB_GUARDIAN_LOG_PATH", LOGS_DIR / "usb_guardian.log")
    )

    # Administrator credentials (override via environment variables in production)
    ADMIN_USERNAME = os.environ.get("USB_GUARDIAN_ADMIN_USER", "admin")
    ADMIN_PASSWORD = os.environ.get("USB_GUARDIAN_ADMIN_PASSWORD", "usbguardian-admin")

    # Zero-Trust / Default-Deny defaults
    DEFAULT_DENY = True
    AUTO_SCAN_ON_AUTHORIZE = True
    AUTO_QUARANTINE_THREATS = True
    DEFAULT_TEMP_AUTH_MINUTES = int(
        os.environ.get("USB_GUARDIAN_TEMP_AUTH_MINUTES", "60")
    )
    ENABLE_BACKGROUND_MONITOR = (
        os.environ.get("USB_GUARDIAN_BACKGROUND_MONITOR", "true").lower() == "true"
    )
    ENABLE_SIMULATION_TESTBENCH = (
        os.environ.get("USB_GUARDIAN_ENABLE_SIMULATION", "true").lower() == "true"
    )

    # Isolated privileged helper command (auto-detected on Linux if sudoers helper is installed)
    PRIVILEGED_HELPER_CMD = _default_privileged_helper_cmd()

    # Server settings
    HOST = os.environ.get("USB_GUARDIAN_HOST", "0.0.0.0")
    PORT = int(os.environ.get("USB_GUARDIAN_PORT", "5000"))
    DEBUG = False
    TESTING = False


class DevelopmentConfig(Config):
    """Local development and demonstration configuration."""

    DEBUG = True


class TestingConfig(Config):
    """Isolated configuration used by automated pytest suites."""

    TESTING = True
    ENABLE_BACKGROUND_MONITOR = False
    PRIVILEGED_HELPER_CMD = ""
    SECRET_KEY = "test-secret-key-usb-guardian"


class ProductionConfig(Config):
    """Hardened configuration for deployed endpoints."""

    DEBUG = False
    ENABLE_SIMULATION_TESTBENCH = (
        os.environ.get("USB_GUARDIAN_ENABLE_SIMULATION", "false").lower() == "true"
    )


CONFIG_BY_NAME = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
    "default": DevelopmentConfig,
}


def get_config(name: str | None = None) -> type[Config]:
    """Return configuration class matching *name* or ``USB_GUARDIAN_ENV``."""
    env_name = (name or os.environ.get("USB_GUARDIAN_ENV", "development")).lower()
    return CONFIG_BY_NAME.get(env_name, DevelopmentConfig)

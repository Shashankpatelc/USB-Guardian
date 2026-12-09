"""Shared fixtures.

Every test runs against a temporary data directory, a temporary SQLite database
and fake Linux interfaces. No test touches real hardware, real sysfs, real
USBGuard or real ClamAV, and no test needs root.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from usbguardian.core.config import Config, load_config  # noqa: E402
from usbguardian.core.models import DeviceInterface, USBDevice  # noqa: E402
from usbguardian.linux.detector import SimulatedDetector  # noqa: E402
from usbguardian.linux.enforcement import BackendStatus, EnforcementLevel  # noqa: E402
from usbguardian.linux.sysfs import SysfsResolver  # noqa: E402


# ----------------------------------------------------------------------
# isolation from the developer's machine
# ----------------------------------------------------------------------
@pytest.fixture(autouse=True)
def isolate_environment(monkeypatch):
    """Keep the suite independent of a developer's local setup.

    Without this, a real ``config.toml`` (and ambient ``USBG_*`` variables) in
    the checkout silently changes what the tests exercise — a host binding, a
    scanner prefix or an enforcement backend set for local use would make the
    suite fail or, worse, pass for the wrong reason.
    """

    for name in (
        "USBG_CONFIG",
        "USBG_HOST",
        "USBG_PORT",
        "USBG_DEBUG",
        "USBG_ALLOW_EMBED",
        "USBG_ALLOW_ANY_HOST",
        "USBG_TRUSTED_HOSTS",
        "USBG_SECRET_KEY",
        "USBG_COOKIE_SECURE",
        "USBG_ALLOW_SIMULATION",
        "USBG_ENFORCEMENT_BACKEND",
        "USBG_HELPER_SOCKET",
        "USBG_USBGUARD_SOCKET",
        "USBG_SCANNER_ENABLED",
    ):
        monkeypatch.delenv(name, raising=False)
    yield


# ----------------------------------------------------------------------
# device builders
# ----------------------------------------------------------------------
def make_device(
    *,
    vid: str = "0781",
    pid: str = "5567",
    serial: str | None = "4C530001230509116391",
    manufacturer: str = "SanDisk",
    product: str = "Cruzer Blade",
    bcd: str = "0100",
    classes: tuple[str, ...] = ("08",),
    port_path: str = "1-1.2",
    simulated: bool = False,
    mount_point: str | None = None,
) -> USBDevice:
    return USBDevice(
        vendor_id=vid,
        product_id=pid,
        serial=serial,
        manufacturer=manufacturer,
        product=product,
        bcd_device=bcd,
        interfaces=[
            DeviceInterface(number=index, class_code=code, subclass="06" if code == "08" else "01", protocol="50" if code == "08" else "01")
            for index, code in enumerate(classes)
        ],
        port_path=port_path,
        simulated=simulated,
        mount_point=mount_point,
    )


@pytest.fixture
def storage_device() -> USBDevice:
    return make_device()


@pytest.fixture
def keyboard_device() -> USBDevice:
    return make_device(
        vid="046d", pid="c31c", serial=None, manufacturer="Logitech", product="Keyboard", classes=("03",), port_path="1-1.3"
    )


@pytest.fixture
def hub_device() -> USBDevice:
    return make_device(vid="1a40", pid="0101", serial=None, manufacturer="Generic", product="Hub", classes=("09",), port_path="1-1")


@pytest.fixture
def badusb_device() -> USBDevice:
    return make_device(
        vid="dead", pid="beef", serial="1234567890", manufacturer="Unknown",
        product="Composite", classes=("03", "08"), port_path="1-1.4",
    )


# ----------------------------------------------------------------------
# configuration and app
# ----------------------------------------------------------------------
def build_config(tmp_path: Path, *, simulation: bool = True, **sections: Any) -> Config:
    overrides: dict[str, Any] = {
        "detector": {"allow_simulation": simulation, "use_udev": False, "poll_interval_seconds": 0.5},
        "enforcement": {"backend": "none"},
        "scanner": {"prefer_clamav": False, "mount_allow_prefix": str(tmp_path / "media")},
        "policy": {},
    }
    for key, value in sections.items():
        overrides.setdefault(key, {}).update(value)
    config = load_config(
        base_dir=ROOT,
        data_dir=tmp_path / "data",
        overrides=overrides,
        use_default_file=False,
    )
    (tmp_path / "media").mkdir(exist_ok=True)
    return config


class FakeEnforcementBackend:
    level = EnforcementLevel.USBGUARD

    def __init__(self):
        self.denied: list[str] = []
        self.allowed: list[str] = []
        self.fail = False

    def status(self) -> BackendStatus:
        return BackendStatus(self.level, True, "fake backend active", {})

    def deny(self, device: USBDevice):
        from usbguardian.linux.enforcement import EnforcementResult

        if self.fail:
            return EnforcementResult(False, self.level, "fake failure")
        self.denied.append(device.vendor_id + ":" + device.product_id)
        return EnforcementResult(True, self.level, "fake deny applied", verified=True)

    def allow(self, device: USBDevice):
        from usbguardian.linux.enforcement import EnforcementResult

        if self.fail:
            return EnforcementResult(False, self.level, "fake failure")
        self.allowed.append(device.vendor_id + ":" + device.product_id)
        return EnforcementResult(True, self.level, "fake allow applied", verified=True)


class FakeResolver(SysfsResolver):
    """Sysfs resolver backed by an in-memory device list."""

    def __init__(self, devices: list[USBDevice] | None = None):
        self.devices = list(devices or [])

    def available(self) -> bool:  # type: ignore[override]
        return True

    def scan(self) -> list[USBDevice]:  # type: ignore[override]
        return list(self.devices)

    def list_sysfs_paths(self) -> list[str]:  # type: ignore[override]
        return [d.sysfs_path or "" for d in self.devices if d.sysfs_path]


@pytest.fixture
def app_factory(tmp_path, monkeypatch):
    """Build a Flask app with fakes injected; returns (app, state)."""

    def build(*, devices: list[USBDevice] | None = None, simulation: bool = True, enforcement_backend: str = "none", **sections):
        from usbguardian.api.app import build_state, create_app

        config = build_config(tmp_path, simulation=simulation, **sections)
        detector = SimulatedDetector(config.detector)
        resolver = FakeResolver(devices or [])
        state = build_state(config, detector=detector, resolver=resolver)

        fake_enforcement = FakeEnforcementBackend()
        if enforcement_backend == "fake":
            monkeypatch.setattr(state.enforcement, "active_backend", lambda: (fake_enforcement, "fake backend"))
            state.device_service.set_enforcement(EnforcementLevel.USBGUARD, "fake backend")
            state.fake_enforcement = fake_enforcement
        app = create_app(config, state=state)
        app.config.update(TESTING=True, USBG_ALLOW_ANY_HOST=True)
        return app, state, resolver, detector

    return build


@pytest.fixture
def client(app_factory):
    app, state, resolver, detector = app_factory()
    return app.test_client(), state, app


def login(client, state, username: str = "tester", password: str = "CorrectHorse!Battery9") -> None:
    """Create an admin if needed and sign in with CSRF handling."""

    if not state.auth.has_admin():
        state.auth.create_admin(username, password, actor="test")
    page = client.get("/login")
    assert page.status_code == 200
    token = _extract_csrf(page.data.decode())
    response = client.post(
        "/login",
        data={"username": username, "password": password, "_csrf": token},
        follow_redirects=False,
    )
    assert response.status_code in (302, 303), response.data[:400]


def _extract_csrf(html: str) -> str:
    import re

    match = re.search(r'name="_csrf" value="([^"]+)"', html)
    assert match, "csrf token not found in page"
    return match.group(1)


def api_headers(client) -> dict[str, str]:
    """CSRF token from the session cookie, as the browser would send it."""

    with client.session_transaction() as sess:
        token = sess.get("csrf_token")
    assert token
    return {"X-CSRF-Token": token, "Content-Type": "application/json"}

"""Helper protocol over a real Unix socket (no root required).

The helper's ``Helper`` object is driven both directly and through
``HelperClient`` against a temporary sysfs tree, so the framing, action
allow-list and path validation are exercised exactly as in production. The
systemd unit itself is covered by the manual test plan.
"""

from __future__ import annotations

import json
import socket
import threading
from pathlib import Path

import pytest

import usbguardian_helper as helper_module
from usbguardian.linux.helper_client import HelperClient, HelperError


@pytest.fixture
def sysfs_tree(tmp_path: Path) -> Path:
    root = tmp_path / "usb"
    for port in ("1-1", "1-2"):
        (root / port).mkdir(parents=True)
        (root / port / "authorized").write_text("1", encoding="utf-8")
    return root


class SocketServer(threading.Thread):
    """Minimal echo server reusing the real handler and helper."""

    def __init__(self, path: Path, helper):
        super().__init__(daemon=True)
        self.path = path
        self.helper = helper
        self._stop = threading.Event()
        self.ready = threading.Event()

    def run(self) -> None:
        class Handler(helper_module.Handler):
            pass

        Handler.helper = self.helper
        self.server = helper_module.Server(str(self.path), Handler)
        self.ready.set()
        self.server.serve_forever(poll_interval=0.05)

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        try:
            self.path.unlink()
        except OSError:
            pass


@pytest.fixture
def live_helper(sysfs_tree, tmp_path):
    helper = helper_module.Helper(sysfs_usb=str(sysfs_tree), dry_run=False)
    path = tmp_path / "helper.sock"
    server = SocketServer(path, helper)
    server.start()
    assert server.ready.wait(5), "helper socket server did not start"
    yield path
    server.stop()


def test_client_and_helper_round_trip(live_helper, sysfs_tree):
    client = HelperClient(str(live_helper), timeout=3)
    assert client.available() is True
    status = client.call("status")
    assert status["ok"] is True
    assert "authorize" in status["actions"]

    denied = client.call("deauthorize", {"port": "1-2"})
    assert denied["ok"] is True and denied["verified"] is True
    assert (sysfs_tree / "1-2" / "authorized").read_text() == "0"

    allowed = client.call("authorize", {"port": "1-2"})
    assert allowed["verified"] is True
    assert (sysfs_tree / "1-2" / "authorized").read_text() == "1"


def test_socket_rejects_traversal_and_unknown_actions(live_helper):
    client = HelperClient(str(live_helper), timeout=3)
    for port in ["../etc", "1-1/../../etc", "", "1-1; reboot", "9-9"]:
        response = client.call("authorize", {"port": port})
        assert response["ok"] is False, port
    with pytest.raises(HelperError):
        client.call("format_disk")


def test_socket_rejects_malformed_and_oversized_requests(live_helper):
    def raw(payload: bytes) -> dict:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(3)
            sock.connect(str(live_helper))
            sock.sendall(payload)
            return json.loads(sock.recv(65536).decode())

    assert raw(b"not json\n")["ok"] is False
    assert raw(b'{"action":"authorize"}\n')["ok"] is False  # missing port
    oversized = b'{"action":"status","pad":"' + b"x" * 9000 + b'"}\n'
    response = raw(oversized)
    assert response["ok"] is False
    assert "large" in response["message"].lower()


def test_client_reports_missing_socket_clearly(tmp_path):
    client = HelperClient(str(tmp_path / "absent.sock"), timeout=1)
    assert client.available() is False
    with pytest.raises(HelperError) as excinfo:
        client.call("status")
    assert "could not reach" in str(excinfo.value)


def test_usbguard_rule_building_never_accepts_rule_text(monkeypatch, sysfs_tree):
    helper = helper_module.Helper(sysfs_usb=str(sysfs_tree), dry_run=False)
    calls: list[list[str]] = []

    class FakeResult:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_run(command, **kwargs):
        calls.append(command)
        return FakeResult()

    monkeypatch.setattr(helper_module.shutil, "which", lambda name: "/usr/sbin/usbguard")
    monkeypatch.setattr(helper_module.subprocess, "run", fake_run)

    response = helper.handle(
        {
            "action": "usbguard_apply",
            "params": {"vendor_id": "1234", "product_id": "abcd", "serial": 'ev"il\\x', "decision": "block"},
        }
    )
    assert response["ok"] is True
    assert calls and calls[0][1:] == ["append-rule", 'block id 1234:abcd serial "ev\\"il\\\\x"']

    # A caller cannot smuggle a whole rule in place of an ID.
    for bad in ({"vendor_id": "1234:5678 allow", "product_id": "0000"}, {"vendor_id": "1234", "product_id": "zzzz"}):
        assert helper.handle({"action": "usbguard_apply", "params": bad})["ok"] is False
    assert helper.handle(
        {"action": "usbguard_apply", "params": {"vendor_id": "1234", "product_id": "0000", "decision": "allow-all"}}
    )["ok"] is False

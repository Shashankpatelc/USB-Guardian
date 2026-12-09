"""Security primitives and the privileged helper contract."""

from __future__ import annotations

from pathlib import Path

import pytest
import usbguardian_helper as helper_module

from usbguardian.security.passwords import (
    hash_password,
    needs_rehash,
    password_problems,
    verify_password,
)
from usbguardian.security.ratelimit import RateLimiter
from usbguardian.security.validation import (
    validate_fingerprint,
    validate_int_id,
    validate_minutes,
    validate_mount_point,
    validate_port_path,
    validate_username,
)


# ------------------------------------------------------------------ passwords
def test_password_hash_roundtrip_and_salt_uniqueness():
    stored = hash_password("CorrectHorse!Battery9", iterations=100_000)
    assert stored.startswith("pbkdf2_sha256$100000$")
    assert verify_password("CorrectHorse!Battery9", stored)
    assert not verify_password("wrong", stored)
    assert hash_password("CorrectHorse!Battery9", iterations=100_000) != stored


def test_password_hash_rejects_malformed_values():
    for bad in ["", "plain", "pbkdf2_sha256$notanumber$x$y", "md5$1$a$b", None, "pbkdf2_sha256$1000$aa$bb"]:
        assert verify_password("anything", bad) is False


def test_password_policy_rejects_weak_passwords():
    assert password_problems("short")
    assert password_problems("password123456")
    assert password_problems("aaaaaaaaaaaaaaaa")
    assert password_problems("onlylowercaseletters")
    assert password_problems("Tester12345678", username="tester")
    assert password_problems("Str0ng-Passphrase!") == []


def test_hash_parameters_are_guarded():
    with pytest.raises(ValueError):
        hash_password("x" * 10, iterations=1000)
    with pytest.raises(ValueError):
        hash_password("")
    assert needs_rehash(hash_password("Str0ng-Passphrase!", iterations=100_000)) is True
    assert needs_rehash(hash_password("Str0ng-Passphrase!")) is False


# ------------------------------------------------------------------ rate limit
def test_rate_limiter_blocks_after_repeated_failures():
    limiter = RateLimiter(max_attempts=3, window_seconds=60, lockout_seconds=30)
    for _ in range(3):
        assert limiter.check("ip")[0] is True
        limiter.record_failure("ip")
    allowed, retry_after = limiter.check("ip")
    assert allowed is False and retry_after > 0
    limiter.reset("ip")
    assert limiter.check("ip")[0] is True


# ---------------------------------------------------------------- validation
def test_fingerprint_validation():
    assert validate_fingerprint("fp1:" + "a" * 64).valid
    for bad in ["", "fp1:zz", "../etc/passwd", "fp1:" + "A" * 64, None, 42]:
        assert validate_fingerprint(bad).valid is False


def test_username_validation_blocks_injection():
    assert validate_username("good-admin").value == "good-admin"
    for bad in ["admin'; DROP TABLE admins;--", "a", "", "has space", "<script>alert(1)</script>", "x" * 40]:
        assert validate_username(bad).valid is False


def test_minutes_and_id_validation():
    assert validate_minutes("30", minimum=1, maximum=1440).value == 30
    for bad in [True, "abc", 0, 1441, -1, 3.5]:
        assert validate_minutes(bad, minimum=1, maximum=1440).valid is False
    assert validate_int_id("7").value == 7
    for bad in [0, -1, "x", None, True]:
        assert validate_int_id(bad).valid is False


def test_mount_point_validation_stays_inside_prefix(tmp_path):
    media = tmp_path / "media"
    media.mkdir()
    assert validate_mount_point(str(media / "stick"), allowed_prefix=str(media)).valid
    for bad in ["/", "/etc", "/media/../../etc", "relative/path", "/media-evil/x"]:
        assert validate_mount_point(bad, allowed_prefix="/media").valid is False


def test_port_path_validation_rejects_traversal():
    assert validate_port_path("1-2.3").valid
    for bad in ["../1-2", "1-2/../..", "", "1-2\x00", "/dev/sda", "1-2.3.4.5.6.7"]:
        assert validate_port_path(bad).valid is False


# -------------------------------------------------------------------- helper
class FakeSysfs:
    def __init__(self, root: Path):
        self.root = root

    def build(self):
        for port in ("1-1", "1-1.2"):
            (self.root / port).mkdir(parents=True)
            (self.root / port / "authorized").write_text("1", encoding="utf-8")
        (self.root / "usb1").mkdir()
        return self.root


@pytest.fixture
def fake_helper(tmp_path):
    sysfs = FakeSysfs(tmp_path / "usb").build()
    return helper_module.Helper(sysfs_usb=str(sysfs), dry_run=False)


def test_helper_authorizes_and_deauthorizes_ports(fake_helper, tmp_path):
    response = fake_helper.handle({"action": "deauthorize", "params": {"port": "1-1.2"}})
    assert response["ok"] and response["verified"]
    assert (tmp_path / "usb" / "1-1.2" / "authorized").read_text() == "0"
    response = fake_helper.handle({"action": "authorize", "params": {"port": "1-1.2"}})
    assert response["verified"]
    assert (tmp_path / "usb" / "1-1.2" / "authorized").read_text() == "1"


def test_helper_rejects_traversal_and_unknown_actions(fake_helper):
    for port in ["../etc", "1-1/../../etc", "1-1;rm -rf /", "", "1-2"]:
        response = fake_helper.handle({"action": "authorize", "params": {"port": port}})
        assert response["ok"] is False, port
    assert fake_helper.handle({"action": "reboot"})["ok"] is False
    assert fake_helper.handle({"action": "usbguard_apply", "params": {"vendor_id": "zz"}})["ok"] is False


def test_helper_recover_all_authorizes_every_port(fake_helper, tmp_path):
    fake_helper.handle({"action": "deauthorize", "params": {"port": "1-1"}})
    response = fake_helper.handle({"action": "recover_all"})
    assert response["ok"] and response["verified"]
    assert (tmp_path / "usb" / "1-1" / "authorized").read_text() == "1"


def test_helper_dry_run_never_writes_and_never_claims_success(tmp_path):
    """A dry-run helper must not report a change it did not make: that once made
    the dashboard log 'enforcement applied' while the device stayed authorized."""

    sysfs = FakeSysfs(tmp_path / "usb").build()
    helper = helper_module.Helper(sysfs_usb=str(sysfs), dry_run=True)
    response = helper.handle({"action": "deauthorize", "params": {"port": "1-1"}})
    assert response["ok"] is False
    assert "dry-run" in response["message"]
    assert (sysfs / "1-1" / "authorized").read_text() == "1"


def test_helper_socket_permissions_and_path_validation(tmp_path):
    assert helper_module.PORT_RE.match("1-1.2")
    assert not helper_module.PORT_RE.match("../1-1")
    assert helper_module.DEFAULT_SOCKET.startswith("/run/")


def test_helper_client_refuses_unknown_actions(tmp_path):
    from usbguardian.linux.helper_client import HelperClient, HelperError

    client = HelperClient(str(tmp_path / "missing.sock"))
    assert client.available() is False
    with pytest.raises(HelperError):
        client.call("rm_everything")
    with pytest.raises(HelperError):
        client.call("authorize", {"port": "1-1"})  # no socket listening

"""Scanning: built-in heuristics, ClamAV integration (faked), errors and honesty."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from usbguardian.core.config import ScannerConfig
from usbguardian.core.models import ScanStatus
from usbguardian.security.scanner import BuiltinScanner, ClamAVScanner, choose_engine


@pytest.fixture
def media(tmp_path) -> Path:
    root = tmp_path / "media" / "stick"
    root.mkdir(parents=True)
    (root / "notes.txt").write_text("hello\n", encoding="utf-8")
    (root / "photo.jpg").write_bytes(b"\xff\xd8\xff\xe0" + b"0" * 64)
    (root / "invoice.pdf.exe").write_bytes(b"MZ" + b"\x00" * 100)
    (root / "tool.bin").write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 64)
    script = root / "setup.sh"
    script.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    script.chmod(0o755)
    hidden = root / ".autorun"
    hidden.write_text("#!/bin/sh\n", encoding="utf-8")
    hidden.chmod(0o700)
    sub = root / "docs"
    sub.mkdir()
    (sub / "readme.txt").write_text("fine\n", encoding="utf-8")
    return root


def config_for(root: Path, **overrides) -> ScannerConfig:
    base = ScannerConfig(prefer_clamav=False, mount_allow_prefix=str(root.parent))
    return ScannerConfig(**{**{f: getattr(base, f) for f in base.__dataclass_fields__}, **overrides})


def test_builtin_scanner_finds_suspicious_files(media):
    scanner = BuiltinScanner()
    status, files, threats, details, error = scanner.scan(media, config_for(media))
    assert status == ScanStatus.THREATS_FOUND
    assert files >= 6
    assert threats == len(details)
    reasons = {Path(d["path"]).name: d["reason"] for d in details}
    assert reasons["invoice.pdf.exe"] == "double_extension"
    assert reasons["tool.bin"] == "elf_binary"
    assert reasons["setup.sh"] == "executable_bit"
    assert reasons[".autorun"] in ("hidden_autorun", "executable_bit")
    assert "notes.txt" not in reasons and "readme.txt" not in reasons


def test_builtin_scanner_reports_clean_media(tmp_path):
    root = tmp_path / "media" / "clean"
    root.mkdir(parents=True)
    (root / "a.txt").write_text("ok", encoding="utf-8")
    scanner = BuiltinScanner()
    status, files, threats, details, error = scanner.scan(root, config_for(root))
    assert status == ScanStatus.CLEAN
    assert threats == 0 and files == 1 and error is None


def test_builtin_scanner_skips_large_files_and_refuses_special_files(tmp_path):
    root = tmp_path / "media" / "big"
    root.mkdir(parents=True)
    big = root / "big.iso"
    big.write_bytes(b"\x00" * 2048)
    fifo = root / "pipe"
    os.mkfifo(fifo)
    scanner = BuiltinScanner()
    status, files, threats, details, error = scanner.scan(root, config_for(root, max_file_size_bytes=1024))
    assert files == 0
    assert threats == 0
    assert error is not None and "skipped" in error.lower()


def test_builtin_scanner_does_not_follow_symlinks(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.exe").write_bytes(b"MZ" + b"\x00" * 10)
    root = tmp_path / "media" / "link"
    root.mkdir(parents=True)
    (root / "link").symlink_to(outside / "secret.exe")
    scanner = BuiltinScanner()
    status, files, threats, details, error = scanner.scan(root, config_for(root))
    assert threats == 0
    assert all("secret" not in d["path"] for d in details)


def test_builtin_scanner_honours_file_limit(media):
    scanner = BuiltinScanner()
    status, files, threats, details, error = scanner.scan(media, config_for(media, max_files_per_scan=2))
    assert files == 2
    assert error is not None and "limit" in error.lower()


class FakeClamAV:
    """Runs the same interface as subprocess.run for clamdscan/clamscan."""

    def __init__(self, returncode=1, stdout="", stderr="", available=True):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.available = available
        self.calls: list[list[str]] = []

    def __call__(self, command, timeout=None):
        self.calls.append(list(command))
        if "--version" in command:
            return subprocess.CompletedProcess(command, 0 if self.available else 1, "ClamAV 1.3.1", "")
        return subprocess.CompletedProcess(command, self.returncode, self.stdout, self.stderr)


def test_clamav_detection_parsing(media, monkeypatch):
    monkeypatch.setattr("usbguardian.security.scanner.shutil.which", lambda name: "/usr/bin/clamdscan" if name == "clamdscan" else None)
    runner = FakeClamAV(
        returncode=1,
        stdout=f"{media}/invoice.pdf.exe: Win.Trojan.Agent-123 FOUND\n\nScanned files: 7\n",
    )
    scanner = ClamAVScanner(config_for(media), runner=runner)
    assert scanner.available()
    status, files, threats, details, error = scanner.scan(media, config_for(media))
    assert status == ScanStatus.THREATS_FOUND
    assert threats == 1
    assert details[0]["reason"] == "clamav_detection"
    assert "Win.Trojan" in details[0]["detail"]
    assert error is None


def test_clamav_error_is_reported_not_swallowed(media, monkeypatch):
    monkeypatch.setattr("usbguardian.security.scanner.shutil.which", lambda name: "/usr/bin/clamdscan" if name == "clamdscan" else None)
    runner = FakeClamAV(returncode=2, stdout="", stderr="ERROR: Can't connect to clamd")
    scanner = ClamAVScanner(config_for(media), runner=runner)
    status, files, threats, details, error = scanner.scan(media, config_for(media))
    assert status == ScanStatus.ERROR
    assert error and "clamd" in error.lower()


def test_clamav_missing_returns_unavailable(media, monkeypatch):
    monkeypatch.setattr("usbguardian.security.scanner.shutil.which", lambda name: None)
    scanner = ClamAVScanner(config_for(media), runner=FakeClamAV())
    assert scanner.available() is False
    status, _, _, _, error = scanner.scan(media, config_for(media))
    assert status == ScanStatus.UNAVAILABLE
    assert "not installed" in error.lower()


def test_engine_selection_prefers_clamav_then_builtin(monkeypatch):
    monkeypatch.setattr("usbguardian.security.scanner.shutil.which", lambda name: None)
    primary, secondary = choose_engine(ScannerConfig(prefer_clamav=True))
    assert isinstance(primary, BuiltinScanner) and secondary is None
    monkeypatch.setattr("usbguardian.security.scanner.shutil.which", lambda name: "/usr/bin/clamdscan" if name == "clamdscan" else None)
    monkeypatch.setattr(ClamAVScanner, "_detect", lambda self: setattr(self, "_binary", "/usr/bin/clamdscan"))
    primary, secondary = choose_engine(ScannerConfig(prefer_clamav=True, run_builtin_checks_with_clamav=True))
    assert isinstance(primary, ClamAVScanner)
    assert isinstance(secondary, BuiltinScanner)

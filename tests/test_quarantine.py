"""Quarantine: permissions, hashing, restore, delete and refusal cases."""

from __future__ import annotations

import os
import stat

import pytest

from usbguardian.core.config import QuarantineConfig
from usbguardian.core.errors import QuarantineError, ValidationError
from usbguardian.core.util import sha256_file
from usbguardian.security.quarantine import QuarantineManager


@pytest.fixture
def manager(tmp_path) -> QuarantineManager:
    return QuarantineManager(QuarantineConfig(dir=str(tmp_path / "quarantine")))


@pytest.fixture
def sample(tmp_path):
    path = tmp_path / "invoice.pdf.exe"
    path.write_bytes(b"MZ fake malware payload" * 10)
    return path


def test_quarantine_moves_file_with_restrictive_permissions(manager, sample):
    original_digest = sha256_file(sample)
    outcome = manager.quarantine_file(sample, detection="Win.Trojan.Test", engine="clamav")
    assert not sample.exists(), "the original must be removed in move mode"
    assert outcome.sha256 == original_digest
    stored = manager.stored_path(outcome.stored_name)
    assert stored.is_file()
    mode = stat.S_IMODE(stored.stat().st_mode)
    assert mode == 0o600
    assert not mode & stat.S_IXUSR, "quarantined files must not be executable"
    assert stat.S_IMODE(manager.files_dir.stat().st_mode) == 0o700
    assert manager.verify(outcome.stored_name, original_digest)


def test_stored_name_is_random_and_not_derived_from_original(manager, sample):
    outcome = manager.quarantine_file(sample, detection=None, engine="builtin")
    assert "invoice" not in outcome.stored_name
    assert outcome.stored_name.endswith(".quarantine")
    assert len(outcome.stored_name) > 20


def test_copy_mode_keeps_original(manager, sample, tmp_path):
    manager.config  # immutable dataclass; rebuild with copy mode
    copy_manager = QuarantineManager(QuarantineConfig(dir=str(tmp_path / "q2"), mode="copy"))
    outcome = copy_manager.quarantine_file(sample, detection=None, engine="builtin")
    assert sample.exists()
    assert copy_manager.stored_path(outcome.stored_name).is_file()


def test_restore_puts_file_back_with_owner_only_permissions(manager, sample, tmp_path):
    outcome = manager.quarantine_file(sample, detection="x", engine="builtin")
    destination = tmp_path / "restored" / "invoice.pdf.exe"
    manager.restore(outcome.stored_name, destination)
    assert destination.is_file()
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    assert not manager.stored_path(outcome.stored_name).exists()


def test_restore_refuses_to_overwrite(manager, sample, tmp_path):
    outcome = manager.quarantine_file(sample, detection="x", engine="builtin")
    existing = tmp_path / "existing.txt"
    existing.write_text("keep me", encoding="utf-8")
    with pytest.raises(QuarantineError):
        manager.restore(outcome.stored_name, existing)
    assert existing.read_text(encoding="utf-8") == "keep me"


def test_delete_removes_bytes(manager, sample):
    outcome = manager.quarantine_file(sample, detection="x", engine="builtin")
    manager.delete(outcome.stored_name)
    assert not manager.stored_path(outcome.stored_name).exists()
    with pytest.raises(QuarantineError):
        manager.restore(outcome.stored_name, "/tmp/should-not-exist")


def test_refuses_symlinks(manager, tmp_path):
    target = tmp_path / "real.txt"
    target.write_text("data", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    with pytest.raises(QuarantineError):
        manager.quarantine_file(link, detection=None, engine="builtin")
    assert target.exists(), "the symlink target must be untouched"


def test_refuses_non_regular_files(manager, tmp_path):
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    with pytest.raises(QuarantineError):
        manager.quarantine_file(fifo, detection=None, engine="builtin")


def test_refuses_files_over_the_limit(tmp_path, sample):
    small = QuarantineManager(QuarantineConfig(dir=str(tmp_path / "q3"), max_file_bytes=16))
    with pytest.raises(QuarantineError):
        small.quarantine_file(sample, detection=None, engine="builtin")
    assert sample.exists()


def test_refuses_relative_paths_and_traversal(manager, sample):
    with pytest.raises(ValidationError):
        manager.quarantine_file("relative/path.exe", detection=None, engine="builtin")


def test_stored_name_validation_blocks_traversal(manager):
    for bad in ["../escape", "sub/dir", "..", ""]:
        with pytest.raises(ValidationError):
            manager.stored_path(bad)


def test_missing_source_is_a_clear_error(manager, tmp_path):
    with pytest.raises(QuarantineError):
        manager.quarantine_file(tmp_path / "nope.exe", detection=None, engine="builtin")


def test_usage_and_budget_accounting(manager, sample, tmp_path):
    assert manager.usage_bytes() == 0
    manager.quarantine_file(sample, detection=None, engine="builtin")
    assert manager.usage_bytes() > 0
    tight = QuarantineManager(QuarantineConfig(dir=str(tmp_path / "q4"), max_bytes=10))
    other = tmp_path / "x.exe"
    other.write_bytes(b"0123456789abcdef")
    with pytest.raises(QuarantineError):
        tight.quarantine_file(other, detection=None, engine="builtin")

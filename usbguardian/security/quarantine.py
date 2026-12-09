"""File quarantine with restrictive permissions and verifiable metadata.

Isolation model:

* Files are moved into ``data/quarantine/files/<stored-name>`` where the
  directory is mode ``0700`` and each file is ``0600`` — no execute bit, no
  group/other access.
* The stored name is random and never derived from the original name, so a
  hostile filename cannot influence the path. The original path is stored in
  the database for the administrator's benefit only.
* A SHA-256 digest is recorded before the move and re-verified after, so a
  failed/partial move is detected instead of silently reported as success.
* Only regular files are accepted. Symlinks are refused (moving a symlink can
  move something else), and files above ``max_file_bytes`` are refused so a scan
  finding can never fill the data partition.
* Restore and delete are explicit administrator actions and are audited.

Quarantine is *not* a sandbox: the bytes are still on disk. An administrator
with root can always recover them, by design — this is containment for the
operator, not encryption.
"""

from __future__ import annotations

import logging
import os
import secrets
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from usbguardian.core.config import QuarantineConfig
from usbguardian.core.errors import QuarantineError, ValidationError
from usbguardian.core.util import ensure_dir, isoformat_z, sha256_file, utcnow

log = logging.getLogger(__name__)


@dataclass
class QuarantineOutcome:
    stored_name: str
    stored_path: Path
    sha256: str
    size: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "stored_name": self.stored_name,
            "sha256": self.sha256,
            "size": self.size,
        }


class QuarantineManager:
    def __init__(self, config: QuarantineConfig):
        self.config = config
        self.root = Path(config.dir)
        self.files_dir = self.root / "files"

    # ------------------------------------------------------------------
    def prepare(self) -> None:
        ensure_dir(self.root, mode=0o700)
        ensure_dir(self.files_dir, mode=0o700)

    def usage_bytes(self) -> int:
        total = 0
        if not self.files_dir.is_dir():
            return 0
        for entry in self.files_dir.iterdir():
            try:
                total += entry.lstat().st_size
            except OSError:
                continue
        return total

    def _new_stored_name(self) -> str:
        return f"{utcnow().strftime('%Y%m%dT%H%M%S')}-{secrets.token_hex(8)}.quarantine"

    def _validate_source(self, source_path: str | os.PathLike[str]) -> Path:
        source = Path(source_path)
        if not source.is_absolute():
            raise ValidationError("quarantine source must be an absolute path")
        if ".." in source.parts:
            raise ValidationError("quarantine source must not contain '..'")
        try:
            info = source.lstat()
        except FileNotFoundError as exc:
            raise QuarantineError(f"file no longer exists: {source}") from exc
        except OSError as exc:
            raise QuarantineError(f"cannot stat {source}: {exc}") from exc
        if stat.S_ISLNK(info.st_mode):
            raise QuarantineError("refusing to quarantine a symbolic link")
        if not stat.S_ISREG(info.st_mode):
            raise QuarantineError("refusing to quarantine a non-regular file (device, FIFO or socket)")
        if info.st_size > self.config.max_file_bytes:
            raise QuarantineError(
                f"file is larger than the quarantine limit ({self.config.max_file_bytes} bytes); "
                "isolate it manually"
            )
        if self.usage_bytes() + info.st_size > self.config.max_bytes:
            raise QuarantineError(
                "quarantine storage limit reached; delete old items or raise quarantine.max_bytes"
            )
        return source

    # ------------------------------------------------------------------
    def quarantine_file(
        self,
        source_path: str | os.PathLike[str],
        *,
        detection: str | None,
        engine: str,
    ) -> QuarantineOutcome:
        self.prepare()
        source = self._validate_source(source_path)
        try:
            digest_before = sha256_file(source)
            size = source.lstat().st_size
        except (OSError, ValueError) as exc:
            raise QuarantineError(f"cannot read {source}: {exc}") from exc

        stored_name = self._new_stored_name()
        stored_path = self.files_dir / stored_name
        mode = self.config.mode
        try:
            if mode == "copy":
                shutil.copy2(source, stored_path)
                # Verify the copy before removing nothing: copy mode keeps the original.
                if sha256_file(stored_path) != digest_before:
                    stored_path.unlink(missing_ok=True)
                    raise QuarantineError("copy verification failed; original left untouched")
            else:
                # Rename when both paths live on the same filesystem (atomic and
                # cheap); otherwise copy, verify, then unlink the original.
                same_fs = source.stat().st_dev == self.files_dir.stat().st_dev
                if same_fs:
                    os.replace(source, stored_path)
                else:
                    shutil.copy2(source, stored_path)
                    if sha256_file(stored_path) != digest_before:
                        stored_path.unlink(missing_ok=True)
                        raise QuarantineError("copy verification failed; original left untouched")
                    os.unlink(source)
        except QuarantineError:
            raise
        except OSError as exc:
            raise QuarantineError(f"could not move file into quarantine: {exc}") from exc

        try:
            os.chmod(stored_path, 0o600)
        except OSError:
            pass

        digest_after = sha256_file(stored_path)
        if digest_after != digest_before:
            # Someone/something changed the file mid-move. Keep the copy but
            # report the mismatch so it is not mistaken for a byte-identical copy.
            raise QuarantineError(
                "SHA-256 changed while quarantining; the stored copy may not match the original"
            )
        return QuarantineOutcome(stored_name=stored_name, stored_path=stored_path, sha256=digest_before, size=size)

    # ------------------------------------------------------------------
    def stored_path(self, stored_name: str) -> Path:
        if not stored_name or "/" in stored_name or ".." in stored_name:
            raise ValidationError("invalid stored quarantine name")
        path = self.files_dir / stored_name
        if path.parent.resolve() != self.files_dir.resolve():
            raise ValidationError("invalid stored quarantine name")
        return path

    def restore(self, stored_name: str, destination: str | os.PathLike[str]) -> Path:
        source = self.stored_path(stored_name)
        if not source.is_file():
            raise QuarantineError("quarantined file is missing from storage")
        target = Path(destination)
        if not target.is_absolute():
            raise ValidationError("restore destination must be an absolute path")
        if target.exists():
            raise QuarantineError("a file already exists at the restore destination")
        ensure_dir(target.parent, mode=0o700)
        try:
            shutil.copy2(source, target)
            os.chmod(target, 0o600)
            os.unlink(source)
        except OSError as exc:
            raise QuarantineError(f"could not restore file: {exc}") from exc
        return target

    def delete(self, stored_name: str) -> None:
        source = self.stored_path(stored_name)
        try:
            if source.exists():
                # Overwrite the first block before unlinking: makes casual
                # recovery harder. This is not a secure erase on SSDs or CoW
                # filesystems, and the documentation says so.
                try:
                    with open(source, "r+b") as handle:
                        length = min(4096, handle.seek(0, os.SEEK_END) or 0)
                        handle.seek(0)
                        handle.write(b"\x00" * length)
                        handle.flush()
                        os.fsync(handle.fileno())
                except OSError:
                    pass
                os.unlink(source)
        except OSError as exc:
            raise QuarantineError(f"could not delete quarantined file: {exc}") from exc

    def verify(self, stored_name: str, expected_sha256: str) -> bool:
        try:
            path = self.stored_path(stored_name)
            return path.is_file() and sha256_file(path) == expected_sha256
        except (QuarantineError, ValidationError, OSError, ValueError):
            return False

    def timestamp(self) -> str:
        return isoformat_z(utcnow())

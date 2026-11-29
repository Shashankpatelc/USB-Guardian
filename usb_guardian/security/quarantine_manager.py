"""Quarantine isolation manager for infected or suspicious USB files."""

from __future__ import annotations

import json
import os
import shutil
import stat
import uuid
from pathlib import Path

from usb_guardian.database.models import QuarantinedFileRecord
from usb_guardian.database.repository import Repository
from usb_guardian.security.security_logger import SecurityLogger
from usb_guardian.utils.helpers import compute_sha256, sanitize_filename, utc_now_iso


class QuarantineManager:
    """Isolates malicious/suspicious USB files with non-executable permissions."""

    def __init__(
        self,
        quarantine_dir: str | Path,
        repository: Repository,
        security_logger: SecurityLogger | None = None,
    ):
        self.quarantine_dir = Path(quarantine_dir)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.repository = repository
        self.security_logger = security_logger

    def quarantine_file(
        self,
        file_path: str | Path,
        fingerprint: str,
        threat_name: str,
        scan_id: int | None = None,
    ) -> QuarantinedFileRecord:
        source = Path(file_path)
        if not source.exists() or source.is_symlink() or not source.is_file():
            raise FileNotFoundError(f"Cannot quarantine missing or non-regular file: {source}")

        sha256 = compute_sha256(source)
        file_size = source.stat().st_size
        safe_name = sanitize_filename(source.name)
        unique_id = uuid.uuid4().hex[:12]

        isolated_path = self.quarantine_dir / f"{unique_id}_{safe_name}.quarantine"
        manifest_path = self.quarantine_dir / f"{unique_id}_{safe_name}.manifest.json"

        shutil.move(str(source), str(isolated_path))
        try:
            os.chmod(isolated_path, stat.S_IREAD)
        except OSError:
            pass

        manifest = {
            "original_path": str(source),
            "quarantine_path": str(isolated_path),
            "fingerprint": fingerprint,
            "threat_name": threat_name,
            "sha256": sha256,
            "file_size": file_size,
            "quarantined_at": utc_now_iso(),
        }
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

        record = self.repository.add_quarantined_file(
            QuarantinedFileRecord(
                fingerprint=fingerprint,
                scan_id=scan_id,
                original_path=str(source),
                quarantine_path=str(isolated_path),
                sha256=sha256,
                threat_name=threat_name,
                file_size=file_size,
                status="quarantined",
            )
        )
        if self.security_logger:
            self.security_logger.log_event(
                category="quarantine",
                event="file_quarantined",
                severity="high",
                fingerprint=fingerprint,
                details=manifest,
            )
        return record

    @staticmethod
    def _manifest_path_for(qpath: Path) -> Path:
        raw = str(qpath)
        if raw.endswith(".quarantine"):
            return Path(raw[: -len(".quarantine")] + ".manifest.json")
        return qpath.with_suffix(".manifest.json")

    def restore_file(
        self,
        record_id: int,
        destination_path: str | Path | None = None,
        actor: str = "admin",
    ) -> QuarantinedFileRecord:
        record = self.repository.get_quarantined_file(record_id)
        if not record:
            raise LookupError(f"Quarantine record #{record_id} not found.")
        if record.status != "quarantined":
            raise ValueError(f"Quarantine record #{record_id} is already '{record.status}'.")

        qpath = Path(record.quarantine_path)
        if not qpath.exists():
            raise FileNotFoundError(f"Quarantined payload missing on disk: {qpath}")

        target = Path(destination_path) if destination_path else Path(record.original_path)
        target.parent.mkdir(parents=True, exist_ok=True)

        try:
            os.chmod(qpath, stat.S_IREAD | stat.S_IWRITE)
        except OSError:
            pass
        shutil.move(str(qpath), str(target))

        manifest_candidate = self._manifest_path_for(qpath)
        if manifest_candidate.exists():
            manifest_candidate.unlink(missing_ok=True)

        self.repository.update_quarantined_file_status(record_id, "restored")
        if self.security_logger:
            self.security_logger.log_admin_action(
                actor=actor,
                action="restore_quarantined_file",
                target_fingerprint=record.fingerprint,
                details=f"Restored quarantined file #{record_id} to {target}",
            )
        updated = self.repository.get_quarantined_file(record_id)
        assert updated is not None
        return updated

    def delete_permanently(self, record_id: int, actor: str = "admin") -> QuarantinedFileRecord:
        record = self.repository.get_quarantined_file(record_id)
        if not record:
            raise LookupError(f"Quarantine record #{record_id} not found.")

        qpath = Path(record.quarantine_path)
        if qpath.exists():
            try:
                os.chmod(qpath, stat.S_IREAD | stat.S_IWRITE)
            except OSError:
                pass
            qpath.unlink(missing_ok=True)

        manifest_candidate = self._manifest_path_for(qpath)
        if manifest_candidate.exists():
            manifest_candidate.unlink(missing_ok=True)

        self.repository.update_quarantined_file_status(record_id, "deleted")
        if self.security_logger:
            self.security_logger.log_admin_action(
                actor=actor,
                action="delete_quarantined_file",
                target_fingerprint=record.fingerprint,
                details=f"Permanently deleted quarantined file #{record_id} ({record.threat_name})",
            )
        updated = self.repository.get_quarantined_file(record_id)
        assert updated is not None
        return updated

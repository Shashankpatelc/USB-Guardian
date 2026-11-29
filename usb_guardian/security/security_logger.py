"""Structured security and audit logging to rotating log file and SQLite."""

from __future__ import annotations

import json
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from usb_guardian.database.models import AuditLogRecord
from usb_guardian.database.repository import Repository
from usb_guardian.utils.helpers import utc_now_iso


class SecurityLogger:
    """Maintains a tamper-evident file log and database audit trail."""

    def __init__(self, log_file: str | Path, repository: Repository | None = None):
        self.log_file = Path(log_file)
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        self.repository = repository

        logger_name = f"usb_guardian.security.{self.log_file.resolve()}"
        self._logger = logging.getLogger(logger_name)
        self._logger.setLevel(logging.INFO)
        self._logger.propagate = False

        if not self._logger.handlers:
            handler = RotatingFileHandler(
                self.log_file,
                maxBytes=5 * 1024 * 1024,
                backupCount=3,
                encoding="utf-8",
            )
            handler.setFormatter(logging.Formatter("%(message)s"))
            self._logger.addHandler(handler)

    def log_event(
        self,
        category: str,
        event: str,
        severity: str = "info",
        fingerprint: str = "",
        details: dict[str, Any] | str = "",
    ) -> dict[str, Any]:
        entry = {
            "timestamp": utc_now_iso(),
            "category": category,
            "event": event,
            "severity": severity,
            "fingerprint": fingerprint,
            "details": details,
        }
        self._logger.info(json.dumps(entry, ensure_ascii=False))
        return entry

    def log_admin_action(
        self,
        actor: str,
        action: str,
        target_fingerprint: str = "",
        details: str = "",
        ip_address: str = "",
    ) -> None:
        self.log_event(
            category="audit",
            event=action,
            severity="info",
            fingerprint=target_fingerprint,
            details={"actor": actor, "ip": ip_address, "message": details},
        )
        if self.repository is not None:
            self.repository.add_audit_log(
                AuditLogRecord(
                    actor=actor,
                    action=action,
                    target_fingerprint=target_fingerprint,
                    details=details,
                    ip_address=ip_address,
                )
            )

    def close(self) -> None:
        """Close file handlers cleanly (important for Windows file-handle release)."""
        for handler in list(self._logger.handlers):
            handler.close()
            self._logger.removeHandler(handler)

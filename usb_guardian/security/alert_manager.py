"""Security alert creation, deduplication, and lifecycle management."""

from __future__ import annotations

from usb_guardian.database.models import SecurityAlertRecord
from usb_guardian.database.repository import Repository
from usb_guardian.security.security_logger import SecurityLogger


class AlertManager:
    """Manages security alerts raised for unknown, blocked, suspicious, or infected USB drives."""

    def __init__(self, repository: Repository, security_logger: SecurityLogger | None = None):
        self.repository = repository
        self.security_logger = security_logger

    def raise_alert(
        self,
        alert_type: str,
        severity: str,
        title: str,
        description: str,
        fingerprint: str = "",
        deduplicate_open: bool = True,
    ) -> SecurityAlertRecord:
        if deduplicate_open and fingerprint:
            open_alerts = self.repository.list_alerts(status="open", limit=50)
            for existing in open_alerts:
                if (
                    existing.fingerprint == fingerprint
                    and existing.alert_type == alert_type
                ):
                    return existing

        record = self.repository.add_alert(
            SecurityAlertRecord(
                fingerprint=fingerprint,
                alert_type=alert_type,
                severity=severity,
                title=title,
                description=description,
                status="open",
            )
        )
        if self.security_logger:
            self.security_logger.log_event(
                category="alert",
                event=alert_type,
                severity=severity,
                fingerprint=fingerprint,
                details={"alert_id": record.id, "title": title, "description": description},
            )
        return record

    def acknowledge_alert(
        self, alert_id: int, actor: str = "admin"
    ) -> SecurityAlertRecord | None:
        updated = self.repository.update_alert_status(alert_id, "acknowledged", actor=actor)
        if updated and self.security_logger:
            self.security_logger.log_admin_action(
                actor=actor,
                action="acknowledge_alert",
                target_fingerprint=updated.fingerprint,
                details=f"Acknowledged alert #{alert_id} ({updated.title})",
            )
        return updated

    def resolve_alert(
        self, alert_id: int, actor: str = "admin"
    ) -> SecurityAlertRecord | None:
        updated = self.repository.update_alert_status(alert_id, "resolved", actor=actor)
        if updated and self.security_logger:
            self.security_logger.log_admin_action(
                actor=actor,
                action="resolve_alert",
                target_fingerprint=updated.fingerprint,
                details=f"Resolved alert #{alert_id} ({updated.title})",
            )
        return updated

    def list_alerts(
        self, status: str | None = None, severity: str | None = None, limit: int = 100
    ) -> list[SecurityAlertRecord]:
        return self.repository.list_alerts(status=status, severity=severity, limit=limit)

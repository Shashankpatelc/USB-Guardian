"""Malware scanning orchestration, auto-quarantine, and infected-device restriction."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from usb_guardian.core.policy_manager import PolicyManager
from usb_guardian.core.trust_manager import TrustManager
from usb_guardian.database.models import DeviceEventRecord, ScanResultRecord
from usb_guardian.database.repository import Repository
from usb_guardian.security.alert_manager import AlertManager
from usb_guardian.security.malware_scanner import MalwareScanner
from usb_guardian.security.quarantine_manager import QuarantineManager
from usb_guardian.security.security_logger import SecurityLogger
from usb_guardian.services.notification_service import NotificationService
from usb_guardian.utils.constants import (
    SCAN_INFECTED,
    SCAN_IN_PROGRESS,
    SCAN_SUSPICIOUS,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
)


class ScanningService:
    """Coordinates USB volume scanning, file quarantine, and post-infection restriction."""

    def __init__(
        self,
        repository: Repository,
        policy_manager: PolicyManager,
        trust_manager: TrustManager,
        scanner: MalwareScanner,
        quarantine_manager: QuarantineManager,
        alert_manager: AlertManager,
        notification_service: NotificationService,
        security_logger: SecurityLogger,
        platform_controller: Any | None = None,
    ):
        self.repository = repository
        self.policy_manager = policy_manager
        self.trust_manager = trust_manager
        self.scanner = scanner
        self.quarantine_manager = quarantine_manager
        self.alert_manager = alert_manager
        self.notification_service = notification_service
        self.security_logger = security_logger
        self.platform_controller = platform_controller

    def scan_device_storage(
        self,
        fingerprint: str,
        target_path: str | Path | None = None,
        actor: str = "system",
    ) -> dict[str, Any]:
        device = self.repository.get_device(fingerprint)
        if not device:
            raise LookupError(f"Device '{fingerprint}' not found.")

        scan_target = str(target_path or device.mount_point or "").strip()
        if not scan_target:
            raise ValueError(
                "No mounted path specified or detected for this USB device."
            )

        self.repository.update_device_scan_status(fingerprint, SCAN_IN_PROGRESS)
        outcome = self.scanner.scan_path(scan_target)

        scan_record = self.repository.add_scan_result(
            ScanResultRecord(
                fingerprint=fingerprint,
                target_path=outcome.target_path,
                scanner_engine=outcome.scanner_engine,
                status=outcome.status,
                files_scanned=outcome.files_scanned,
                infected_count=outcome.infected_count,
                suspicious_count=outcome.suspicious_count,
                threats=outcome.threats,
                duration_ms=outcome.duration_ms,
                started_at=outcome.started_at,
                completed_at=outcome.completed_at,
            )
        )
        self.repository.update_device_scan_status(fingerprint, outcome.status)

        quarantined_records = []
        if outcome.status in (SCAN_INFECTED, SCAN_SUSPICIOUS):
            if self.policy_manager.get_bool("auto_quarantine_detected_threats", True):
                for threat in outcome.threats:
                    fpath = threat.get("file_path")
                    if fpath and Path(fpath).exists():
                        try:
                            qrec = self.quarantine_manager.quarantine_file(
                                file_path=fpath,
                                fingerprint=fingerprint,
                                threat_name=threat.get("threat_name", "Suspicious.USB.Artifact"),
                                scan_id=scan_record.id,
                            )
                            quarantined_records.append(qrec.to_dict())
                        except OSError:
                            pass

            severity = SEVERITY_CRITICAL if outcome.status == SCAN_INFECTED else SEVERITY_HIGH
            threat_names = ", ".join(t.get("threat_name", "Threat") for t in outcome.threats[:4])
            self.alert_manager.raise_alert(
                alert_type="usb_malware_detected",
                severity=severity,
                title=f"Threats detected on USB device ({device.product or device.vendor_id})",
                description=(
                    f"Scan of '{outcome.target_path}' found {outcome.infected_count} infected and "
                    f"{outcome.suspicious_count} suspicious file(s): {threat_names}. "
                    f"Quarantined {len(quarantined_records)} file(s)."
                ),
                fingerprint=fingerprint,
                deduplicate_open=False,
            )

            # Separate hardware trust from file safety: restrict trusted device if infected!
            restricted_applied = False
            if self.policy_manager.get_bool("restrict_trusted_device_on_malware", True):
                self.trust_manager.restrict_trusted_device(
                    fingerprint=fingerprint,
                    reason=f"Restricted automatically due to detected threats: {threat_names}",
                )
                restricted_applied = True
                if self.platform_controller is not None:
                    enf = self.platform_controller.block_device(device)
                    self.repository.update_device_enforcement(
                        fingerprint, enf.mode, enf.enforced_at_os_level
                    )

            self.notification_service.notify(
                title="Malware / Suspicious Files Isolated",
                message=(
                    f"{len(quarantined_records)} file(s) quarantined on {device.product or fingerprint[:12]}; "
                    + ("device restricted." if restricted_applied else "review alert immediately.")
                ),
                severity=severity,
                fingerprint=fingerprint,
            )

        self.repository.add_device_event(
            DeviceEventRecord(
                fingerprint=fingerprint,
                event_type="malware_scan_completed",
                platform=device.platform,
                device_node=device.device_node,
                decision_action=outcome.status,
                latency_ms=outcome.duration_ms,
                details=(
                    f"Scanned {outcome.files_scanned} files via {outcome.scanner_engine}: "
                    f"status={outcome.status}, quarantined={len(quarantined_records)} (actor={actor})"
                ),
            )
        )

        return {
            "scan": scan_record.to_dict(),
            "quarantined": quarantined_records,
        }

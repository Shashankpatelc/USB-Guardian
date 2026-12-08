"""Scan orchestration: mount discovery, engine selection, quarantine, response.

Flow for an authorized storage device:

1. find a readable mount point **below the configured allow prefix** (never
   mount anything ourselves),
2. choose ClamAV if present, otherwise the built-in heuristics,
3. record the scan (started -> finished) with engine, counts and limitations,
4. for each finding, quarantine the file if it is a regular, bounded file,
5. if a threat is found, apply the configured response: restrict the device
   (revoke trust) and optionally add it to the blocklist — *separate* from the
   fact that the device was once trusted,
6. raise alerts with severity proportional to the finding.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from usbguardian.core.config import Config
from usbguardian.core.errors import ConflictError, NotFound, ScanError, ValidationError
from usbguardian.core.models import (
    AlertSeverity,
    EventType,
    QuarantinedFile,
    ScanEngine,
    ScanResult,
    ScanStatus,
    TrustState,
)
from usbguardian.core.util import isoformat_z, utcnow
from usbguardian.database.repositories import (
    AlertRepository,
    AuditRepository,
    DeviceRepository,
    EventRepository,
    QuarantineRepository,
    ScanRepository,
    TrustRepository,
)
from usbguardian.linux.mounts import (
    candidate_mounts,
    find_mount_for_device,
    is_safe_mount_point,
)
from usbguardian.security.quarantine import QuarantineManager
from usbguardian.security.scanner import BuiltinScanner, ClamAVScanner, choose_engine
from usbguardian.security.validation import validate_mount_point
from usbguardian.services.device_service import DeviceService

log = logging.getLogger(__name__)


@dataclass
class ScanReport:
    fingerprint: str
    status: ScanStatus
    engine: str
    files_scanned: int
    threats: int
    error: str | None
    quarantined: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    mount_point: str | None = None
    limitations: list[str] = field(default_factory=list)
    device_restricted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "status": self.status.value,
            "engine": self.engine,
            "files_scanned": self.files_scanned,
            "threats": self.threats,
            "error": self.error,
            "quarantined": self.quarantined,
            "findings": self.findings,
            "mount_point": self.mount_point,
            "limitations": self.limitations,
            "device_restricted": self.device_restricted,
        }


class ScanService:
    def __init__(
        self,
        config: Config,
        *,
        scans: ScanRepository,
        quarantine_repo: QuarantineRepository,
        quarantine_manager: QuarantineManager,
        devices: DeviceRepository,
        trust: TrustRepository,
        events: EventRepository,
        alerts: AlertRepository,
        audit: AuditRepository,
        device_service: DeviceService,
        engine_runner=None,
    ):
        self.config = config
        self.scans = scans
        self.quarantine_repo = quarantine_repo
        self.quarantine = quarantine_manager
        self.devices = devices
        self.trust = trust
        self.events = events
        self.alerts = alerts
        self.audit = audit
        self.device_service = device_service
        self.engine_runner = engine_runner
        self._lock = threading.Lock()
        self._running: set[str] = set()
        self._response_callback: Callable[[str, str], None] | None = None
        #: Live policy accessor, set by the app factory.
        self.policy_provider = lambda: self.config.policy

    def policy(self):
        return self.policy_provider()

    def set_response_callback(self, callback: Callable[[str, str], None]) -> None:
        """Called with (fingerprint, reason) to restrict a device after a threat."""

        self._response_callback = callback

    # ------------------------------------------------------------------
    def engines_available(self) -> dict[str, Any]:
        clam = ClamAVScanner(self.config.scanner, runner=self.engine_runner)
        available = clam.available()
        return {
            "clamav": available,
            "clamav_engine": clam.engine_name if available else None,
            "clamav_signature_age_days": clam.signature_age_days() if available else None,
            "builtin": True,
            "builtin_note": "Built-in heuristics are limited: they look for suspicious file types and layouts, not viruses.",
        }

    def _select_engine(self):
        primary, secondary = choose_engine(self.config.scanner, runner=self.engine_runner)
        return primary, secondary

    # ------------------------------------------------------------------
    def find_mount(self, fingerprint: str) -> str | None:
        stored = self.devices.get(fingerprint)
        if stored is None:
            raise NotFound("device not found")
        live = None
        for record in self.device_service.list_records():
            if record.fingerprint == fingerprint:
                live = record
                break
        block_device = (live.mount_point if live else None) or stored.get("block_device")
        if live and live.device.block_device:
            block_device = live.device.block_device
        if live and live.mount_point:
            return live.mount_point
        mount = find_mount_for_device(block_device)
        if mount and is_safe_mount_point(mount, self.config.scanner):
            return mount
        # Fall back to any mounted removable filesystem only when exactly one
        # exists, which is the common single-USB-stick case. Ambiguity is an error.
        candidates = candidate_mounts(self.config.scanner)
        if len(candidates) == 1:
            return candidates[0].mount_point
        return None

    def ensure_authorized(self, fingerprint: str, *, force: bool = False) -> str:
        """Scanning requires authorization: hardware trust and file safety are linked only here."""

        if force:
            stored = self.devices.get(fingerprint)
            if stored is None:
                raise NotFound("device not found")
            return fingerprint
        record = self.trust.get(fingerprint)
        if record is None or record.effective_state() not in (TrustState.TRUSTED, TrustState.TEMPORARY):
            raise ConflictError(
                "device is not authorized: scan only devices the policy currently allows, "
                "or use an explicit forced scan"
            )
        return fingerprint

    # ------------------------------------------------------------------
    def scan_device(self, fingerprint: str, *, actor: str, force: bool = False) -> ScanReport:
        self.ensure_authorized(fingerprint, force=force)
        if not self.config.scanner.enabled:
            raise ScanError("scanning is disabled in configuration (scanner.enabled = false)")
        with self._lock:
            if fingerprint in self._running:
                raise ConflictError("a scan is already running for this device")
            self._running.add(fingerprint)
        try:
            return self._scan(fingerprint, actor=actor)
        finally:
            with self._lock:
                self._running.discard(fingerprint)

    def _scan(self, fingerprint: str, *, actor: str) -> ScanReport:
        stored = self.devices.get(fingerprint) or {}
        device_name = stored.get("product") or fingerprint
        mount_point = self.find_mount(fingerprint)
        started = isoformat_z(utcnow())
        base = ScanResult(
            fingerprint=fingerprint,
            engine=ScanEngine.BUILTIN,
            status=ScanStatus.PENDING,
            started_at=started,
            triggered_by=actor,
        )
        self.events.add(
            EventType.SCAN_STARTED.value,
            f"Scan started for {device_name}.",
            fingerprint=fingerprint,
            device_name=device_name,
            actor=actor,
        )
        if not mount_point:
            base.status = ScanStatus.ERROR
            base.error = (
                "No readable mount found below the allowed prefix. Mount the device with your desktop "
                "environment first; USB Guardian never mounts untrusted media itself."
            )
            base.finished_at = isoformat_z(utcnow())
            self._persist(base)
            self.events.add(
                EventType.SCAN_ERROR.value,
                f"Scan could not start: {base.error}",
                severity="low",
                fingerprint=fingerprint,
                device_name=device_name,
                actor=actor,
            )
            return ScanReport(
                fingerprint=fingerprint,
                status=ScanStatus.ERROR,
                engine="none",
                files_scanned=0,
                threats=0,
                error=base.error,
                limitations=["Device was not scanned."],
            )

        checked = validate_mount_point(mount_point, allowed_prefix=self.config.scanner.mount_allow_prefix)
        if not checked.valid:
            raise ScanError("refusing to scan an unexpected mount point", details={"problems": checked.problems})

        primary, secondary = self._select_engine()
        findings: list[dict[str, Any]] = []
        files_scanned = 0
        threats = 0
        errors: list[str] = []
        limitations: list[str] = []
        status = ScanStatus.CLEAN

        scan_start = utcnow()
        for engine in [e for e in (primary, secondary) if e is not None]:
            engine_status, engine_files, engine_threats, engine_findings, engine_error = engine.scan(
                Path(mount_point), self.config.scanner
            )
            files_scanned += engine_files
            threats += engine_threats
            findings.extend(engine_findings)
            if engine_error:
                errors.append(f"{engine.label}: {engine_error}")
            if engine_status in (ScanStatus.ERROR, ScanStatus.UNAVAILABLE):
                if status == ScanStatus.CLEAN:
                    status = engine_status
                if engine_status == ScanStatus.UNAVAILABLE:
                    limitations.append(f"{engine.label} is not installed; its checks did not run.")
                else:
                    limitations.append(f"{engine.label} failed, so this device is NOT confirmed clean.")
            elif engine_status == ScanStatus.THREATS_FOUND:
                status = ScanStatus.THREATS_FOUND
            if isinstance(engine, BuiltinScanner):
                limitations.append(
                    "Built-in heuristics flag suspicious file types and layouts. They cannot detect most malware."
                )

        if isinstance(primary, ClamAVScanner) and primary.available():
            age = primary.signature_age_days()
            if age is not None and age > 7:
                limitations.append(f"ClamAV signature database is {age:.1f} days old; update it with freshclam.")

        quarantined = self._quarantine_findings(findings, fingerprint=fingerprint, actor=actor)
        restricted = False
        if threats and self.policy().revoke_trust_on_threat:
            restricted = self._restrict_device(fingerprint, actor=actor, threats=threats)

        duration = (utcnow() - scan_start).total_seconds()
        base.engine = ScanEngine.CLAMAV if isinstance(primary, ClamAVScanner) else ScanEngine.BUILTIN
        base.status = status
        base.files_scanned = files_scanned
        base.threats_found = threats
        base.mount_point = mount_point
        base.error = "; ".join(errors)[:500] if errors else None
        base.details = findings
        base.finished_at = isoformat_z(utcnow())
        base.duration_seconds = round(duration, 2)
        self._persist(base)

        severity = AlertSeverity.HIGH if threats >= 3 else AlertSeverity.MEDIUM if threats else AlertSeverity.INFO
        if threats:
            self.alerts.raise_alert(
                severity=severity,
                kind="malware_detected",
                title=f"Malware signatures found on {device_name}",
                message=(
                    f"{threats} file(s) were flagged and quarantined. The device's trust was "
                    f"{'revoked' if restricted else 'not changed'}."
                ),
                fingerprint=fingerprint,
                device_name=device_name,
                metadata={"threats": threats, "mount_point": mount_point, "findings": findings[:20]},
            )
        if errors:
            self.alerts.raise_alert(
                severity=AlertSeverity.LOW,
                kind="scan_failed",
                title=f"Scan incomplete on {device_name}",
                message="; ".join(errors)[:500],
                fingerprint=fingerprint,
                device_name=device_name,
                metadata={"mount_point": mount_point},
            )
        self.events.add(
            EventType.SCAN_FINISHED.value,
            f"Scan finished for {device_name}: {status.value}, {files_scanned} files, {threats} threats.",
            severity="high" if threats else "info",
            fingerprint=fingerprint,
            device_name=device_name,
            actor=actor,
            metadata={"mount_point": mount_point, "errors": errors, "duration_seconds": base.duration_seconds},
        )
        self.audit.record(
            actor=actor,
            action="scan",
            target=fingerprint,
            outcome="threats" if threats else "success" if not errors else "partial",
            detail={"status": status.value, "files": files_scanned, "threats": threats, "mount": mount_point},
        )
        limitations.extend(
            [
                "A clean result does not mean the device is safe. Scanners miss malware, and firmware-level "
                "attacks are outside the scope of file scanning.",
                "Only files readable by the unprivileged dashboard user were inspected.",
            ]
        )
        return ScanReport(
            fingerprint=fingerprint,
            status=status,
            engine=base.engine.value,
            files_scanned=files_scanned,
            threats=threats,
            error=base.error,
            quarantined=list(quarantined),
            findings=findings[:200],
            mount_point=mount_point,
            limitations=sorted(set(limitations)),
            device_restricted=restricted,
        )

    def _persist(self, result: ScanResult) -> int:
        return self.scans.add(result)

    def _quarantine_findings(
        self, findings: list[dict[str, Any]], *, fingerprint: str, actor: str
    ) -> list[dict[str, Any]]:
        quarantined: list[dict[str, Any]] = []
        for finding in findings:
            path = finding.get("path")
            if not path:
                continue
            try:
                outcome = self.quarantine.quarantine_file(
                    path,
                    detection=finding.get("detail"),
                    engine=str(finding.get("engine", "builtin")),
                )
            except Exception as exc:  # noqa: BLE001 - per-file isolation failure is reported, not fatal
                self.events.add(
                    EventType.SCAN_ERROR.value,
                    f"Could not quarantine {path}: {exc}",
                    severity="medium",
                    fingerprint=fingerprint,
                    actor=actor,
                )
                continue
            item = QuarantinedFile(
                fingerprint=fingerprint,
                original_path=path,
                stored_name=outcome.stored_name,
                sha256=outcome.sha256,
                size=outcome.size,
                detection=finding.get("detail"),
                engine=str(finding.get("engine", "builtin")),
                status="quarantined",
                quarantined_at=isoformat_z(utcnow()),
            )
            item_id = self.quarantine_repo.add(item)
            item.id = item_id
            quarantined.append(item.to_dict())
            self.events.add(
                EventType.FILE_QUARANTINED.value,
                f"Quarantined {path} ({finding.get('reason')}).",
                severity="high",
                fingerprint=fingerprint,
                actor=actor,
                metadata={"sha256": outcome.sha256, "detection": finding.get("detail")},
            )
        return quarantined

    def _restrict_device(self, fingerprint: str, *, actor: str, threats: int) -> bool:
        record = self.trust.get(fingerprint)
        if record is None:
            return False
        if self._response_callback is not None:
            try:
                self._response_callback(fingerprint, f"Malware detected ({threats} findings)")
                return True
            except Exception:  # noqa: BLE001
                log.exception("device restriction callback failed")
        return False

    # ------------------------------------------------------------------
    def restore_quarantine(self, item_id: int, *, actor: str, destination: str | None = None) -> dict[str, Any]:
        item = self.quarantine_repo.get(item_id)
        if item is None:
            raise NotFound("quarantined file not found")
        if item.status != "quarantined":
            raise ConflictError(f"file is already {item.status}")
        target = destination or item.original_path
        restored_to = self.quarantine.restore(item.stored_name, target)
        self.quarantine_repo.update_status(item_id, "restored", restored_to=str(restored_to))
        self.events.add(
            EventType.QUARANTINE_RESTORED.value,
            f"Quarantined file restored to {restored_to}.",
            severity="medium",
            fingerprint=item.fingerprint,
            actor=actor,
            metadata={"sha256": item.sha256},
        )
        self.audit.record(actor=actor, action="quarantine_restore", target=str(item_id),
                          detail={"restored_to": str(restored_to), "sha256": item.sha256})
        return {"id": item_id, "status": "restored", "restored_to": str(restored_to)}

    def delete_quarantine(self, item_id: int, *, actor: str, confirm: bool) -> dict[str, Any]:
        if not confirm:
            raise ValidationError("deletion requires explicit confirmation")
        item = self.quarantine_repo.get(item_id)
        if item is None:
            raise NotFound("quarantined file not found")
        if item.status == "deleted":
            raise ConflictError("file was already deleted")
        self.quarantine.delete(item.stored_name)
        self.quarantine_repo.update_status(item_id, "deleted", deleted_at=isoformat_z(utcnow()))
        self.events.add(
            EventType.QUARANTINE_DELETED.value,
            f"Quarantined file permanently deleted ({item.original_path}).",
            severity="medium",
            fingerprint=item.fingerprint,
            actor=actor,
            metadata={"sha256": item.sha256},
        )
        self.audit.record(actor=actor, action="quarantine_delete", target=str(item_id),
                          detail={"sha256": item.sha256, "original_path": item.original_path})
        return {"id": item_id, "status": "deleted"}

    def list_quarantine(self, *, status: str | None = None) -> list[dict[str, Any]]:
        items = []
        for item in self.quarantine_repo.list(status=status):
            payload = item.to_dict()
            payload["present_on_disk"] = self.quarantine.verify(item.stored_name, item.sha256) if item.status == "quarantined" else False
            items.append(payload)
        return items

    def summary(self) -> dict[str, Any]:
        engines = self.engines_available()
        return {
            "engines": engines,
            "scan_counts": self.scans.counts(),
            "quarantine_counts": self.quarantine_repo.counts(),
            "quarantine_bytes": self.quarantine.usage_bytes(),
            "running": sorted(self._running),
            "recent": self.scans.list(limit=10),
            "limitations": [
                "Scans only inspect files that are already mounted and readable.",
                "A clean scan is not a guarantee of safety.",
                "Built-in heuristics are a fallback, not an antivirus engine.",
            ],
        }

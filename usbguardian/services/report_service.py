"""Report export (JSON, CSV, Markdown) and the audit trail.

Exports contain device metadata, policy decisions and alert summaries. They are
generated on demand from the current database state; nothing is uploaded.
Filenames are generated from a fixed prefix plus a timestamp — user input never
reaches a path.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import timedelta
from typing import Any, Iterable

from usbguardian.core.config import Config
from usbguardian.core.models import EventType
from usbguardian.core.util import human_bytes, isoformat_z, utcnow
from usbguardian.database.repositories import (
    AlertRepository,
    AuditRepository,
    DeviceRepository,
    EventRepository,
    QuarantineRepository,
    ScanRepository,
    TrustRepository,
)
from usbguardian.services.device_service import DeviceService


def _csv_rows(rows: Iterable[dict[str, Any]], columns: list[str]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=columns, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({key: _flatten(row.get(key)) for key in columns})
    return buffer.getvalue()


def _flatten(value: Any) -> Any:
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return ""
    return value


class ReportService:
    def __init__(
        self,
        config: Config,
        *,
        devices: DeviceRepository,
        trust: TrustRepository,
        events: EventRepository,
        alerts: AlertRepository,
        scans: ScanRepository,
        quarantine: QuarantineRepository,
        audit: AuditRepository,
        device_service: DeviceService,
        capabilities_provider,
    ):
        self.config = config
        self.devices = devices
        self.trust = trust
        self.events = events
        self.alerts = alerts
        self.scans = scans
        self.quarantine = quarantine
        self.audit = audit
        self.device_service = device_service
        self.capabilities_provider = capabilities_provider

    # ------------------------------------------------------------------
    def _device_rows(self) -> list[dict[str, Any]]:
        rows = []
        for record in self.device_service.list_records():
            payload = record.to_dict()
            decision = payload["decision"]
            rows.append(
                {
                    "fingerprint": payload["fingerprint"],
                    "display_name": payload["display_name"],
                    "vendor_id": payload["device"]["vendor_id"],
                    "product_id": payload["device"]["product_id"],
                    "serial": payload["device"]["serial"],
                    "serial_quality": payload["identity"]["serial_quality"],
                    "device_class": payload["device"]["device_class"],
                    "interface_classes": ",".join(payload["device"]["interface_classes"]),
                    "connected": payload["connected"],
                    "simulated": payload["simulated"],
                    "risk_score": payload["risk"]["score"],
                    "risk_level": payload["risk"]["level"],
                    "trust_state": payload["trust_state"],
                    "policy_action": decision["action"],
                    "policy_reason": decision["reason"],
                    "enforcement": payload["enforcement"]["level"],
                    "enforcement_active": payload["enforcement"]["active"],
                    "scan_status": (payload.get("scan") or {}).get("status", "not_scanned"),
                    "last_seen": payload["last_seen"],
                }
            )
        return rows

    def build(self, kind: str, *, actor: str) -> dict[str, Any]:
        """Return a structured report used by all three export formats."""

        now = utcnow()
        devices = self._device_rows()
        alert_counts = self.alerts.counts()
        open_alerts = [a.to_dict() for a in self.alerts.list(status=None, limit=200) if a.status.value != "resolved"]
        recent_events = self.events.list(limit=100)
        scans = self.scans.list(limit=50)
        quarantined = self.quarantine.list(limit=100)
        trust_counts = self.trust.counts()
        capabilities = self.capabilities_provider() if self.capabilities_provider else {}
        if hasattr(capabilities, "to_dict"):
            capabilities = capabilities.to_dict()
        summary = self.device_service.summary()
        if kind == "security":
            devices = [d for d in devices if d["policy_action"] == "deny" or d["risk_level"] in ("high", "critical")]
        elif kind == "devices":
            pass
        audit_rows = self.audit.list(limit=100)
        return {
            "generated_at": isoformat_z(now),
            "report_kind": kind,
            "generated_by": actor,
            "application": {
                "name": "USB Guardian",
                "version": "1.0.0",
                "host_role": "unprivileged dashboard",
            },
            "capabilities": capabilities,
            "summary": summary,
            "trust_counts": trust_counts,
            "alert_counts": alert_counts,
            "quarantine_bytes_human": human_bytes(self.quarantine.total_bytes()),
            "devices": devices,
            "alerts": open_alerts,
            "scans": scans,
            "quarantine": [q.to_dict() for q in quarantined],
            "events": recent_events,
            "audit": audit_rows,
            "limitations": [
                "Policy decisions marked 'none' are database-only; the operating system is not enforcing them.",
                "Simulated devices are test/demo data, never real hardware.",
                "A clean scan does not guarantee a device is malware-free.",
                "Device identifiers (VID/PID/serial) are not cryptographic proof of identity.",
            ],
        }

    # ------------------------------------------------------------------
    def to_json(self, report: dict[str, Any]) -> str:
        return json.dumps(report, indent=2, sort_keys=True, default=str)

    def to_markdown(self, report: dict[str, Any]) -> str:
        lines: list[str] = []
        lines.append(f"# USB Guardian report — {report['report_kind']}")
        lines.append("")
        lines.append(f"- Generated: {report['generated_at']}")
        lines.append(f"- Generated by: {report['generated_by']}")
        lines.append(f"- Version: {report['application']['version']}")
        lines.append("")
        caps = report.get("capabilities") or {}
        usbguard = caps.get("usbguard") or {}
        sysfs = caps.get("sysfs") or {}
        active = (report.get("summary") or {}).get("enforcement", {})
        active_level = active.get("level", "unknown")
        lines.append("## Enforcement and tooling")
        lines.append("")
        if active_level in ("usbguard", "sysfs"):
            lines.append(f"- Active enforcement: **{active_level}** — kernel-level changes are applied.")
        else:
            lines.append(
                "- Active enforcement: **none** — decisions are recorded in the database only; "
                "the operating system is not enforcing them."
            )
        lines.append(f"- USBGuard capability: {'available' if usbguard.get('available') else 'unavailable'} — {usbguard.get('reason', '')}")
        lines.append(f"- sysfs helper capability: {'available' if sysfs.get('available') else 'unavailable'}")
        lines.append(f"- ClamAV: {'installed' if caps.get('clamav') else 'not installed (built-in heuristics only)'}")
        lines.append("")
        summary = report["summary"]
        lines.append("## Summary")
        lines.append("")
        lines.append(f"- Devices connected now: {summary['connected_total']}")
        lines.append(f"- Known devices: {summary['known_total']}")
        lines.append(f"- Denied by policy: {summary['denied']}")
        trust_counts = report.get("trust_counts") or {}
        lines.append(
            "- Trust records (all known devices): "
            f"{trust_counts.get('trusted', 0)} trusted, {trust_counts.get('temporary', 0)} temporary, "
            f"{trust_counts.get('blocked', 0)} blocked"
        )
        lines.append(
            f"- Among currently connected devices: {summary['trusted']} trusted, "
            f"{summary['temporary']} temporary, {summary['blocked']} blocked"
        )
        lines.append(f"- Open alerts: {report['alert_counts'].get('open', 0)}")
        lines.append(f"- Quarantined data: {report['quarantine_bytes_human']}")
        lines.append("")
        lines.append("## Devices")
        lines.append("")
        lines.append("| Device | VID:PID | Serial | Trust | Policy | Risk | Enforcement | Scan |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for device in report["devices"]:
            lines.append(
                "| {name} | {vid}:{pid} | {serial} | {trust} | {policy} | {risk} | {enf} | {scan} |".format(
                    name=_md(str(device["display_name"])),
                    vid=device["vendor_id"],
                    pid=device["product_id"],
                    serial=_md(str(device["serial"] or "—")),
                    trust=device["trust_state"],
                    policy=device["policy_action"],
                    risk=f"{device['risk_level']} ({device['risk_score']})",
                    enf=device["enforcement"] + ("*" if device["enforcement_active"] else ""),
                    scan=device["scan_status"],
                )
            )
        if any(d["enforcement"] == "none" for d in report["devices"]):
            lines.append("")
            lines.append("`none` = recorded in the database only; the OS is not enforcing this decision.")
        lines.append("")
        lines.append("## Open alerts")
        lines.append("")
        if not report["alerts"]:
            lines.append("No open alerts.")
        for alert in report["alerts"][:50]:
            lines.append(f"- **{alert['severity'].upper()}** {alert['title']} — {alert['message']} ({alert['created_at']})")
        lines.append("")
        lines.append("## Limitations")
        lines.append("")
        for item in report["limitations"]:
            lines.append(f"- {item}")
        lines.append("")
        lines.append("## Recent audit trail")
        lines.append("")
        lines.append("| When | Actor | Action | Target | Outcome |")
        lines.append("| --- | --- | --- | --- | --- |")
        for row in report["audit"][:40]:
            lines.append(f"| {row['ts']} | {_md(row['actor'])} | {row['action']} | {_md(str(row['target'] or ''))} | {row['outcome']} |")
        lines.append("")
        return "\n".join(lines)

    def to_csv(self, report: dict[str, Any]) -> str:
        columns = [
            "fingerprint",
            "display_name",
            "vendor_id",
            "product_id",
            "serial",
            "serial_quality",
            "device_class",
            "interface_classes",
            "connected",
            "simulated",
            "risk_score",
            "risk_level",
            "trust_state",
            "policy_action",
            "policy_reason",
            "enforcement",
            "enforcement_active",
            "scan_status",
            "last_seen",
        ]
        header = (
            f"# USB Guardian report kind={report['report_kind']} generated={report['generated_at']} "
            f"by={report['generated_by']}\n"
        )
        return header + _csv_rows(report["devices"], columns)

    def audit_csv(self, *, actor: str) -> str:
        rows = self.audit.list(limit=10000)
        columns = ["id", "ts", "actor", "action", "target", "outcome", "source_ip", "detail"]
        return _csv_rows(rows, columns)

    def record_export(self, *, actor: str, kind: str, fmt: str) -> None:
        self.audit.record(actor=actor, action="report_export", target=f"{kind}.{fmt}")
        self.events.add(
            EventType.REPORT_EXPORTED.value,
            f"{kind} report exported as {fmt}.",
            actor=actor,
            metadata={"format": fmt},
        )

    def dashboard_series(self) -> dict[str, Any]:
        alerts_by_severity = self.alerts.severity_counts()
        activity = self.events.activity_series(days=7)
        event_counts = self.events.count_by_type(since=utcnow() - timedelta(days=7))
        return {
            "alerts_by_severity": alerts_by_severity,
            "activity": activity,
            "event_counts": event_counts,
        }


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")

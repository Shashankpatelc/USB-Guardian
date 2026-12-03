"""Security reporting, analytics, and academic evaluation metrics generator."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any

from usb_guardian.core.trust_manager import TrustManager
from usb_guardian.database.repository import Repository
from usb_guardian.utils.helpers import sanitize_filename, utc_now, utc_now_iso


class ReportingService:
    """Generates JSON, CSV, and Markdown security & evaluation reports."""

    def __init__(
        self,
        repository: Repository,
        trust_manager: TrustManager,
        reports_dir: str | Path,
        security_engine: Any | None = None,
    ):
        self.repository = repository
        self.trust_manager = trust_manager
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.security_engine = security_engine

    def _resolve_device_trust_state(self, dev: Any) -> str:
        if self.security_engine is not None:
            return str(self.security_engine.evaluate_device(dev).trust_state)
        return str(self.trust_manager.evaluate_trust(dev.fingerprint).state)

    def build_analytics_snapshot(self) -> dict[str, Any]:
        devices = self.repository.list_devices()
        trusted = self.repository.list_trusted_devices(active_only=True)
        blocked = self.repository.list_blocked_devices(active_only=True)
        alerts = self.repository.list_alerts(limit=500)
        scans = self.repository.list_scan_results(limit=500)
        events = self.repository.list_device_events(limit=500)
        quarantined = self.repository.list_quarantined_files()
        policies = self.repository.list_policies()
        audits = self.repository.list_audit_logs(limit=100)

        trust_counts = {
            "trusted": 0,
            "temporarily_authorized": 0,
            "restricted": 0,
            "blocked": 0,
            "suspicious": 0,
            "unknown": 0,
        }
        risk_counts = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        platform_counts = {"linux": 0, "windows": 0}
        os_enforced_count = 0

        for dev in devices:
            t_state = self._resolve_device_trust_state(dev)
            trust_counts[t_state] = trust_counts.get(t_state, 0) + 1
            risk_counts[dev.risk_level] = risk_counts.get(dev.risk_level, 0) + 1
            platform_counts[dev.platform] = platform_counts.get(dev.platform, 0) + 1
            if dev.enforced_at_os_level:
                os_enforced_count += 1

        latencies = [e.latency_ms for e in events if e.latency_ms > 0]
        avg_latency_ms = round(sum(latencies) / len(latencies), 2) if latencies else 0.0

        alert_severities = {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}
        open_alerts = 0
        for al in alerts:
            alert_severities[al.severity] = alert_severities.get(al.severity, 0) + 1
            if al.status == "open":
                open_alerts += 1

        return {
            "generated_at": utc_now_iso(),
            "summary": {
                "total_devices": len(devices),
                "connected_devices": sum(1 for d in devices if d.connection_state == "connected"),
                "hardware_devices": sum(1 for d in devices if d.source == "hardware"),
                "simulated_devices": sum(1 for d in devices if d.source == "simulated"),
                "trusted_permanent": sum(
                    1 for t in trusted if t.authorization_type == "permanent"
                ),
                "trusted_temporary": sum(
                    1 for t in trusted if t.authorization_type == "temporary"
                ),
                "restricted_devices": sum(
                    1 for t in trusted if t.authorization_type == "restricted"
                ),
                "explicitly_blocked": len(blocked),
                "open_alerts": open_alerts,
                "total_alerts": len(alerts),
                "total_scans": len(scans),
                "infected_scans": sum(1 for s in scans if s.status == "infected"),
                "active_quarantined_files": sum(
                    1 for q in quarantined if q.status == "quarantined"
                ),
                "os_level_enforced_devices": os_enforced_count,
                "avg_decision_latency_ms": avg_latency_ms,
            },
            "distributions": {
                "trust_states": trust_counts,
                "risk_levels": risk_counts,
                "alert_severities": alert_severities,
                "platforms": platform_counts,
            },
            "policies": [p.to_dict() for p in policies],
            "recent_events": [e.to_dict() for e in events[:30]],
            "recent_scans": [s.to_dict() for s in scans[:20]],
            "recent_audits": [a.to_dict() for a in audits[:25]],
        }

    def generate_report_file(self, fmt: str = "json") -> dict[str, Any]:
        """Write a timestamped security report to ``reports/`` in json, csv, or md format."""
        snapshot = self.build_analytics_snapshot()
        stamp = utc_now().strftime("%Y%m%d_%H%M%S")
        normalized_fmt = fmt.strip().lower()

        if normalized_fmt == "json":
            filename = sanitize_filename(f"usb_guardian_report_{stamp}.json")
            out_path = self.reports_dir / filename
            out_path.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
        elif normalized_fmt == "csv":
            filename = sanitize_filename(f"usb_guardian_devices_{stamp}.csv")
            out_path = self.reports_dir / filename
            devices = self.repository.list_devices()
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                [
                    "fingerprint",
                    "vendor_id",
                    "product_id",
                    "manufacturer",
                    "product",
                    "serial",
                    "platform",
                    "source",
                    "trust_state",
                    "risk_level",
                    "risk_score",
                    "connection_state",
                    "enforcement_mode",
                    "enforced_at_os_level",
                    "scan_status",
                    "last_seen",
                ]
            )
            for dev in devices:
                trust_state = self._resolve_device_trust_state(dev)
                writer.writerow(
                    [
                        dev.fingerprint,
                        dev.vendor_id,
                        dev.product_id,
                        dev.manufacturer,
                        dev.product,
                        dev.serial,
                        dev.platform,
                        dev.source,
                        trust_state,
                        dev.risk_level,
                        dev.risk_score,
                        dev.connection_state,
                        dev.enforcement_mode,
                        dev.enforced_at_os_level,
                        dev.scan_status,
                        dev.last_seen,
                    ]
                )
            out_path.write_text(buf.getvalue(), encoding="utf-8")
        elif normalized_fmt in ("md", "markdown"):
            filename = sanitize_filename(f"usb_guardian_report_{stamp}.md")
            out_path = self.reports_dir / filename
            s = snapshot["summary"]
            lines = [
                "# USB Guardian Security & Evaluation Report",
                f"**Generated (UTC):** {snapshot['generated_at']}",
                "",
                "## 1. Executive Summary",
                f"- **Total Discovered Devices:** {s['total_devices']} ({s['connected_devices']} currently connected)",
                f"- **Hardware vs Simulated:** {s['hardware_devices']} hardware / {s['simulated_devices']} simulated testbench",
                f"- **Authorized (Permanent / Temporary):** {s['trusted_permanent']} / {s['trusted_temporary']}",
                f"- **Restricted (Infected Trusted Media):** {s['restricted_devices']}",
                f"- **Explicitly Blocked Devices:** {s['explicitly_blocked']}",
                f"- **Open Security Alerts:** {s['open_alerts']} (of {s['total_alerts']} total)",
                f"- **Malware Scans Executed:** {s['total_scans']} ({s['infected_scans']} infected)",
                f"- **Active Quarantined Files:** {s['active_quarantined_files']}",
                f"- **OS-Level Enforced Devices:** {s['os_level_enforced_devices']}",
                f"- **Mean Evaluation/Enforcement Latency:** {s['avg_decision_latency_ms']} ms",
                "",
                "## 2. Active Security Policies",
            ]
            for pol in snapshot["policies"]:
                lines.append(f"- `{pol['key']}` = `{pol['value']}` — {pol['description']}")
            out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        else:
            raise ValueError("Unsupported report format. Choose 'json', 'csv', or 'md'.")

        return {
            "filename": filename,
            "path": str(out_path),
            "format": normalized_fmt,
            "size_bytes": out_path.stat().st_size,
            "generated_at": snapshot["generated_at"],
        }

    def list_generated_reports(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for path in sorted(self.reports_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            if path.name.startswith(".") or not path.is_file():
                continue
            items.append(
                {
                    "filename": path.name,
                    "size_bytes": path.stat().st_size,
                    "format": path.suffix.lstrip("."),
                }
            )
        return items

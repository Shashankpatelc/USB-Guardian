"""HTML page views and dashboard summary API endpoints."""

from __future__ import annotations

from typing import Any

from flask import Blueprint, current_app, jsonify, render_template

from usb_guardian.api import get_current_admin

dashboard_bp = Blueprint("dashboard", __name__)


def _common_view_context(active_page: str) -> dict[str, Any]:
    services = current_app.extensions["usb_guardian"]
    runtime = services["usb_service"].get_runtime_status()
    analytics = services["reporting_service"].build_analytics_snapshot()
    return {
        "active_page": active_page,
        "admin_user": get_current_admin(),
        "simulation_enabled": bool(current_app.config.get("ENABLE_SIMULATION_TESTBENCH", True)),
        "dev_hint_user": (
            current_app.config.get("ADMIN_USERNAME") if current_app.config.get("DEBUG") else None
        ),
        "runtime": runtime,
        "summary": analytics["summary"],
    }


@dashboard_bp.get("/")
def dashboard_page() -> str:
    ctx = _common_view_context("dashboard")
    services = current_app.extensions["usb_guardian"]
    ctx["devices"] = services["usb_service"].list_enriched_devices()[:8]
    ctx["alerts"] = [a.to_dict() for a in services["alert_manager"].list_alerts(limit=8)]
    ctx["events"] = [e.to_dict() for e in services["repository"].list_device_events(limit=10)]
    return render_template("dashboard.html", **ctx)


@dashboard_bp.get("/devices")
def devices_page() -> str:
    ctx = _common_view_context("devices")
    services = current_app.extensions["usb_guardian"]
    ctx["devices"] = services["usb_service"].list_enriched_devices()
    return render_template("devices.html", **ctx)


@dashboard_bp.get("/trusted-devices")
def trusted_devices_page() -> str:
    ctx = _common_view_context("trusted_devices")
    services = current_app.extensions["usb_guardian"]
    trusted = services["repository"].list_trusted_devices(active_only=True)
    enriched = []
    for rec in trusted:
        dev = services["repository"].get_device(rec.fingerprint)
        item = rec.to_dict()
        item["device"] = services["usb_service"].serialize_device_with_trust(dev) if dev else None
        enriched.append(item)
    ctx["trusted_devices"] = enriched
    return render_template("trusted_devices.html", **ctx)


@dashboard_bp.get("/blocked-devices")
def blocked_devices_page() -> str:
    ctx = _common_view_context("blocked_devices")
    services = current_app.extensions["usb_guardian"]
    blocked = services["repository"].list_blocked_devices(active_only=True)
    enriched = []
    for rec in blocked:
        dev = services["repository"].get_device(rec.fingerprint)
        item = rec.to_dict()
        item["device"] = services["usb_service"].serialize_device_with_trust(dev) if dev else None
        enriched.append(item)
    ctx["blocked_devices"] = enriched
    return render_template("blocked_devices.html", **ctx)


@dashboard_bp.get("/alerts")
def alerts_page() -> str:
    ctx = _common_view_context("alerts")
    services = current_app.extensions["usb_guardian"]
    ctx["alerts"] = [a.to_dict() for a in services["alert_manager"].list_alerts(limit=100)]
    return render_template("security_alerts.html", **ctx)


@dashboard_bp.get("/scans")
def scans_page() -> str:
    ctx = _common_view_context("scans")
    services = current_app.extensions["usb_guardian"]
    ctx["scans"] = [s.to_dict() for s in services["repository"].list_scan_results(limit=50)]
    ctx["quarantined"] = [
        q.to_dict() for q in services["repository"].list_quarantined_files()
    ]
    ctx["devices"] = services["usb_service"].list_enriched_devices()
    ctx["clamav_available"] = services["scanner"].is_clamav_available()
    return render_template("scan_results.html", **ctx)


@dashboard_bp.get("/policies")
def policies_page() -> str:
    ctx = _common_view_context("policies")
    services = current_app.extensions["usb_guardian"]
    ctx["policies"] = [p.to_dict() for p in services["policy_manager"].list_policies()]
    ctx["baseline_usbguard_rules"] = services["usbguard_manager"].generate_safe_baseline_rules()
    return render_template("policies.html", **ctx)


@dashboard_bp.get("/reports")
def reports_page() -> str:
    ctx = _common_view_context("reports")
    services = current_app.extensions["usb_guardian"]
    ctx["analytics"] = services["reporting_service"].build_analytics_snapshot()
    ctx["report_files"] = services["reporting_service"].list_generated_reports()
    return render_template("reports.html", **ctx)


@dashboard_bp.get("/api/dashboard/summary")
def api_dashboard_summary() -> Any:
    services = current_app.extensions["usb_guardian"]
    analytics = services["reporting_service"].build_analytics_snapshot()
    runtime = services["usb_service"].get_runtime_status()
    return jsonify(
        {
            "runtime": runtime,
            "summary": analytics["summary"],
            "distributions": analytics["distributions"],
            "recent_events": analytics["recent_events"][:12],
            "recent_alerts": [
                a.to_dict() for a in services["alert_manager"].list_alerts(limit=8)
            ],
            "devices": services["usb_service"].list_enriched_devices()[:12],
        }
    )


@dashboard_bp.get("/api/notifications")
def api_notifications() -> Any:
    services = current_app.extensions["usb_guardian"]
    return jsonify({"notifications": services["notification_service"].list_recent(25)})

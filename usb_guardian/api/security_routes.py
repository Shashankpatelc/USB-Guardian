"""REST API endpoints for alerts, malware scans, and quarantine management."""

from __future__ import annotations

from typing import Any

from flask import Blueprint, current_app, jsonify, request

from usb_guardian.api import admin_required, get_current_admin
from usb_guardian.utils.validators import is_valid_fingerprint

security_bp = Blueprint("security_api", __name__, url_prefix="/api/security")


@security_bp.get("/alerts")
def list_alerts() -> Any:
    status = request.args.get("status")
    severity = request.args.get("severity")
    services = current_app.extensions["usb_guardian"]
    alerts = services["alert_manager"].list_alerts(status=status, severity=severity, limit=100)
    return jsonify({"alerts": [a.to_dict() for a in alerts]})


@security_bp.post("/alerts/<int:alert_id>/acknowledge")
@admin_required
def acknowledge_alert(alert_id: int) -> Any:
    services = current_app.extensions["usb_guardian"]
    updated = services["alert_manager"].acknowledge_alert(
        alert_id, actor=get_current_admin() or "admin"
    )
    if not updated:
        return jsonify({"error": "Alert not found."}), 404
    return jsonify({"alert": updated.to_dict()})


@security_bp.post("/alerts/<int:alert_id>/resolve")
@admin_required
def resolve_alert(alert_id: int) -> Any:
    services = current_app.extensions["usb_guardian"]
    updated = services["alert_manager"].resolve_alert(
        alert_id, actor=get_current_admin() or "admin"
    )
    if not updated:
        return jsonify({"error": "Alert not found."}), 404
    return jsonify({"alert": updated.to_dict()})


@security_bp.get("/scans")
def list_scans() -> Any:
    fingerprint = request.args.get("fingerprint")
    services = current_app.extensions["usb_guardian"]
    scans = services["repository"].list_scan_results(fingerprint=fingerprint, limit=50)
    return jsonify({"scans": [s.to_dict() for s in scans]})


@security_bp.post("/scan")
@admin_required
def trigger_scan() -> Any:
    payload = request.get_json(silent=True) or {}
    fingerprint = str(payload.get("fingerprint") or "").strip()
    target_path = payload.get("target_path")

    if not is_valid_fingerprint(fingerprint):
        return jsonify({"error": "Valid SHA-256 device fingerprint is required."}), 400

    services = current_app.extensions["usb_guardian"]
    try:
        outcome = services["scanning_service"].scan_device_storage(
            fingerprint=fingerprint,
            target_path=target_path,
            actor=get_current_admin() or "admin",
        )
        return jsonify(outcome)
    except LookupError as exc:
        return jsonify({"error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@security_bp.get("/quarantine")
def list_quarantine() -> Any:
    status = request.args.get("status")
    services = current_app.extensions["usb_guardian"]
    records = services["repository"].list_quarantined_files(status=status)
    return jsonify({"quarantined": [r.to_dict() for r in records]})


@security_bp.post("/quarantine/<int:record_id>/restore")
@admin_required
def restore_quarantined(record_id: int) -> Any:
    payload = request.get_json(silent=True) or {}
    destination = payload.get("destination_path")
    services = current_app.extensions["usb_guardian"]
    try:
        updated = services["quarantine_manager"].restore_file(
            record_id=record_id,
            destination_path=destination,
            actor=get_current_admin() or "admin",
        )
        return jsonify({"quarantine_record": updated.to_dict()})
    except LookupError as exc:
        return jsonify({"error": str(exc)}), 404
    except (ValueError, FileNotFoundError) as exc:
        return jsonify({"error": str(exc)}), 400


@security_bp.post("/quarantine/<int:record_id>/delete")
@admin_required
def delete_quarantined(record_id: int) -> Any:
    services = current_app.extensions["usb_guardian"]
    try:
        updated = services["quarantine_manager"].delete_permanently(
            record_id=record_id,
            actor=get_current_admin() or "admin",
        )
        return jsonify({"quarantine_record": updated.to_dict()})
    except LookupError as exc:
        return jsonify({"error": str(exc)}), 404

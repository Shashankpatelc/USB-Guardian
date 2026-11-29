"""REST API endpoints for USB device listing, authorization, blocking, and testbench."""

from __future__ import annotations

from typing import Any

from flask import Blueprint, current_app, jsonify, request

from usb_guardian.api import admin_required, get_client_ip, get_current_admin
from usb_guardian.utils.validators import is_valid_fingerprint

device_bp = Blueprint("device_api", __name__, url_prefix="/api/devices")


@device_bp.get("")
def list_devices() -> Any:
    state = request.args.get("connection_state")
    services = current_app.extensions["usb_guardian"]
    return jsonify(
        {
            "devices": services["usb_service"].list_enriched_devices(connection_state=state),
            "runtime": services["usb_service"].get_runtime_status(),
        }
    )


@device_bp.post("/refresh")
def refresh_devices() -> Any:
    services = current_app.extensions["usb_guardian"]
    evaluated = services["usb_service"].refresh_hardware_devices()
    return jsonify(
        {
            "evaluated_hardware": evaluated,
            "devices": services["usb_service"].list_enriched_devices(),
        }
    )


@device_bp.post("/<fingerprint>/authorize")
@admin_required
def authorize_device(fingerprint: str) -> Any:
    if not is_valid_fingerprint(fingerprint):
        return jsonify({"error": "Invalid SHA-256 device fingerprint."}), 400

    payload = request.get_json(silent=True) or {}
    mode = str(payload.get("mode") or "permanent").strip().lower()
    label = str(payload.get("label") or "").strip()
    notes = str(payload.get("notes") or "").strip()
    duration_raw = payload.get("duration_minutes")

    services = current_app.extensions["usb_guardian"]
    try:
        duration_minutes = (
            int(duration_raw)
            if duration_raw is not None and str(duration_raw).strip() != ""
            else None
        )
        result = services["usb_service"].authorize_and_enforce(
            fingerprint=fingerprint,
            mode=mode,
            duration_minutes=duration_minutes,
            label=label,
            notes=notes,
            actor=get_current_admin() or "admin",
            ip_address=get_client_ip(),
        )
        return jsonify(result)
    except LookupError as exc:
        return jsonify({"error": str(exc)}), 404
    except (ValueError, TypeError) as exc:
        return jsonify({"error": str(exc)}), 400


@device_bp.post("/<fingerprint>/block")
@admin_required
def block_device(fingerprint: str) -> Any:
    if not is_valid_fingerprint(fingerprint):
        return jsonify({"error": "Invalid SHA-256 device fingerprint."}), 400

    payload = request.get_json(silent=True) or {}
    reason = str(payload.get("reason") or "Manually blocked by administrator").strip()
    severity = str(payload.get("severity") or "high").strip().lower()

    services = current_app.extensions["usb_guardian"]
    try:
        result = services["usb_service"].block_and_enforce(
            fingerprint=fingerprint,
            reason=reason,
            severity=severity,
            actor=get_current_admin() or "admin",
            ip_address=get_client_ip(),
        )
        return jsonify(result)
    except LookupError as exc:
        return jsonify({"error": str(exc)}), 404


@device_bp.post("/<fingerprint>/revoke")
@admin_required
def revoke_device(fingerprint: str) -> Any:
    if not is_valid_fingerprint(fingerprint):
        return jsonify({"error": "Invalid SHA-256 device fingerprint."}), 400

    services = current_app.extensions["usb_guardian"]
    result = services["usb_service"].revoke_and_enforce(
        fingerprint=fingerprint,
        actor=get_current_admin() or "admin",
        ip_address=get_client_ip(),
    )
    return jsonify(result)


@device_bp.post("/<fingerprint>/disconnect")
@admin_required
def disconnect_device(fingerprint: str) -> Any:
    if not is_valid_fingerprint(fingerprint):
        return jsonify({"error": "Invalid SHA-256 device fingerprint."}), 400

    services = current_app.extensions["usb_guardian"]
    updated = services["device_manager"].mark_disconnected(fingerprint)
    if not updated:
        return jsonify({"error": "Device not found."}), 404
    return jsonify({"device": services["usb_service"].serialize_device_with_trust(updated)})


@device_bp.post("/simulate")
@admin_required
def simulate_device() -> Any:
    if not current_app.config.get("ENABLE_SIMULATION_TESTBENCH", True):
        return jsonify({"error": "Simulation testbench is disabled in this environment."}), 403

    payload = request.get_json(silent=True) or {}
    scenario = str(payload.get("scenario") or "unknown_drive")
    services = current_app.extensions["usb_guardian"]
    try:
        result = services["usb_service"].simulate_device_scenario(scenario)
        services["security_logger"].log_admin_action(
            actor=get_current_admin() or "admin",
            action="simulate_usb_scenario",
            target_fingerprint=result["device"]["fingerprint"],
            details=f"Executed simulation testbench scenario '{scenario}'",
            ip_address=get_client_ip(),
        )
        return jsonify(result)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@device_bp.post("/recovery")
@admin_required
def emergency_recovery() -> Any:
    services = current_app.extensions["usb_guardian"]
    res = services["usb_service"].run_emergency_recovery(
        actor=get_current_admin() or "admin",
        ip_address=get_client_ip(),
    )
    return jsonify(res)

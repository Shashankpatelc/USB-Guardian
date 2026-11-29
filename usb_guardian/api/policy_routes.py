"""REST API endpoints for viewing and updating Zero-Trust security policies."""

from __future__ import annotations

from typing import Any

from flask import Blueprint, current_app, jsonify, request

from usb_guardian.api import admin_required, get_client_ip, get_current_admin

policy_bp = Blueprint("policy_api", __name__, url_prefix="/api/policies")


@policy_bp.get("")
def list_policies() -> Any:
    services = current_app.extensions["usb_guardian"]
    return jsonify({"policies": [p.to_dict() for p in services["policy_manager"].list_policies()]})


@policy_bp.put("/<key>")
@admin_required
def update_policy(key: str) -> Any:
    payload = request.get_json(silent=True) or {}
    if "value" not in payload:
        return jsonify({"error": "Missing 'value' field in request body."}), 400

    services = current_app.extensions["usb_guardian"]
    try:
        updated = services["policy_manager"].update_policy(
            key=key,
            value=payload["value"],
            actor=get_current_admin() or "admin",
            ip_address=get_client_ip(),
        )
        return jsonify({"policy": updated.to_dict()})
    except KeyError as exc:
        return jsonify({"error": str(exc)}), 404
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

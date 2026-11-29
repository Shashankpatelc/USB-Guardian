"""REST API endpoints for security analytics and downloadable reports."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from flask import Blueprint, current_app, jsonify, request, send_from_directory

from usb_guardian.api import admin_required, get_client_ip, get_current_admin
from usb_guardian.utils.helpers import sanitize_filename

report_bp = Blueprint("report_api", __name__, url_prefix="/api/reports")


@report_bp.get("")
def get_reports_overview() -> Any:
    services = current_app.extensions["usb_guardian"]
    return jsonify(
        {
            "analytics": services["reporting_service"].build_analytics_snapshot(),
            "files": services["reporting_service"].list_generated_reports(),
        }
    )


@report_bp.post("/generate")
@admin_required
def generate_report() -> Any:
    payload = request.get_json(silent=True) or {}
    fmt = str(payload.get("format") or "json").strip().lower()
    services = current_app.extensions["usb_guardian"]
    try:
        meta = services["reporting_service"].generate_report_file(fmt=fmt)
        services["security_logger"].log_admin_action(
            actor=get_current_admin() or "admin",
            action="generate_security_report",
            details=f"Generated {fmt.upper()} report '{meta['filename']}'",
            ip_address=get_client_ip(),
        )
        return jsonify({"report": meta})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@report_bp.get("/download/<filename>")
def download_report(filename: str) -> Any:
    safe_name = sanitize_filename(filename)
    reports_dir = Path(current_app.config["REPORTS_DIR"]).resolve()
    target = (reports_dir / safe_name).resolve()
    if not target.exists() or target.parent != reports_dir:
        return jsonify({"error": "Report file not found."}), 404
    return send_from_directory(str(reports_dir), safe_name, as_attachment=True)

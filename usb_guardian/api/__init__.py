"""API blueprint registration and administrator authentication helpers."""

from __future__ import annotations

import hmac
from functools import wraps
from typing import Any, Callable

from flask import Blueprint, Flask, current_app, jsonify, request, session

auth_bp = Blueprint("auth_api", __name__, url_prefix="/api/auth")


def get_current_admin() -> str | None:
    """Return authenticated administrator username from session, if signed in."""
    user = session.get("admin_user")
    return str(user) if user else None


def get_client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or ""


def admin_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Decorator enforcing authenticated administrator session on state-changing routes."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        actor = get_current_admin()
        if not actor:
            return (
                jsonify(
                    {
                        "error": "Administrator authentication required to perform this action.",
                        "authenticated": False,
                    }
                ),
                401,
            )
        return fn(*args, **kwargs)

    return wrapper


@auth_bp.get("/session")
def auth_session() -> Any:
    actor = get_current_admin()
    return jsonify({"authenticated": bool(actor), "admin_user": actor})


@auth_bp.post("/login")
def auth_login() -> Any:
    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username") or "").strip()
    password = str(payload.get("password") or "")

    expected_user = str(current_app.config["ADMIN_USERNAME"])
    expected_pass = str(current_app.config["ADMIN_PASSWORD"])

    user_ok = hmac.compare_digest(username.encode("utf-8"), expected_user.encode("utf-8"))
    pass_ok = hmac.compare_digest(password.encode("utf-8"), expected_pass.encode("utf-8"))

    services = current_app.extensions["usb_guardian"]
    ip_addr = get_client_ip()

    if not (user_ok and pass_ok):
        services["security_logger"].log_admin_action(
            actor=username or "anonymous",
            action="admin_login_failed",
            details="Invalid administrator credentials.",
            ip_address=ip_addr,
        )
        return jsonify({"error": "Invalid administrator username or password."}), 401

    session["admin_user"] = expected_user
    services["security_logger"].log_admin_action(
        actor=expected_user,
        action="admin_login_success",
        details="Administrator session established.",
        ip_address=ip_addr,
    )
    return jsonify({"authenticated": True, "admin_user": expected_user})


@auth_bp.post("/logout")
def auth_logout() -> Any:
    actor = get_current_admin() or "admin"
    services = current_app.extensions["usb_guardian"]
    session.pop("admin_user", None)
    services["security_logger"].log_admin_action(
        actor=actor,
        action="admin_logout",
        details="Administrator signed out.",
        ip_address=get_client_ip(),
    )
    return jsonify({"authenticated": False})


def register_blueprints(app: Flask) -> None:
    """Register all HTML and REST API blueprints on *app*."""
    from usb_guardian.api.dashboard_routes import dashboard_bp
    from usb_guardian.api.device_routes import device_bp
    from usb_guardian.api.policy_routes import policy_bp
    from usb_guardian.api.report_routes import report_bp
    from usb_guardian.api.security_routes import security_bp

    @app.get("/api/health")
    def api_health() -> Any:
        svc = current_app.extensions["usb_guardian"]["usb_service"]
        return jsonify({"status": "ok", "runtime": svc.get_runtime_status()})

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(device_bp)
    app.register_blueprint(security_bp)
    app.register_blueprint(policy_bp)
    app.register_blueprint(report_bp)

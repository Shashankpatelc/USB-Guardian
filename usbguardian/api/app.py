"""Flask application factory and the service container.

One object, :class:`AppState`, owns every service; blueprints receive it through
``current_app.extensions['usbguardian']``. Tests build an ``AppState`` with
injected fakes (detector, enforcement, ClamAV runner), which is why nothing here
constructs privileged or hardware objects at import time.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from flask import Flask, g, jsonify, render_template, request

from usbguardian import __app_name__, __version__
from usbguardian.api.security import (
    apply_security_headers,
    error_response,
    host_header_ok,
    load_session_admin,
)
from usbguardian.core.config import Config, generate_secret_key, load_config
from usbguardian.core.errors import UsbGuardianError
from usbguardian.core.models import EnforcementLevel
from usbguardian.database.db import Database
from usbguardian.database.repositories import (
    AdminRepository,
    AlertRepository,
    AuditRepository,
    DeviceRepository,
    EventRepository,
    QuarantineRepository,
    ScanRepository,
    SettingsRepository,
    TrustRepository,
)
from usbguardian.linux.enforcement import EnforcementManager
from usbguardian.linux.helper_client import HelperClient
from usbguardian.linux.sysfs import BlockDeviceResolver, SysfsResolver
from usbguardian.security.quarantine import QuarantineManager
from usbguardian.services.auth_service import AuthService
from usbguardian.services.device_service import DeviceService
from usbguardian.services.monitor import MonitorService
from usbguardian.services.policy_service import PolicyService
from usbguardian.services.report_service import ReportService
from usbguardian.services.scan_service import ScanService
from usbguardian.services.trust_service import TrustService

log = logging.getLogger(__name__)


@dataclass
class AppState:
    config: Config
    db: Database
    admins: AdminRepository
    devices: DeviceRepository
    trust_repo: TrustRepository
    events: EventRepository
    alerts: AlertRepository
    scans: ScanRepository
    quarantine_repo: QuarantineRepository
    settings: SettingsRepository
    audit: AuditRepository
    auth: AuthService
    device_service: DeviceService
    trust_service: TrustService
    scan_service: ScanService
    policy_service: PolicyService
    report_service: ReportService
    monitor: MonitorService
    enforcement: EnforcementManager
    quarantine: QuarantineManager
    resolver: SysfsResolver
    #: The backend object actually used for enforcement; tests replace it.
    enforcement_backend: Any = None

    def capabilities(self) -> dict[str, Any]:
        return self.enforcement.capabilities().to_dict()


def build_state(
    config: Config,
    *,
    detector=None,
    enforcement_runner=None,
    helper=None,
    resolver: SysfsResolver | None = None,
    engine_runner=None,
    database: Database | None = None,
) -> AppState:
    db = database or Database(config.paths.db_path)
    db.initialize()
    admins = AdminRepository(db)
    devices = DeviceRepository(db)
    trust_repo = TrustRepository(db)
    events = EventRepository(db)
    alerts = AlertRepository(db)
    scans = ScanRepository(db)
    quarantine_repo = QuarantineRepository(db)
    settings = SettingsRepository(db)
    audit = AuditRepository(db)

    auth = AuthService(
        admins,
        events,
        audit,
        max_failed_logins=config.session.max_failed_logins,
        lockout_seconds=config.session.lockout_seconds,
    )
    helper_client = helper or HelperClient(config.enforcement.helper_socket)
    enforcement = EnforcementManager(config.enforcement, helper=helper_client, runner=enforcement_runner)
    resolver = resolver or SysfsResolver()
    quarantine = QuarantineManager(config.quarantine)

    device_service = DeviceService(
        config,
        devices=devices,
        trust=trust_repo,
        events=events,
        alerts=alerts,
        scans=scans,
        resolver=resolver,
        blocks=BlockDeviceResolver(),
    )
    backend, explanation = enforcement.active_backend()
    level = backend.level if backend.level != EnforcementLevel.NONE else EnforcementLevel.NONE
    device_service.set_enforcement(level, explanation)
    # Give the pipeline the backend so a denial is actually applied to the OS
    # instead of only being recorded (see DeviceService._apply_denial).
    device_service.enforcement_backend = backend

    trust_service = TrustService(
        config,
        trust=trust_repo,
        devices=devices,
        events=events,
        alerts=alerts,
        audit=audit,
        enforcement=enforcement,
        resolver=resolver,
    )
    scan_service = ScanService(
        config,
        scans=scans,
        quarantine_repo=quarantine_repo,
        quarantine_manager=quarantine,
        devices=devices,
        trust=trust_repo,
        events=events,
        alerts=alerts,
        audit=audit,
        device_service=device_service,
        engine_runner=engine_runner,
    )
    scan_service.set_response_callback(_restrict_callback(config, trust_service))
    policy_service = PolicyService(config, settings=settings, events=events, audit=audit)
    # One source of truth for the effective policy: services ask the policy
    # service on every evaluation instead of holding a snapshot.
    device_service.policy_provider = policy_service.current_policy
    trust_service.policy_provider = policy_service.current_policy
    scan_service.policy_provider = policy_service.current_policy
    report_service = ReportService(
        config,
        devices=devices,
        trust=trust_repo,
        events=events,
        alerts=alerts,
        scans=scans,
        quarantine=quarantine_repo,
        audit=audit,
        device_service=device_service,
        capabilities_provider=enforcement.capabilities,
    )
    monitor = MonitorService(
        config=config,
        device_service=device_service,
        trust_service=trust_service,
        scan_service=scan_service,
        events=events,
        detector=detector,
    )
    state = AppState(
        config=config,
        db=db,
        admins=admins,
        devices=devices,
        trust_repo=trust_repo,
        events=events,
        alerts=alerts,
        scans=scans,
        quarantine_repo=quarantine_repo,
        settings=settings,
        audit=audit,
        auth=auth,
        device_service=device_service,
        trust_service=trust_service,
        scan_service=scan_service,
        policy_service=policy_service,
        report_service=report_service,
        monitor=monitor,
        enforcement=enforcement,
        quarantine=quarantine,
        resolver=resolver,
    )
    # Resolve the enforcement backend once and keep it on the state, so every
    # code path (request, background worker, CLI) reports the same backend.
    backend, _ = enforcement.active_backend()
    state.enforcement_backend = backend
    return state


def _restrict_callback(config: Config, trust_service: TrustService):
    def restrict(fingerprint: str, reason: str) -> None:
        trust_service.block_device(fingerprint, actor="policy-engine", reason=reason)

    return restrict


def create_app(
    config: Config | None = None,
    *,
    state: AppState | None = None,
    start_monitor: bool = False,
    **state_kwargs: Any,
) -> Flask:
    config = config or load_config()
    app = Flask(__name__, template_folder="../templates", static_folder="../static")
    _configure_app(app, config)
    app_state = state or build_state(config, **state_kwargs)
    app.extensions["usbguardian"] = app_state
    # Apply any persisted policy overrides to the config snapshot as well, so
    # code that reads Config directly (scan limits, quarantine) stays coherent.
    app_state.device_service.config = _config_with_policy(config, app_state.policy_service.current_policy())
    app_state.enforcement_backend = enforcement_backend(app_state)

    _register_template_filters(app)
    _register_error_handlers(app)
    _register_hooks(app, app_state)
    apply_security_headers(app)
    _register_blueprints(app)

    if start_monitor:
        app_state.monitor.start()
        # Make sure a process exit stops the detector thread.
        import atexit

        atexit.register(app_state.monitor.stop)
    return app


def enforcement_backend(state: AppState):
    """The backend object the trust service uses (overridable in tests)."""

    backend, _ = state.enforcement.active_backend()
    return backend


def _config_with_policy(config: Config, policy):
    from dataclasses import replace

    return replace(config, policy=policy)


def _configure_app(app: Flask, config: Config) -> None:
    app.config.update(
        SECRET_KEY=_secret_key(config),
        SESSION_COOKIE_NAME=config.session.cookie_name,
        SESSION_COOKIE_HTTPONLY=True,
        # A cross-site framed preview needs Lax: browsers refuse to send a
        # SameSite=Strict cookie from inside a third-party frame.
        SESSION_COOKIE_SAMESITE="Lax" if config.app.allow_embedding else "Strict",
        SESSION_COOKIE_SECURE=config.session.cookie_secure,
        PERMANENT_SESSION_LIFETIME=config.session.lifetime_minutes * 60,
        MAX_CONTENT_LENGTH=256 * 1024,
        JSON_SORT_KEYS=False,
        TRUSTED_HOSTS=None,
        USBG_CONFIG=config,
        TESTING=os.environ.get("USBG_TESTING") == "1",
        USBG_ALLOW_ANY_HOST=os.environ.get("USBG_ALLOW_ANY_HOST") == "1",
        USBG_ALLOW_EMBEDDING=config.app.allow_embedding,
    )
    app.json.sort_keys = False


def _secret_key(config: Config) -> str:
    env_key = os.environ.get("USBG_SECRET_KEY")
    if env_key and len(env_key) >= 32:
        return env_key
    path = Path(config.paths.secret_key_path)
    return generate_secret_key(path)


def _register_hooks(app: Flask, state: AppState) -> None:
    @app.before_request
    def _before() -> Any:
        if not host_header_ok():
            if request.path.startswith("/api/"):
                return jsonify({"error": {"code": "bad_host", "message": "unexpected Host header"}}), 400
            return "Unexpected Host header. Access the dashboard on localhost.", 400
        load_session_admin()
        g.csrf_token = None
        return None

    @app.context_processor
    def _inject() -> dict[str, Any]:
        from usbguardian.api.security import get_csrf_token

        return {
            "app_name": __app_name__,
            "app_version": __version__,
            "csrf_token": get_csrf_token() if g.get("admin") else "",
            "admin": g.get("admin"),
            "nav_active": request.endpoint,
            "capabilities": _safe_capabilities(state),
            "monitor_status": state.monitor.status(),
            "policy": state.policy_service.current(),
            "enforcement_level": state.device_service.enforcement_level.value,
            "enforcement_explanation": state.device_service.enforcement_explanation,
        }


def _register_template_filters(app: Flask) -> None:
    from usbguardian.core.fingerprint import short_fingerprint
    from usbguardian.core.util import human_bytes, human_duration

    app.jinja_env.filters["human_bytes"] = human_bytes
    app.jinja_env.filters["human_duration"] = human_duration
    app.jinja_env.filters["short_fp"] = short_fingerprint


def _safe_capabilities(state: AppState) -> dict[str, Any]:
    try:
        return state.capabilities()
    except Exception:  # noqa: BLE001 - capability probing must never break rendering
        log.exception("capability probe failed")
        return {}


def _register_error_handlers(app: Flask) -> None:
    @app.errorhandler(UsbGuardianError)
    def _app_error(exc: UsbGuardianError):
        if request.path.startswith("/api/"):
            return error_response(exc)
        # HTML pages get a friendly page rather than a JSON blob.
        return (
            render_template(
                "error.html",
                code=exc.http_status,
                error_code=exc.code,
                message=exc.message,
                details=exc.details,
            ),
            exc.http_status,
        )

    @app.errorhandler(404)
    def _not_found(_exc):
        if request.path.startswith("/api/"):
            return jsonify({"error": {"code": "not_found", "message": "endpoint not found"}}), 404
        return render_template("error.html", code=404, error_code="not_found", message="Page not found.", details={}), 404

    @app.errorhandler(413)
    def _too_large(_exc):
        return jsonify({"error": {"code": "payload_too_large", "message": "request body is too large"}}), 413

    @app.errorhandler(405)
    def _bad_method(_exc):
        return jsonify({"error": {"code": "method_not_allowed", "message": "method not allowed"}}), 405

    @app.errorhandler(500)
    def _server_error(exc):
        log.exception("internal error", exc_info=exc)
        if request.path.startswith("/api/"):
            return jsonify({"error": {"code": "internal_error", "message": "unexpected server error"}}), 500
        return (
            render_template("error.html", code=500, error_code="internal_error", message="An unexpected error occurred.", details={}),
            500,
        )


def _register_blueprints(app: Flask) -> None:
    from usbguardian.api import routes_api, routes_pages

    app.register_blueprint(routes_pages.bp)
    app.register_blueprint(routes_api.bp)


def get_state() -> AppState:
    from flask import current_app

    return current_app.extensions["usbguardian"]

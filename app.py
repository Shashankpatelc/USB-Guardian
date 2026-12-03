"""Flask application factory and standalone server entry point for USB Guardian."""

from __future__ import annotations

import atexit
from pathlib import Path
from typing import Any

from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

from config import Config, get_config
from usb_guardian.api import register_blueprints
from usb_guardian.core import (
    AuthorizationManager,
    DeviceIdentifier,
    DeviceManager,
    EventManager,
    FingerprintGenerator,
    PolicyManager,
    RiskAnalyzer,
    SecurityEngine,
    TrustManager,
)
from usb_guardian.database import DatabaseManager, Repository
from usb_guardian.platforms import get_platform_bundle
from usb_guardian.platforms.linux.usbguard_manager import USBGuardManager
from usb_guardian.security import (
    AlertManager,
    MalwareScanner,
    QuarantineManager,
    SecurityLogger,
    ThreatDetector,
)
from usb_guardian.services import (
    NotificationService,
    ReportingService,
    ScanningService,
    USBService,
)
from usb_guardian.utils.helpers import format_bytes


def create_app(config_object: type[Config] | dict[str, Any] | None = None) -> Flask:
    """Create and configure the USB Guardian Flask application."""
    app = Flask(
        __name__,
        template_folder=str(Path(__file__).resolve().parent / "templates"),
        static_folder=str(Path(__file__).resolve().parent / "static"),
    )

    if config_object is None:
        app.config.from_object(get_config())
    elif isinstance(config_object, dict):
        app.config.from_object(get_config("testing"))
        app.config.update(config_object)
    else:
        app.config.from_object(config_object)

    # Support reverse proxies (e.g., cloud preview or corporate nginx ingress)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)  # type: ignore[method-assign]

    for dir_key in ("DATA_DIR", "LOGS_DIR", "QUARANTINE_DIR", "REPORTS_DIR"):
        Path(app.config[dir_key]).mkdir(parents=True, exist_ok=True)

    db_manager = DatabaseManager(app.config["DATABASE_PATH"])
    repository = Repository(db_manager)
    security_logger = SecurityLogger(app.config["LOG_FILE_PATH"], repository=repository)

    identifier = DeviceIdentifier()
    fp_generator = FingerprintGenerator()
    risk_analyzer = RiskAnalyzer()
    policy_manager = PolicyManager(repository)
    trust_manager = TrustManager(repository, policy_manager)
    authorization_manager = AuthorizationManager(repository, trust_manager)
    device_manager = DeviceManager(
        repository=repository,
        identifier=identifier,
        fingerprint_generator=fp_generator,
        risk_analyzer=risk_analyzer,
    )
    event_manager = EventManager(repository=repository)
    security_engine = SecurityEngine(
        device_manager=device_manager,
        trust_manager=trust_manager,
        policy_manager=policy_manager,
    )

    platform_bundle = get_platform_bundle(
        privileged_helper_cmd=str(app.config.get("PRIVILEGED_HELPER_CMD") or "")
    )
    usbguard_manager = USBGuardManager()

    alert_manager = AlertManager(repository, security_logger=security_logger)
    notification_service = NotificationService(
        enable_desktop=not bool(app.config.get("TESTING"))
    )
    threat_detector = ThreatDetector()
    scanner = MalwareScanner(threat_detector=threat_detector)
    quarantine_manager = QuarantineManager(
        quarantine_dir=app.config["QUARANTINE_DIR"],
        repository=repository,
        security_logger=security_logger,
    )
    scanning_service = ScanningService(
        repository=repository,
        policy_manager=policy_manager,
        trust_manager=trust_manager,
        scanner=scanner,
        quarantine_manager=quarantine_manager,
        alert_manager=alert_manager,
        notification_service=notification_service,
        security_logger=security_logger,
        platform_controller=platform_bundle.controller,
    )
    reporting_service = ReportingService(
        repository=repository,
        trust_manager=trust_manager,
        reports_dir=app.config["REPORTS_DIR"],
        security_engine=security_engine,
    )
    usb_service = USBService(
        repository=repository,
        device_manager=device_manager,
        trust_manager=trust_manager,
        policy_manager=policy_manager,
        authorization_manager=authorization_manager,
        security_engine=security_engine,
        event_manager=event_manager,
        alert_manager=alert_manager,
        scanning_service=scanning_service,
        notification_service=notification_service,
        security_logger=security_logger,
        platform_bundle=platform_bundle,
        data_dir=app.config["DATA_DIR"],
    )

    app.extensions["usb_guardian"] = {
        "db_manager": db_manager,
        "repository": repository,
        "security_logger": security_logger,
        "policy_manager": policy_manager,
        "trust_manager": trust_manager,
        "authorization_manager": authorization_manager,
        "device_manager": device_manager,
        "security_engine": security_engine,
        "alert_manager": alert_manager,
        "notification_service": notification_service,
        "scanner": scanner,
        "quarantine_manager": quarantine_manager,
        "scanning_service": scanning_service,
        "reporting_service": reporting_service,
        "usb_service": usb_service,
        "usbguard_manager": usbguard_manager,
    }

    app.jinja_env.filters["human_bytes"] = format_bytes

    @app.after_request
    def apply_security_headers(response: Any) -> Any:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    register_blueprints(app)

    if app.config.get("ENABLE_BACKGROUND_MONITOR") and not app.config.get("TESTING"):
        usb_service.start_monitoring()
        atexit.register(usb_service.stop_monitoring)

    return app


if __name__ == "__main__":
    cfg = get_config()
    application = create_app(cfg)
    application.run(host=cfg.HOST, port=cfg.PORT, debug=cfg.DEBUG, use_reloader=False)

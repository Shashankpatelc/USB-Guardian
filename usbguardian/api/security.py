"""Session handling, CSRF protection and security headers.

Session model

* Server-side signed cookie (Flask ``itsdangerous``) holding only the admin
  name, a session id and timestamps — never a password or a hash.
* ``HttpOnly``, ``SameSite=Strict``, ``Secure`` when configured. Flask's default
  cookie name is replaced by a configurable one.
* Idle timeout and absolute lifetime enforced on every request.
* Session id is regenerated on login (prevents session fixation).

CSRF model

* Double-submit token: a random token is stored in the session and must be sent
  in the ``X-CSRF-Token`` header (fetch) or ``_csrf`` form field (plain form)
  for every non-GET/HEAD/OPTIONS request.
* Tokens are compared with :func:`hmac.compare_digest`.

Other protections in this module: strict security headers (no inline scripts
are used, so a strict CSP is possible), no caching of authenticated pages, and a
Host-header check to reduce DNS-rebinding risk for a localhost dashboard.
"""

from __future__ import annotations

import functools
import hmac
import secrets
from typing import Any, Callable, TypeVar

from flask import (
    Flask,
    Response,
    current_app,
    g,
    jsonify,
    redirect,
    request,
    session,
    url_for,
)

from usbguardian.core.errors import (
    AuthenticationRequired,
    PermissionDenied,
    RateLimited,
    ValidationError,
)
from usbguardian.core.util import isoformat_z, parse_iso8601, utcnow

CSRF_SESSION_KEY = "csrf_token"
CSRF_HEADER = "X-CSRF-Token"
CSRF_FORM_FIELD = "_csrf"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

F = TypeVar("F", bound=Callable[..., Any])


def generate_csrf_token() -> str:
    token = secrets.token_urlsafe(32)
    session[CSRF_SESSION_KEY] = token
    return token


def get_csrf_token() -> str:
    token = session.get(CSRF_SESSION_KEY)
    if not token:
        token = generate_csrf_token()
    return token


def _submitted_csrf_token() -> str | None:
    header = request.headers.get(CSRF_HEADER)
    if header:
        return header
    if request.form:
        return request.form.get(CSRF_FORM_FIELD)
    if request.is_json:
        payload = request.get_json(silent=True) or {}
        if isinstance(payload, dict):
            value = payload.get(CSRF_FORM_FIELD)
            return value if isinstance(value, str) else None
    return None


def validate_csrf() -> None:
    if request.method in SAFE_METHODS:
        return
    expected = session.get(CSRF_SESSION_KEY)
    submitted = _submitted_csrf_token()
    if not expected or not submitted or not hmac.compare_digest(str(expected), str(submitted)):
        raise PermissionDenied("CSRF token missing or invalid; reload the page and try again")


def login_required(view: F) -> F:
    @functools.wraps(view)
    def wrapper(*args: Any, **kwargs: Any):
        if not g.get("admin"):
            if request.path.startswith("/api/"):
                raise AuthenticationRequired("administrator sign-in required")
            return redirect(url_for("pages.login", next=request.path))
        return view(*args, **kwargs)

    return wrapper  # type: ignore[return-value]


def admin_api(view: F) -> F:
    """For every state-changing API endpoint: auth + CSRF + JSON body check."""

    @functools.wraps(view)
    def wrapper(*args: Any, **kwargs: Any):
        if not g.get("admin"):
            raise AuthenticationRequired("administrator sign-in required")
        validate_csrf()
        if request.method not in SAFE_METHODS and request.content_length:
            if not (request.is_json or request.form):
                raise ValidationError("request body must be JSON or form encoded")
        return view(*args, **kwargs)

    return wrapper  # type: ignore[return-value]


def load_session_admin() -> None:
    """Resolve the signed-in administrator and enforce session lifetimes."""

    g.admin = None
    g.session_started = None
    admin_name = session.get("admin")
    if not admin_name:
        return
    now = utcnow()
    started = parse_iso8601(session.get("started_at"))
    last = parse_iso8601(session.get("last_seen"))
    config = current_app.config["USBG_CONFIG"].session
    if started is None or last is None:
        session.clear()
        return
    if (now - started).total_seconds() > config.lifetime_minutes * 60:
        session.clear()
        return
    if (now - last).total_seconds() > config.idle_minutes * 60:
        session.clear()
        return
    session["last_seen"] = isoformat_z(now)
    g.admin = admin_name
    g.session_started = isoformat_z(started)
    session.permanent = True


def start_session(admin: str) -> None:
    session.clear()
    session["admin"] = admin
    now = isoformat_z(utcnow())
    session["started_at"] = now
    session["last_seen"] = now
    session["sid"] = secrets.token_urlsafe(16)
    generate_csrf_token()
    session.permanent = True


def end_session() -> None:
    session.clear()


def apply_security_headers(app: Flask) -> None:
    config = app.config["USBG_CONFIG"]

    @app.after_request
    def _headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        # Framing protection is on by default. app.allow_embedding is an
        # explicit, documented opt-out for preview panes; it widens clickjacking
        # exposure and must never be enabled on a real deployment.
        frames = "frame-ancestors *" if config.app.allow_embedding else "frame-ancestors 'none'"
        if not config.app.allow_embedding:
            response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            f"connect-src 'self'; font-src 'self'; form-action 'self'; {frames}; "
            "base-uri 'none'; object-src 'none'",
        )
        if request.path.startswith("/api/") or request.path in ("/login", "/logout"):
            response.headers["Cache-Control"] = "no-store"
        if config.session.cookie_secure:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        return response


def _allowed_hosts() -> set[str]:
    hosts = {"localhost", "127.0.0.1", "::1", "[::1]"}
    return hosts


def host_header_ok() -> bool:
    """Reject unexpected Host headers to blunt DNS-rebinding attempts.

    The dashboard is meant to be reached on loopback. When the operator binds it
    to another interface they must list that hostname in ``app.host`` or use the
    ``USBG_TRUSTED_HOSTS`` environment variable, so this check is explicit
    rather than silently permissive.
    """

    import os

    host = (request.host or "").split(":")[0].lower()
    if not host:
        return False
    allowed = _allowed_hosts()
    configured = current_app.config["USBG_CONFIG"].app.host.lower()
    if configured and configured not in ("0.0.0.0", "::"):
        allowed.add(configured)
    extra = os.environ.get("USBG_TRUSTED_HOSTS", "")
    for item in extra.split(","):
        item = item.strip().lower()
        if item:
            allowed.add(item)
    if current_app.config.get("USBG_ALLOW_ANY_HOST"):
        return True
    return host in allowed


def error_response(error: Exception) -> tuple[Response, int]:
    from usbguardian.core.errors import UsbGuardianError

    if isinstance(error, UsbGuardianError):
        return jsonify({"error": error.to_dict()}), error.http_status
    current_app.logger.exception("unhandled error")
    return (
        jsonify({"error": {"code": "internal_error", "message": "an unexpected error occurred"}}),
        500,
    )


def retry_after_headers(exc: RateLimited) -> dict[str, str]:
    return {"Retry-After": "60"}

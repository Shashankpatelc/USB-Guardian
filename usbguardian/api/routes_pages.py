"""HTML page routes. All state-changing actions happen through /api/ JSON calls."""

from __future__ import annotations

from flask import Blueprint, g, redirect, render_template, request, url_for

from usbguardian.api.app import get_state
from usbguardian.api.security import end_session, login_required, start_session
from usbguardian.core.errors import AuthenticationRequired, RateLimited, ValidationError

bp = Blueprint("pages", __name__)


@bp.get("/")
@login_required
def overview():
    state = get_state()
    summary = state.device_service.summary()
    alerts = state.alerts.list(limit=8)
    alert_counts = state.alerts.counts()
    recent = state.events.list(limit=12)
    series = state.report_service.dashboard_series()
    scan_summary = state.scan_service.summary()
    trust_counts = state.trust_repo.counts()
    return render_template(
        "overview.html",
        summary=summary,
        alerts=alerts,
        alert_counts=alert_counts,
        recent=recent,
        series=series,
        scan_summary=scan_summary,
        trust_counts=trust_counts,
        monitor=state.monitor.status(),
        capabilities=state.capabilities(),
    )


@bp.get("/devices")
@login_required
def devices():
    state = get_state()
    status_filter = request.args.get("status", "all")
    search = request.args.get("q", "")
    records = state.device_service.list_records(status_filter=status_filter, search=search or None)
    return render_template(
        "devices.html",
        records=records,
        status_filter=status_filter,
        search=search,
        policy=state.policy_service.current(),
    )


@bp.get("/devices/<fingerprint>")
@login_required
def device_detail(fingerprint: str):
    from usbguardian.security.validation import validate_fingerprint

    checked = validate_fingerprint(fingerprint)
    if not checked.valid:
        raise ValidationError("invalid device fingerprint", details={"problems": checked.problems})
    state = get_state()
    record = state.device_service.get_record(fingerprint)
    if record is None:
        from usbguardian.core.errors import NotFound

        raise NotFound("device not found")
    events = state.events.list(fingerprint=fingerprint, limit=40)
    scan = state.scans.latest_for_device(fingerprint)
    quarantined = [q for q in state.scan_service.list_quarantine() if q["fingerprint"] == fingerprint]
    alerts = [a for a in state.alerts.list(limit=200) if a.fingerprint == fingerprint]
    return render_template(
        "device_detail.html",
        record=record,
        events=events,
        scan=scan,
        quarantined=quarantined,
        alerts=alerts,
        policy=state.policy_service.current(),
    )


@bp.get("/trusted")
@login_required
def trusted():
    state = get_state()
    return render_template(
        "trusted.html",
        trusted=state.trust_service.list_trusted(),
        temporary=state.trust_service.list_temporary(),
        counts=state.trust_repo.counts(),
    )


@bp.get("/blocked")
@login_required
def blocked():
    state = get_state()
    return render_template("blocked.html", blocked=state.trust_service.list_blocked())


@bp.get("/alerts")
@login_required
def alerts():
    from usbguardian.core.models import AlertStatus

    state = get_state()
    status = request.args.get("status", "open")
    status_enum = None
    if status in ("open", "acknowledged", "resolved"):
        status_enum = AlertStatus(status)
    items = state.alerts.list(status=status_enum, limit=200)
    return render_template("alerts.html", alerts=items, status=status, counts=state.alerts.counts())


@bp.get("/scans")
@login_required
def scans():
    state = get_state()
    return render_template(
        "scans.html",
        app_config=state.config,
        summary=state.scan_service.summary(),
        scans=state.scans.list(limit=100),
        quarantine=state.scan_service.list_quarantine(),
        records=state.device_service.list_records(),
    )


@bp.get("/policy")
@login_required
def policy():
    state = get_state()
    return render_template(
        "policy.html",
        current=state.policy_service.current(),
        defaults=state.policy_service.defaults(),
        options=state.policy_service.options(),
        capabilities=state.capabilities(),
        app_config=state.config,
    )


@bp.get("/reports")
@login_required
def reports():
    state = get_state()
    return render_template(
        "reports.html",
        audit=state.audit.list(limit=100),
        counts=state.db.table_counts(),
        capabilities=state.capabilities(),
    )


@bp.get("/settings/security")
@login_required
def security_settings():
    state = get_state()
    return render_template(
        "settings.html",
        password_policy=state.auth.password_policy(),
        session_config=state.config.session,
        capabilities=state.capabilities(),
    )


@bp.route("/login", methods=["GET", "POST"])
def login():
    state = get_state()
    if not state.auth.has_admin():
        return redirect(url_for("pages.setup"))
    error: str | None = None
    status = 200
    if request.method == "POST":
        from usbguardian.api.security import validate_csrf

        try:
            validate_csrf()
        except Exception:
            # Generic wording and a 400: do not tell an attacker why the token
            # failed, and do not pretend the sign-in attempt succeeded.
            error = "Your session expired. Reload the page and try again."
            status = 400
        else:
            username = (request.form.get("username") or "")[:64]
            password = request.form.get("password") or ""
            try:
                result = state.auth.authenticate(username, password, source_ip=_client_ip())
            except AuthenticationRequired:
                error = "Invalid administrator name or password."
            except RateLimited as exc:
                error = exc.message
            else:
                start_session(result.username)
                next_url = request.args.get("next", "")
                if next_url.startswith("/") and not next_url.startswith("//"):
                    return redirect(next_url)
                return redirect(url_for("pages.overview"))
    from usbguardian.api.security import get_csrf_token

    return render_template("login.html", error=error, csrf_token=get_csrf_token(), setup=False), status


@bp.route("/setup", methods=["GET", "POST"])
def setup():
    """First-run administrator creation. Only reachable while zero admins exist."""

    state = get_state()
    if state.auth.has_admin():
        return redirect(url_for("pages.login"))
    from usbguardian.api.security import get_csrf_token, validate_csrf

    error: str | None = None
    problems: list[str] = []
    status = 200
    if request.method == "POST":
        try:
            validate_csrf()
        except Exception:
            error = "Your session expired. Reload the page and try again."
            status = 400
        else:
            username = request.form.get("username") or ""
            password = request.form.get("password") or ""
            confirm = request.form.get("confirm") or ""
            if password != confirm:
                error = "The two passwords do not match."
            else:
                try:
                    state.auth.create_admin(username, password, actor="first-run-setup")
                except ValidationError as exc:
                    error = exc.message
                    problems = list(exc.details.get("problems", []))
                except Exception as exc:  # noqa: BLE001
                    error = str(exc)
                else:
                    result = state.auth.authenticate(username, password, source_ip=_client_ip())
                    start_session(result.username)
                    return redirect(url_for("pages.overview"))
    return (
        render_template("login.html", error=error, problems=problems, csrf_token=get_csrf_token(), setup=True),
        status,
    )


@bp.post("/logout")
@login_required
def logout():
    from usbguardian.api.security import validate_csrf

    validate_csrf()
    state = get_state()
    state.auth.logout(g.admin or "unknown")
    end_session()
    return redirect(url_for("pages.login"))


def _client_ip() -> str:
    # Behind a reverse proxy the operator must configure the proxy; we never
    # trust X-Forwarded-For by default.
    return request.remote_addr or "unknown"

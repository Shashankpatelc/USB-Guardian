"""JSON API.

Conventions

* Success: ``{"data": ..., "meta": {...}}``
* Failure: ``{"error": {"code": "...", "message": "...", "details": {...}}}``
  with the matching HTTP status (400/401/403/404/409/429/500).
* All state-changing endpoints require an administrator session **and** a valid
  CSRF token (see :func:`usbguardian.api.security.admin_api`).
* Validation failures list every problem, never just the first one.
"""

from __future__ import annotations

from typing import Any

from flask import Blueprint, Response, g, jsonify, request

from usbguardian.api.app import get_state
from usbguardian.api.security import admin_api, login_required
from usbguardian.core.errors import NotFound, ValidationError
from usbguardian.core.models import AlertStatus
from usbguardian.core.util import safe_filename
from usbguardian.security.validation import (
    validate_fingerprint,
    validate_int_id,
)

bp = Blueprint("api", __name__, url_prefix="/api")


def ok(data: Any, status: int = 200, **meta: Any) -> tuple[Response, int]:
    payload: dict[str, Any] = {"data": data}
    if meta:
        payload["meta"] = meta
    return jsonify(payload), status


def body() -> dict[str, Any]:
    if request.is_json:
        payload = request.get_json(silent=True)
        if payload is None:
            raise ValidationError("request body must be valid JSON")
        if not isinstance(payload, dict):
            raise ValidationError("request body must be a JSON object")
        return payload
    if request.form:
        return {key: value for key, value in request.form.items()}
    return {}


def _fingerprint_from_request(payload: dict[str, Any], key: str = "fingerprint") -> str:
    checked = validate_fingerprint(payload.get(key))
    if not checked.valid:
        raise ValidationError("invalid device fingerprint", details={"problems": checked.problems})
    return checked.value


def _int_from_request(value: Any, field_name: str = "id") -> int:
    checked = validate_int_id(value, field_name)
    if not checked.valid:
        raise ValidationError(f"invalid {field_name}", details={"problems": checked.problems})
    return checked.value


# ----------------------------------------------------------------------
# session / status
# ----------------------------------------------------------------------
@bp.get("/session")
def session_info():
    state = get_state()
    return ok({"admin": g.get("admin"), "setup_required": not state.auth.has_admin()})


@bp.get("/status")
@login_required
def status():
    state = get_state()
    capabilities = state.capabilities()
    return ok(
        {
            "summary": state.device_service.summary(),
            "trust_counts": state.trust_repo.counts(),
            "alerts": state.alerts.counts(),
            "scans": state.scan_service.summary(),
            "monitor": state.monitor.status(),
            "capabilities": capabilities,
            "policy": state.policy_service.current(),
        }
    )


@bp.post("/auth/login")
def api_login():
    from usbguardian.api.security import start_session, validate_csrf

    state = get_state()
    validate_csrf()
    payload = body()
    username = str(payload.get("username") or "")[:64]
    password = str(payload.get("password") or "")
    result = state.auth.authenticate(username, password, source_ip=request.remote_addr or "unknown")
    start_session(result.username)
    return ok({"admin": result.username, "must_change_password": result.must_change_password})


@bp.post("/auth/logout")
@admin_api
def api_logout():
    from usbguardian.api.security import end_session

    state = get_state()
    state.auth.logout(g.admin or "unknown")
    end_session()
    return ok({"signed_out": True})


@bp.post("/auth/password")
@admin_api
def api_change_password():
    state = get_state()
    payload = body()
    state.auth.change_password(g.admin or "", str(payload.get("current") or ""), str(payload.get("new") or ""))
    return ok({"changed": True})


# ----------------------------------------------------------------------
# devices
# ----------------------------------------------------------------------
@bp.get("/devices")
@login_required
def list_devices():
    state = get_state()
    status_filter = request.args.get("status", "all")
    search = request.args.get("q")
    records = state.device_service.list_records(status_filter=status_filter, search=search)
    return ok([record.to_dict() for record in records], count=len(records))


@bp.get("/devices/<fingerprint>")
@login_required
def device_detail(fingerprint: str):
    checked = validate_fingerprint(fingerprint)
    if not checked.valid:
        raise ValidationError("invalid device fingerprint", details={"problems": checked.problems})
    state = get_state()
    record = state.device_service.get_record(checked.value)
    if record is None:
        raise NotFound("device not found")
    payload = record.to_dict()
    payload["events"] = state.events.list(fingerprint=checked.value, limit=50)
    payload["scan_history"] = [s for s in state.scans.list(limit=200) if s["fingerprint"] == checked.value]
    return ok(payload)


@bp.post("/devices/<fingerprint>/trust")
@admin_api
def grant_trust(fingerprint: str):
    checked = validate_fingerprint(fingerprint)
    if not checked.valid:
        raise ValidationError("invalid device fingerprint", details={"problems": checked.problems})
    payload = body()
    state = get_state()
    result = state.trust_service.grant_trust(
        checked.value,
        actor=g.admin,
        label=payload.get("label"),
        notes=payload.get("notes"),
        source_ip=request.remote_addr,
    )
    return ok(result.to_dict())


@bp.post("/devices/<fingerprint>/authorize")
@admin_api
def grant_temporary(fingerprint: str):
    checked = validate_fingerprint(fingerprint)
    if not checked.valid:
        raise ValidationError("invalid device fingerprint", details={"problems": checked.problems})
    payload = body()
    state = get_state()
    minutes = payload.get("minutes")
    result = state.trust_service.grant_temporary(
        checked.value,
        minutes=None if minutes in (None, "") else minutes,
        actor=g.admin,
        label=payload.get("label"),
        notes=payload.get("notes"),
        source_ip=request.remote_addr,
    )
    return ok(result.to_dict())


@bp.post("/devices/<fingerprint>/revoke")
@admin_api
def revoke_trust(fingerprint: str):
    checked = validate_fingerprint(fingerprint)
    if not checked.valid:
        raise ValidationError("invalid device fingerprint", details={"problems": checked.problems})
    payload = body()
    state = get_state()
    result = state.trust_service.revoke(
        checked.value,
        actor=g.admin,
        also_block=bool(payload.get("also_block")),
        source_ip=request.remote_addr,
    )
    return ok(result.to_dict())


@bp.post("/devices/<fingerprint>/block")
@admin_api
def block_device(fingerprint: str):
    checked = validate_fingerprint(fingerprint)
    if not checked.valid:
        raise ValidationError("invalid device fingerprint", details={"problems": checked.problems})
    payload = body()
    state = get_state()
    result = state.trust_service.block_device(
        checked.value, actor=g.admin, reason=payload.get("reason"), source_ip=request.remote_addr
    )
    return ok(result.to_dict())


@bp.post("/devices/<fingerprint>/unblock")
@admin_api
def unblock_device(fingerprint: str):
    checked = validate_fingerprint(fingerprint)
    if not checked.valid:
        raise ValidationError("invalid device fingerprint", details={"problems": checked.problems})
    state = get_state()
    result = state.trust_service.unblock(checked.value, actor=g.admin, source_ip=request.remote_addr)
    return ok(result.to_dict())


@bp.post("/devices/<fingerprint>/scan")
@admin_api
def scan_device(fingerprint: str):
    checked = validate_fingerprint(fingerprint)
    if not checked.valid:
        raise ValidationError("invalid device fingerprint", details={"problems": checked.problems})
    payload = body()
    state = get_state()
    report = state.scan_service.scan_device(checked.value, actor=g.admin, force=bool(payload.get("force")))
    return ok(report.to_dict())


# ----------------------------------------------------------------------
# trust lists
# ----------------------------------------------------------------------
@bp.get("/trust")
@login_required
def list_trust():
    state = get_state()
    return ok(
        {
            "trusted": state.trust_service.list_trusted(),
            "temporary": state.trust_service.list_temporary(),
            "counts": state.trust_repo.counts(),
        }
    )


@bp.get("/blocklist")
@login_required
def list_blocked():
    state = get_state()
    return ok({"blocked": state.trust_service.list_blocked()})


# ----------------------------------------------------------------------
# alerts
# ----------------------------------------------------------------------
@bp.get("/alerts")
@login_required
def list_alerts():
    state = get_state()
    status_param = request.args.get("status")
    status_enum = AlertStatus(status_param) if status_param in {s.value for s in AlertStatus} else None
    items = state.alerts.list(status=status_enum, limit=200)
    return ok([alert.to_dict() for alert in items], counts=state.alerts.counts())


def _alert_action(action: str, alert_id: int, *, actor: str, note: str | None = None):
    from usbguardian.core.models import EventType

    state = get_state()
    alert = state.alerts.get(alert_id)
    if alert is None:
        raise NotFound("alert not found")
    if action == "acknowledge":
        updated = state.alerts.acknowledge(alert_id, actor)
        state.events.add(
            EventType.ALERT_ACKNOWLEDGED.value,
            f"Alert #{alert_id} acknowledged.",
            fingerprint=alert.fingerprint,
            actor=actor,
        )
        state.audit.record(actor=actor, action="alert_acknowledge", target=str(alert_id))
        return updated
    updated = state.alerts.resolve(alert_id, actor, note)
    state.events.add(
        EventType.ALERT_RESOLVED.value,
        f"Alert #{alert_id} resolved.",
        fingerprint=alert.fingerprint,
        actor=actor,
        metadata={"note": note},
    )
    state.audit.record(actor=actor, action="alert_resolve", target=str(alert_id), detail={"note": note})
    return updated


@bp.post("/alerts/<int:alert_id>/acknowledge")
@admin_api
def acknowledge_alert(alert_id: int):
    updated = _alert_action("acknowledge", alert_id, actor=g.admin)
    return ok(updated.to_dict() if updated else None)


@bp.post("/alerts/<int:alert_id>/resolve")
@admin_api
def resolve_alert(alert_id: int):
    payload = body()
    note = payload.get("note")
    if note is not None and (not isinstance(note, str) or len(note) > 512):
        raise ValidationError("resolution note must be text of at most 512 characters")
    updated = _alert_action("resolve", alert_id, actor=g.admin, note=note)
    return ok(updated.to_dict() if updated else None)


# ----------------------------------------------------------------------
# scans and quarantine
# ----------------------------------------------------------------------
@bp.get("/scans")
@login_required
def list_scans():
    state = get_state()
    return ok({"summary": state.scan_service.summary(), "scans": state.scans.list(limit=100)})


@bp.get("/quarantine")
@login_required
def list_quarantine():
    state = get_state()
    status = request.args.get("status")
    if status not in (None, "quarantined", "restored", "deleted", "missing"):
        raise ValidationError("invalid quarantine status filter")
    return ok(state.scan_service.list_quarantine(status=status))


@bp.post("/quarantine/<int:item_id>/restore")
@admin_api
def restore_quarantine(item_id: int):
    payload = body()
    destination = payload.get("destination")
    if destination is not None and (not isinstance(destination, str) or not destination.startswith("/")):
        raise ValidationError("restore destination must be an absolute path")
    state = get_state()
    return ok(state.scan_service.restore_quarantine(item_id, actor=g.admin, destination=destination))


@bp.post("/quarantine/<int:item_id>/delete")
@admin_api
def delete_quarantine(item_id: int):
    payload = body()
    state = get_state()
    return ok(state.scan_service.delete_quarantine(item_id, actor=g.admin, confirm=bool(payload.get("confirm"))))


# ----------------------------------------------------------------------
# policy
# ----------------------------------------------------------------------
@bp.get("/policy")
@login_required
def get_policy():
    state = get_state()
    return ok(
        {
            "current": state.policy_service.current(),
            "defaults": state.policy_service.defaults(),
            "options": state.policy_service.options(),
        }
    )


@bp.put("/policy")
@admin_api
def update_policy():
    payload = body()
    state = get_state()
    result = state.policy_service.update(payload, actor=g.admin, source_ip=request.remote_addr)
    return ok(result)


@bp.delete("/policy")
@admin_api
def reset_policy():
    state = get_state()
    return ok(state.policy_service.reset(actor=g.admin, source_ip=request.remote_addr))


# ----------------------------------------------------------------------
# monitor and capabilities
# ----------------------------------------------------------------------
@bp.get("/monitor")
@login_required
def monitor_status():
    state = get_state()
    return ok(state.monitor.status())


@bp.get("/capabilities")
@login_required
def capabilities():
    state = get_state()
    return ok(state.capabilities())


# ----------------------------------------------------------------------
# reports
# ----------------------------------------------------------------------
@bp.get("/reports/<kind>")
@login_required
def report(kind: str):
    if kind not in ("full", "security", "devices", "audit"):
        raise ValidationError("report kind must be one of: full, security, devices, audit")
    fmt = request.args.get("format", "json")
    if fmt not in ("json", "csv", "md"):
        raise ValidationError("format must be json, csv or md")
    state = get_state()
    if kind == "audit":
        if fmt != "csv":
            rows = state.audit.list(limit=10000)
            if fmt == "json":
                payload = state.audit.list(limit=10000)
                state.report_service.record_export(actor=g.admin, kind="audit", fmt="json")
                return ok(payload)
            lines = ["# USB Guardian audit trail", "", "| When | Actor | Action | Target | Outcome |", "| --- | --- | --- | --- | --- |"]
            for row in rows:
                lines.append(f"| {row['ts']} | {row['actor']} | {row['action']} | {row['target'] or ''} | {row['outcome']} |")
            state.report_service.record_export(actor=g.admin, kind="audit", fmt="md")
            return _download("\n".join(lines), "audit", "md", "text/markdown")
        state.report_service.record_export(actor=g.admin, kind="audit", fmt="csv")
        return _download(state.report_service.audit_csv(actor=g.admin), "audit", "csv", "text/csv")
    report_data = state.report_service.build(kind, actor=g.admin)
    state.report_service.record_export(actor=g.admin, kind=kind, fmt=fmt)
    if fmt == "json":
        return _download(state.report_service.to_json(report_data), kind, "json", "application/json")
    if fmt == "csv":
        return _download(state.report_service.to_csv(report_data), kind, "csv", "text/csv")
    return _download(state.report_service.to_markdown(report_data), kind, "md", "text/markdown")


@bp.get("/audit")
@login_required
def audit():
    state = get_state()
    limit_param = request.args.get("limit", "200")
    try:
        limit = max(1, min(1000, int(limit_param)))
    except ValueError as exc:
        raise ValidationError("limit must be a number") from exc
    return ok(state.audit.list(limit=limit))


def _download(content: str, kind: str, fmt: str, mimetype: str) -> Response:
    from usbguardian.core.util import utcnow

    stamp = utcnow().strftime("%Y%m%dT%H%M%SZ")
    filename = safe_filename(f"usbguardian-{kind}-{stamp}.{fmt}")
    response = Response(content, mimetype=mimetype)
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


# ----------------------------------------------------------------------
# simulation (explicitly enabled only)
# ----------------------------------------------------------------------
@bp.post("/simulation/inject")
@admin_api
def simulation_inject():
    state = get_state()
    detector = state.monitor.detector
    if not state.config.detector.allow_simulation or getattr(detector, "name", "") != "simulated":
        raise ValidationError(
            "simulation is not enabled (set detector.allow_simulation = true and restart)"
        )
    payload = body()
    from usbguardian.core.models import DeviceInterface, USBDevice
    from usbguardian.security.validation import (
        validate_display_name,
        validate_hex_id,
        validate_port_path,
        validate_serial,
    )

    vendor = validate_hex_id(payload.get("vendor_id", "1234"), "vendor_id")
    product = validate_hex_id(payload.get("product_id", "5678"), "product_id")
    serial = validate_serial(payload.get("serial"))
    manufacturer = validate_display_name(payload.get("manufacturer"))
    name = validate_display_name(payload.get("product"))
    port = validate_port_path(payload.get("port_path", "9-9"))
    interfaces = payload.get("interfaces") or []
    problems = (
        vendor.problems + product.problems + serial.problems + manufacturer.problems
        + name.problems + port.problems
    )
    if not isinstance(interfaces, list) or len(interfaces) > 8:
        problems.append("interfaces must be a list of at most 8 interface objects")
    if problems:
        raise ValidationError("invalid simulated device", details={"problems": problems})
    device = USBDevice(
        vendor_id=vendor.value,
        product_id=product.value,
        serial=serial.value,
        manufacturer=manufacturer.value,
        product=name.value,
        interfaces=[DeviceInterface.from_dict(item) for item in interfaces],
        port_path=port.value,
        simulated=True,
    )
    event = detector.inject(device)
    return ok(event.to_dict())


@bp.post("/simulation/eject")
@admin_api
def simulation_eject():
    state = get_state()
    detector = state.monitor.detector
    if not state.config.detector.allow_simulation or getattr(detector, "name", "") != "simulated":
        raise ValidationError("simulation is not enabled")
    payload = body()
    fingerprint = _fingerprint_from_request(payload)
    record = state.device_service.get_record(fingerprint)
    if record is None:
        raise NotFound("simulated device not found")
    event = detector.eject(record.device)
    return ok(event.to_dict())


# ----------------------------------------------------------------------
# health (unauthenticated but information-poor)
# ----------------------------------------------------------------------
@bp.get("/health")
def health():
    state = get_state()
    return ok(
        {
            "status": "ok",
            "version": __import__("usbguardian").__version__,
            "monitor_running": state.monitor.running,
            "database": state.db.integrity_check() == "ok",
        }
    )

"""API behaviour: authentication, CSRF, validation, error shapes, full flows."""

from __future__ import annotations

import json

from conftest import api_headers, login, make_device

from usbguardian.core.fingerprint import compute_fingerprint


def device_fingerprint(device) -> str:
    return compute_fingerprint(device).value


# --------------------------------------------------------------- health/login
def test_health_is_public_and_minimal(client):
    test_client, state, app = client
    response = test_client.get("/api/health")
    assert response.status_code == 200
    body = response.get_json()
    assert body["data"]["status"] == "ok"
    assert "password" not in json.dumps(body).lower()


def test_protected_api_requires_authentication(client):
    test_client, state, app = client
    response = test_client.get("/api/devices")
    assert response.status_code == 401
    error = response.get_json()["error"]
    assert error["code"] == "authentication_required"
    assert "traceback" not in json.dumps(error).lower()


def test_login_rejects_wrong_password_without_enumerating(client):
    test_client, state, app = client
    state.auth.create_admin("tester", "CorrectHorse!Battery9", actor="test")
    page = test_client.get("/login")
    import re

    token = re.search(r'name="_csrf" value="([^"]+)"', page.data.decode()).group(1)
    response = test_client.post("/login", data={"username": "tester", "password": "wrong", "_csrf": token})
    assert response.status_code == 200
    assert b"Invalid administrator name or password" in response.data
    wrong_user = test_client.post("/login", data={"username": "nobody", "password": "wrong", "_csrf": token})
    assert b"Invalid administrator name or password" in wrong_user.data


def test_login_requires_csrf(client):
    test_client, state, app = client
    state.auth.create_admin("tester", "CorrectHorse!Battery9", actor="test")
    response = test_client.post("/login", data={"username": "tester", "password": "CorrectHorse!Battery9"})
    assert response.status_code in (400, 403)
    assert b"CSRF" in response.data or b"csrf" in response.data


def test_login_lockout_after_repeated_failures(client):
    test_client, state, app = client
    state.auth.create_admin("tester", "CorrectHorse!Battery9", actor="test")
    page = test_client.get("/login")
    import re

    token = re.search(r'name="_csrf" value="([^"]+)"', page.data.decode()).group(1)
    for _ in range(5):
        test_client.post("/login", data={"username": "tester", "password": "bad", "_csrf": token})
    response = test_client.post("/login", data={"username": "tester", "password": "bad", "_csrf": token})
    assert b"too many failed attempts" in response.data.lower()


def test_setup_page_closed_once_admin_exists(client):
    test_client, state, app = client
    state.auth.create_admin("tester", "CorrectHorse!Battery9", actor="test")
    response = test_client.get("/setup")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


# --------------------------------------------------------------- CSRF & auth
def test_state_change_without_csrf_token_is_refused(client):
    test_client, state, app = client
    login(test_client, state)
    response = test_client.post("/api/devices/" + "fp1:" + "a" * 64 + "/trust", json={})
    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "permission_denied"


def test_state_change_with_wrong_csrf_token_is_refused(client):
    test_client, state, app = client
    login(test_client, state)
    response = test_client.post(
        "/api/devices/" + "fp1:" + "a" * 64 + "/trust",
        json={},
        headers={"X-CSRF-Token": "not-the-token"},
    )
    assert response.status_code == 403


def test_security_headers_are_present(client):
    test_client, state, app = client
    response = test_client.get("/api/health")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    assert response.headers["X-Frame-Options"] == "DENY"


def test_unexpected_host_header_is_rejected(app_factory):
    app, state, resolver, detector = app_factory()
    app.config["USBG_ALLOW_ANY_HOST"] = False
    test_client = app.test_client()
    response = test_client.get("/api/health", headers={"Host": "evil.example.com"})
    assert response.status_code == 400


# --------------------------------------------------------------- validation
def test_invalid_fingerprint_is_a_400_with_problems(client):
    test_client, state, app = client
    login(test_client, state)
    response = test_client.post("/api/devices/not-a-fingerprint/trust", json={}, headers=api_headers(test_client))
    assert response.status_code == 400
    error = response.get_json()["error"]
    assert error["code"] == "validation_error"
    assert error["details"]["problems"]


def test_unknown_device_returns_404(client):
    test_client, state, app = client
    login(test_client, state)
    response = test_client.post(
        "/api/devices/fp1:" + "b" * 64 + "/trust", json={}, headers=api_headers(test_client)
    )
    assert response.status_code == 404
    assert response.get_json()["error"]["code"] == "not_found"


def test_temporary_authorization_rejects_out_of_range_minutes(client):
    test_client, state, app = client
    device = make_device()
    state.resolver.devices = [device]
    state.device_service.refresh()
    login(test_client, state)
    headers = api_headers(test_client)
    fp = device_fingerprint(device)
    for value in (0, -5, 999999, "abc"):
        response = test_client.post(f"/api/devices/{fp}/authorize", json={"minutes": value}, headers=headers)
        assert response.status_code == 400, value
        assert response.get_json()["error"]["details"]["problems"]


def test_policy_update_rejects_unknown_and_invalid_keys(client):
    test_client, state, app = client
    login(test_client, state)
    headers = api_headers(test_client)
    response = test_client.put("/api/policy", json={"nonsense": True}, headers=headers)
    assert response.status_code == 400
    response = test_client.put("/api/policy", json={"temporary_auth_max_minutes": 999999}, headers=headers)
    assert response.status_code == 400
    response = test_client.put("/api/policy", json={"default_deny": "maybe"}, headers=headers)
    assert response.status_code == 400


def test_policy_update_applies_and_is_audited(client):
    test_client, state, app = client
    login(test_client, state)
    headers = api_headers(test_client)
    response = test_client.put("/api/policy", json={"temporary_auth_default_minutes": 45}, headers=headers)
    assert response.status_code == 200
    assert response.get_json()["data"]["policy"]["temporary_auth_default_minutes"] == 45
    assert state.policy_service.current()["temporary_auth_default_minutes"] == 45
    assert any(row["action"] == "policy_changed" for row in state.audit.list(limit=10))
    # Reset restores the default.
    reset = test_client.delete("/api/policy", headers=headers)
    assert reset.status_code == 200
    assert state.policy_service.current()["temporary_auth_default_minutes"] == 60


def test_oversized_body_is_rejected(client):
    test_client, state, app = client
    login(test_client, state)
    headers = api_headers(test_client)
    response = test_client.put("/api/policy", data=json.dumps({"x": "y" * 400000}), headers=headers, content_type="application/json")
    assert response.status_code in (400, 413)


# --------------------------------------------------------------- full flows
def test_full_trust_flow_through_api(client):
    test_client, state, app = client
    device = make_device()
    state.resolver.devices = [device]
    state.device_service.refresh()
    login(test_client, state)
    headers = api_headers(test_client)
    fp = device_fingerprint(device)

    listing = test_client.get("/api/devices")
    assert listing.status_code == 200
    assert listing.get_json()["data"][0]["fingerprint"] == fp

    trust = test_client.post(f"/api/devices/{fp}/trust", json={"label": "Work stick"}, headers=headers)
    assert trust.status_code == 200
    payload = trust.get_json()["data"]
    assert payload["state"] == "trusted"
    assert payload["enforcement"]["backend"] == "none"  # honest: no OS backend in tests

    detail = test_client.get(f"/api/devices/{fp}")
    assert detail.get_json()["data"]["trust_state"] == "trusted"

    trusted_list = test_client.get("/api/trust")
    assert len(trusted_list.get_json()["data"]["trusted"]) == 1

    revoke = test_client.post(f"/api/devices/{fp}/revoke", json={}, headers=headers)
    assert revoke.status_code == 200
    assert revoke.get_json()["data"]["state"] == "untrusted"


def test_temporary_then_block_then_unblock_flow(client):
    test_client, state, app = client
    device = make_device()
    state.resolver.devices = [device]
    state.device_service.refresh()
    login(test_client, state)
    headers = api_headers(test_client)
    fp = device_fingerprint(device)

    auth = test_client.post(f"/api/devices/{fp}/authorize", json={"minutes": 5}, headers=headers)
    assert auth.status_code == 200
    assert auth.get_json()["data"]["state"] == "temporary"

    block = test_client.post(f"/api/devices/{fp}/block", json={"reason": "lost"}, headers=headers)
    assert block.status_code == 200
    blocked = test_client.get("/api/blocklist").get_json()["data"]["blocked"]
    assert [b["fingerprint"] for b in blocked] == [fp]

    unblock = test_client.post(f"/api/devices/{fp}/unblock", json={}, headers=headers)
    assert unblock.status_code == 200
    assert test_client.get("/api/blocklist").get_json()["data"]["blocked"] == []


def test_alert_acknowledge_and_resolve(client):
    test_client, state, app = client
    login(test_client, state)
    headers = api_headers(test_client)
    alert = state.alerts.raise_alert(
        severity="high", kind="malware_detected", title="Test", message="Test alert", fingerprint=None
    )
    ack = test_client.post(f"/api/alerts/{alert.id}/acknowledge", json={}, headers=headers)
    assert ack.status_code == 200
    assert ack.get_json()["data"]["status"] == "acknowledged"
    resolved = test_client.post(f"/api/alerts/{alert.id}/resolve", json={"note": "cleaned"}, headers=headers)
    assert resolved.status_code == 200
    assert resolved.get_json()["data"]["status"] == "resolved"
    assert resolved.get_json()["data"]["resolution_note"] == "cleaned"


def test_alert_actions_on_missing_alert_return_404(client):
    test_client, state, app = client
    login(test_client, state)
    response = test_client.post("/api/alerts/9999/acknowledge", json={}, headers=api_headers(test_client))
    assert response.status_code == 404


def test_report_export_formats(client):
    test_client, state, app = client
    login(test_client, state)
    for fmt, content_type in (("json", "application/json"), ("csv", "text/csv"), ("md", "text/markdown")):
        response = test_client.get(f"/api/reports/full?format={fmt}")
        assert response.status_code == 200
        assert response.headers["Content-Disposition"].startswith("attachment;")
        assert content_type in response.headers["Content-Type"]
        assert b"USB Guardian" in response.data
    bad = test_client.get("/api/reports/full?format=exe")
    assert bad.status_code == 400
    bad_kind = test_client.get("/api/reports/secrets?format=json")
    assert bad_kind.status_code == 400


def test_scan_endpoint_requires_authorization(client):
    test_client, state, app = client
    device = make_device()
    state.resolver.devices = [device]
    state.device_service.refresh()
    login(test_client, state)
    headers = api_headers(test_client)
    fp = device_fingerprint(device)
    response = test_client.post(f"/api/devices/{fp}/scan", json={}, headers=headers)
    assert response.status_code == 409
    assert response.get_json()["error"]["code"] == "conflict"


def test_quarantine_delete_requires_confirmation(client):
    test_client, state, app = client
    login(test_client, state)
    headers = api_headers(test_client)
    from usbguardian.core.models import QuarantinedFile

    item = QuarantinedFile(
        fingerprint="fp1:" + "c" * 64,
        original_path="/media/x/bad.exe",
        stored_name="20240101T000000-deadbeef.quarantine",
        sha256="0" * 64,
        size=10,
        detection="test",
        engine="builtin",
    )
    item_id = state.quarantine_repo.add(item)
    response = test_client.post(f"/api/quarantine/{item_id}/delete", json={}, headers=headers)
    assert response.status_code == 400
    assert "confirmation" in response.get_json()["error"]["message"].lower()


def test_logout_invalidates_session(client):
    test_client, state, app = client
    login(test_client, state)
    assert test_client.get("/api/devices").status_code == 200
    headers = api_headers(test_client)
    test_client.post("/api/auth/logout", json={}, headers=headers)
    assert test_client.get("/api/devices").status_code == 401


def test_unknown_api_route_returns_json_404(client):
    test_client, state, app = client
    response = test_client.get("/api/does-not-exist")
    assert response.status_code == 404
    assert response.get_json()["error"]["code"] == "not_found"


def test_pages_render_for_authenticated_admin(client):
    test_client, state, app = client
    device = make_device()
    state.resolver.devices = [device]
    state.device_service.refresh()
    state.trust_service.grant_trust(device_fingerprint(device), actor="tester")
    login(test_client, state)
    for path in ["/", "/devices", "/trusted", "/blocked", "/alerts", "/scans", "/policy", "/reports", "/settings/security"]:
        response = test_client.get(path)
        assert response.status_code == 200, path
        assert b"USB Guardian" in response.data


def test_pages_redirect_to_login_when_signed_out(client):
    test_client, state, app = client
    for path in ["/", "/devices", "/alerts", "/policy"]:
        response = test_client.get(path)
        assert response.status_code == 302
        assert "/login" in response.headers["Location"]


def test_simulation_endpoint_disabled_by_default(app_factory):
    app, state, resolver, detector = app_factory(simulation=False)
    test_client = app.test_client()
    login(test_client, state)
    response = test_client.post("/api/simulation/inject", json={}, headers=api_headers(test_client))
    assert response.status_code == 400


def test_embedding_is_off_by_default_and_explicit_when_enabled(tmp_path):
    """Preview panes frame the dashboard. Framing protection must stay on by
    default and may only be relaxed through the explicit app.allow_embedding
    switch, which also has to loosen the session cookie from SameSite=Strict."""

    from conftest import build_config

    from usbguardian.api.app import create_app

    config = build_config(tmp_path, simulation=True)
    app = create_app(config)
    client = app.test_client()
    response = client.get("/login")
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Strict"

    embedded_dir = tmp_path / "embedded"
    embedded_dir.mkdir()
    embed_config = build_config(embedded_dir, simulation=True, app={"allow_embedding": True})
    embed_app = create_app(embed_config)
    embed_response = embed_app.test_client().get("/login")
    assert "X-Frame-Options" not in embed_response.headers
    assert "frame-ancestors *" in embed_response.headers["Content-Security-Policy"]
    # Everything else stays locked down.
    assert embed_response.headers["X-Content-Type-Options"] == "nosniff"
    assert "object-src 'none'" in embed_response.headers["Content-Security-Policy"]
    assert embed_app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
    assert embed_app.config["SESSION_COOKIE_HTTPONLY"] is True

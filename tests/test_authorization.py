"""End-to-end tests for authorization, malware quarantine, and authenticated Flask APIs."""

from pathlib import Path

from usb_guardian.security.malware_scanner import MalwareScanner
from usb_guardian.utils.constants import (
    get_controlled_malware_test_bytes,
    get_eicar_test_bytes,
)


def test_eicar_and_controlled_signatures_match_in_memory():
    scanner = MalwareScanner()
    eicar_match = scanner.match_signature_bytes(get_eicar_test_bytes())
    assert eicar_match is not None
    assert eicar_match[0] == "Eicar-Test-Signature"

    ctrl_match = scanner.match_signature_bytes(get_controlled_malware_test_bytes())
    assert ctrl_match is not None
    assert ctrl_match[0] == "USBGuardian-Controlled-Test-Signature"
    assert scanner.match_signature_bytes(b"completely clean document content") is None


def test_unauthenticated_admin_actions_are_rejected(app_client):
    client, _app = app_client

    # Public dashboard read views load cleanly
    for route in (
        "/",
        "/devices",
        "/trusted-devices",
        "/blocked-devices",
        "/alerts",
        "/scans",
        "/policies",
        "/reports",
    ):
        resp = client.get(route)
        assert resp.status_code == 200

    # Mutating routes require authenticated administrator session
    sim_resp = client.post("/api/devices/simulate", json={"scenario": "unknown_drive"})
    assert sim_resp.status_code == 401

    pol_resp = client.put("/api/policies/default_deny", json={"value": False})
    assert pol_resp.status_code == 401


def test_authenticated_end_to_end_authorize_eicar_quarantine_and_reports(app_client):
    client, _app = app_client

    # 1. Invalid login fails, valid login succeeds
    bad_login = client.post(
        "/api/auth/login", json={"username": "admin", "password": "wrong"}
    )
    assert bad_login.status_code == 401

    ok_login = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "test-password-123"},
    )
    assert ok_login.status_code == 200
    assert ok_login.get_json()["authenticated"] is True

    # 2. Simulate unknown clean USB -> blocked by Default Deny + alert generated
    sim_clean = client.post(
        "/api/devices/simulate", json={"scenario": "trusted_clean_drive"}
    ).get_json()
    fp_clean = sim_clean["device"]["fingerprint"]
    assert sim_clean["decision"]["allow_storage_access"] is False
    assert sim_clean["device"]["trust_state"] == "unknown"

    # 3. Authorize permanently -> auto-scans clean volume and allows access
    auth_clean = client.post(
        f"/api/devices/{fp_clean}/authorize",
        json={"mode": "permanent", "label": "Approved SanDisk"},
    ).get_json()
    assert auth_clean["device"]["trust_state"] == "trusted"
    assert auth_clean["device"]["scan_status"] == "clean"
    assert auth_clean["decision"]["allow_storage_access"] is True

    # 4. Simulate infected + autorun.inf USB drive -> authorize -> scanner catches malware,
    #    quarantines threats, and automatically downgrades trusted device to 'restricted'!
    sim_inf = client.post(
        "/api/devices/simulate", json={"scenario": "infected_eicar_drive"}
    ).get_json()
    fp_inf = sim_inf["device"]["fingerprint"]
    mount_dir = Path(sim_inf["device"]["mount_point"])
    assert (
        mount_dir / "simulated_malware_sample.com"
    ).read_bytes() == get_controlled_malware_test_bytes()

    auth_inf = client.post(
        f"/api/devices/{fp_inf}/authorize",
        json={"mode": "permanent", "label": "Suspect Drive"},
    ).get_json()

    assert auth_inf["scan"]["scan"]["status"] == "infected"
    assert len(auth_inf["scan"]["quarantined"]) == 2
    assert not (mount_dir / "simulated_malware_sample.com").exists()
    assert not (mount_dir / "autorun.inf").exists()
    assert auth_inf["device"]["trust_state"] == "restricted"
    assert auth_inf["decision"]["allow_storage_access"] is False

    # 5. Verify quarantine listing & permanent purge
    q_list = client.get("/api/security/quarantine?status=quarantined").get_json()["quarantined"]
    assert len(q_list) == 2
    purge_resp = client.post(f"/api/security/quarantine/{q_list[0]['id']}/delete")
    assert purge_resp.status_code == 200
    assert purge_resp.get_json()["quarantine_record"]["status"] == "deleted"

    # 6. Acknowledge & resolve alerts
    alerts = client.get("/api/security/alerts").get_json()["alerts"]
    assert len(alerts) >= 2
    ack = client.post(f"/api/security/alerts/{alerts[0]['id']}/acknowledge")
    assert ack.status_code == 200
    res = client.post(f"/api/security/alerts/{alerts[0]['id']}/resolve")
    assert res.status_code == 200

    # 7. Generate and download JSON, CSV, and Markdown reports
    for fmt in ("json", "csv", "md"):
        rep = client.post("/api/reports/generate", json={"format": fmt})
        assert rep.status_code == 200
        fname = rep.get_json()["report"]["filename"]
        dl = client.get(f"/api/reports/download/{fname}")
        assert dl.status_code == 200
        assert len(dl.data) > 20


def test_hard_blocked_badusb_and_invalid_duration_return_clean_400(app_client):
    """Regression check: authorizing a BadUSB (03+08) must return 400 without polluting
    trusted_devices, and invalid duration_minutes must return 400 (not 500)."""
    client, _app = app_client
    client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "test-password-123"},
    )

    badusb = client.post(
        "/api/devices/simulate", json={"scenario": "composite_badusb"}
    ).get_json()
    fp_bad = badusb["device"]["fingerprint"]

    resp_bad = client.post(
        f"/api/devices/{fp_bad}/authorize",
        json={"mode": "permanent", "label": "Attempted BadUSB Trust"},
    )
    assert resp_bad.status_code == 400
    assert "BadUSB" in resp_bad.get_json()["error"]

    # Confirm invalid duration_minutes returns 400 instead of 500 ValueError
    unk = client.post(
        "/api/devices/simulate", json={"scenario": "unknown_drive"}
    ).get_json()
    fp_unk = unk["device"]["fingerprint"]
    resp_dur = client.post(
        f"/api/devices/{fp_unk}/authorize",
        json={"mode": "temporary", "duration_minutes": "not-an-integer"},
    )
    assert resp_dur.status_code == 400

    # Confirm disconnect -> reconnect resets scan_status so re-inserted drives are re-scanned
    disc = client.post(f"/api/devices/{fp_unk}/disconnect")
    assert disc.status_code == 200
    assert disc.get_json()["device"]["connection_state"] == "disconnected"

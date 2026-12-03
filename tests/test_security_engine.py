"""Unit tests for the Zero-Trust SecurityEngine decision matrix."""

from usb_guardian.utils.constants import (
    ACTION_ALLOW,
    ACTION_BLOCK_ALERT,
    ACTION_RESTRICT_INVESTIGATE,
    SCAN_INFECTED,
    TRUST_RESTRICTED,
    TRUST_SUSPICIOUS,
    TRUST_TRUSTED,
    TRUST_UNKNOWN,
)


def test_unknown_usb_device_is_denied_by_default(core_stack):
    engine = core_stack["engine"]
    _device, decision = engine.evaluate_raw_connection(
        {
            "vendor_id": "0951",
            "product_id": "1666",
            "manufacturer": "Kingston",
            "product": "DataTraveler",
            "serial": "KT0011223344",
            "interface_classes": ["08"],
        }
    )

    assert decision.trust_state == TRUST_UNKNOWN
    assert decision.action == ACTION_BLOCK_ALERT
    assert decision.allow_storage_access is False
    assert decision.requires_alert is True


def test_composite_hid_plus_storage_badusb_is_hard_blocked(core_stack):
    engine = core_stack["engine"]
    trust_mgr = core_stack["trust_mgr"]

    device, decision = engine.evaluate_raw_connection(
        {
            "vendor_id": "1d6b",
            "product_id": "0104",
            "manufacturer": "DuckCorp",
            "product": "Composite Storage Keyboard",
            "serial": "BADUSB998877",
            "interface_classes": ["03", "08"],
        }
    )

    assert decision.trust_state == TRUST_SUSPICIOUS
    assert decision.action == ACTION_BLOCK_ALERT
    assert decision.allow_storage_access is False
    assert decision.alert_severity == "critical"

    # Even if an admin mistakenly added trust, composite HID+Storage policy still blocks it
    trust_mgr.grant_permanent_trust(device)
    recheck = engine.evaluate_device(device)
    assert recheck.allow_storage_access is False
    assert recheck.action == ACTION_BLOCK_ALERT


def test_serial_collision_across_different_vid_pid_is_blocked(core_stack):
    engine = core_stack["engine"]

    engine.evaluate_raw_connection(
        {
            "vendor_id": "0781",
            "product_id": "5581",
            "manufacturer": "SanDisk",
            "product": "Extreme",
            "serial": "SHAREDSERIAL999",
        }
    )

    _spoofed, decision = engine.evaluate_raw_connection(
        {
            "vendor_id": "abcd",
            "product_id": "1234",
            "manufacturer": "ClonedDevice",
            "product": "FakeDrive",
            "serial": "SHAREDSERIAL999",
        }
    )
    assert decision.trust_state == TRUST_SUSPICIOUS
    assert decision.allow_storage_access is False
    assert decision.alert_type == "serial_spoofing_detected"

    # Regression check: evaluate_device(device) without risk_override must STILL catch serial spoofing!
    recheck = engine.evaluate_device(_spoofed)
    assert recheck.allow_storage_access is False
    assert recheck.alert_type == "serial_spoofing_detected"


def test_trusted_device_with_infected_files_is_restricted(core_stack):
    engine = core_stack["engine"]
    trust_mgr = core_stack["trust_mgr"]
    repo = core_stack["repo"]

    device, _ = engine.evaluate_raw_connection(
        {
            "vendor_id": "0781",
            "product_id": "5581",
            "manufacturer": "SanDisk",
            "product": "Extreme",
            "serial": "CLEAN12345678",
        }
    )
    trust_mgr.grant_permanent_trust(device)

    allowed = engine.evaluate_device(device)
    assert allowed.trust_state == TRUST_TRUSTED
    assert allowed.action == ACTION_ALLOW
    assert allowed.allow_storage_access is True

    # Simulate malware scanner flagging infected files on the trusted volume
    repo.update_device_scan_status(device.fingerprint, SCAN_INFECTED)
    updated_dev = repo.get_device(device.fingerprint)
    restricted = engine.evaluate_device(updated_dev)

    assert restricted.trust_state == TRUST_RESTRICTED
    assert restricted.action == ACTION_RESTRICT_INVESTIGATE
    assert restricted.allow_storage_access is False

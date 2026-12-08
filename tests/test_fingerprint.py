"""Fingerprinting: stability, identity quality and collision detection."""

from __future__ import annotations

import pytest
from conftest import make_device

from usbguardian.core.fingerprint import (
    compute_fingerprint,
    detect_serial_collisions,
    serial_quality,
    short_fingerprint,
)
from usbguardian.core.models import USBDevice


def test_fingerprint_is_stable_across_bus_and_device_numbers():
    first = make_device()
    first.bus_number, first.device_number = 1, 4
    second = make_device()
    second.bus_number, second.device_number = 2, 19
    assert compute_fingerprint(first).value == compute_fingerprint(second).value


def test_fingerprint_changes_with_serial_and_interface_set():
    base = compute_fingerprint(make_device()).value
    other_serial = compute_fingerprint(make_device(serial="ZZZ999")).value
    other_classes = compute_fingerprint(make_device(classes=("08", "03"))).value
    assert base != other_serial
    assert base != other_classes


def test_fingerprint_format_and_short_form():
    result = compute_fingerprint(make_device())
    assert result.value.startswith("fp1:")
    assert len(result.value) == 4 + 64
    assert result.stable is True
    assert result.identity_complete is True
    assert short_fingerprint(result.value) == result.value[4:16]


def test_missing_serial_is_incomplete_and_port_dependent():
    device = make_device(serial=None)
    result = compute_fingerprint(device)
    assert result.identity_complete is False
    assert result.stable is False
    assert result.serial_quality == "missing"
    assert any("port" in w for w in result.warnings)
    moved = make_device(serial=None, port_path="2-1.4")
    assert compute_fingerprint(moved).value != result.value


@pytest.mark.parametrize(
    "serial,expected",
    [
        (None, "missing"),
        ("", "missing"),
        ("   ", "missing"),
        ("0", "generic"),
        ("1234", "generic"),
        ("000000000000", "generic"),
        ("AAAAAAAA", "generic"),
        ("FFFFFFFFFFFF", "generic"),
        ("unknown", "generic"),
        ("4C530001230509116391", "present"),
        ("SN-2024-0091", "present"),
    ],
)
def test_serial_quality_classification(serial, expected):
    assert serial_quality(serial) == expected


def test_generic_serial_produces_warning():
    result = compute_fingerprint(make_device(serial="unknown"))
    assert result.serial_quality == "generic"
    assert result.identity_complete is False
    assert result.warnings


def test_serial_collision_detection_flags_same_and_different_models():
    # Simulated hardware is described by plain data here: two devices share a serial.
    a = make_device(vid="1111", pid="0001", serial="SHARED-SERIAL", port_path="1-1")
    b = make_device(vid="2222", pid="0002", serial="SHARED-SERIAL", port_path="1-2")
    single = make_device(vid="3333", pid="0003", serial="UNIQUE-SERIAL", port_path="1-3")
    collisions = detect_serial_collisions([a, b, single])
    assert len(collisions) == 1
    assert collisions[0]["serial"] == "shared-serial"
    assert collisions[0]["count"] == 2
    assert collisions[0]["same_model"] is False


def test_serial_collision_ignores_missing_and_generic_serials():
    a = make_device(vid="1111", pid="0001", serial=None, port_path="1-1")
    b = make_device(vid="2222", pid="0002", serial=None, port_path="1-2")
    c = make_device(vid="3333", pid="0003", serial="unknown", port_path="1-3")
    d = make_device(vid="4444", pid="0004", serial="", port_path="1-4")
    assert detect_serial_collisions([a, b, c, d]) == []


def test_metadata_is_normalised_not_trusted():
    device = USBDevice(vendor_id="0x0781", product_id="zzzz", serial="  4C53 \x00 0001  ", product="  Cru\r\x07zer  ")
    assert device.vendor_id == "0781"
    # An invalid product ID must not be silently treated as a valid one.
    assert device.product_id == "zzzz"
    assert "\x00" not in (device.serial or "")
    assert device.product == "Cru zer"
    assert "\x00" not in (device.serial or "")


def test_fingerprint_of_descriptor_without_interfaces():
    device = make_device(classes=())
    result = compute_fingerprint(device)
    assert result.identity_complete is False
    assert result.value.startswith("fp1:")

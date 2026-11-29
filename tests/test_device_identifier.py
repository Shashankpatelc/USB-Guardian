"""Unit tests for hardware descriptor extraction and normalization."""

from usb_guardian.core.device_identifier import DeviceIdentifier


def test_complete_hardware_identity_normalization():
    identifier = DeviceIdentifier()
    identity = identifier.identify(
        {
            "vendor_id": "0x0781",
            "product_id": "5581",
            "manufacturer": "SanDisk_Corp",
            "product": "Ultra_USB_3.0",
            "serial": "4C53000112233445",
            "interface_classes": ["08"],
            "device_node": "/dev/sdb",
            "bus_port": "2-1",
            "capacity_bytes": "32000000000",
        }
    )

    assert identity.vendor_id == "0781"
    assert identity.product_id == "5581"
    assert identity.manufacturer == "SanDisk Corp"
    assert identity.product == "Ultra USB 3.0"
    assert identity.serial == "4C53000112233445"
    assert identity.has_valid_vid_pid is True
    assert identity.has_valid_serial is True
    assert identity.has_complete_identity is True
    assert identity.identity_confidence == "high"
    assert identity.capacity_bytes == 32000000000


def test_vid_pid_without_serial_never_counts_as_complete_identity():
    identifier = DeviceIdentifier()
    identity = identifier.identify(
        {
            "vendor_id": "0951",
            "product_id": "1666",
            "manufacturer": "Kingston",
            "product": "DataTraveler",
            "serial": "",
        }
    )

    assert identity.has_valid_vid_pid is True
    assert identity.has_valid_serial is False
    assert identity.has_complete_identity is False
    assert identity.identity_confidence == "partial"


def test_generic_placeholder_serials_are_rejected():
    identifier = DeviceIdentifier()
    for bogus in ("00000000", "12345678", "FFFFFFFF", "unknown", "0"):
        identity = identifier.identify(
            {
                "vendor_id": "058f",
                "product_id": "6387",
                "serial": bogus,
            }
        )
        assert identity.has_valid_serial is False
        assert identity.serial == ""
        assert identity.has_complete_identity is False

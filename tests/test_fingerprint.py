"""Unit tests for deterministic USB device fingerprinting and port disambiguation."""

from usb_guardian.core.device_identifier import DeviceIdentifier
from usb_guardian.core.fingerprint import FingerprintGenerator
from usb_guardian.utils.validators import is_valid_fingerprint


def test_same_complete_device_produces_identical_fingerprint_across_ports_and_os():
    identifier = DeviceIdentifier()
    generator = FingerprintGenerator()

    linux_view = identifier.identify(
        {
            "vendor_id": "0781",
            "product_id": "5581",
            "manufacturer": "SanDisk_Corp",
            "product": "Ultra",
            "serial": "4C5300099887766",
            "bus_port": "1-4",
            "device_node": "/dev/sdb",
            "platform": "linux",
        }
    )
    windows_view = identifier.identify(
        {
            "vendor_id": "0781",
            "product_id": "5581",
            "manufacturer": "SanDisk",
            "product": "SanDisk Ultra",
            "serial": "4C5300099887766",
            "bus_port": r"USB\VID_0781&PID_5581\4C5300099887766",
            "device_node": r"\\.\PHYSICALDRIVE1",
            "platform": "windows",
        }
    )

    fp_linux = generator.generate(linux_view)
    fp_windows = generator.generate(windows_view)

    assert is_valid_fingerprint(fp_linux.fingerprint)
    assert fp_linux.fingerprint == fp_windows.fingerprint
    assert fp_linux.is_port_bound is False


def test_serial_less_identical_models_on_different_ports_get_distinct_fingerprints():
    identifier = DeviceIdentifier()
    generator = FingerprintGenerator()

    drive_port_1 = identifier.identify(
        {
            "vendor_id": "058f",
            "product_id": "6387",
            "serial": "00000000",
            "bus_port": "1-1",
        }
    )
    drive_port_2 = identifier.identify(
        {
            "vendor_id": "058f",
            "product_id": "6387",
            "serial": "00000000",
            "bus_port": "1-2",
        }
    )

    fp1 = generator.generate(drive_port_1)
    fp2 = generator.generate(drive_port_2)

    assert fp1.is_port_bound is True
    assert fp2.is_port_bound is True
    assert fp1.fingerprint != fp2.fingerprint

"""Unit tests for Windows 11 USB detection, composite HID+Storage parsing, and PnP controls."""

import json
import subprocess

from pathlib import Path

from usb_guardian.database.models import DeviceRecord
from usb_guardian.platforms.windows.device_policy_manager import (
    WindowsDevicePolicyManager,
)
from usb_guardian.platforms.windows.usb_controller import WindowsUSBController
from usb_guardian.platforms.windows.usb_detector import WindowsUSBDetector
from usb_guardian.platforms.windows.windows_device_info import parse_windows_pnp_id
from usb_guardian.security.malware_scanner import MalwareScanner
from usb_guardian.utils.constants import (
    ENFORCEMENT_OS_WINDOWS_PNP,
    ENFORCEMENT_UNPRIVILEGED_POLICY_ONLY,
)


def test_parse_windows_pnp_device_ids():
    usb_parsed = parse_windows_pnp_id(r"USB\VID_0781&PID_5581\4C53000123456789")
    assert usb_parsed["vendor_id"] == "0781"
    assert usb_parsed["product_id"] == "5581"
    assert usb_parsed["serial"] == "4C53000123456789"

    stor_parsed = parse_windows_pnp_id(
        r"USBSTOR\DISK&VEN_KINGSTON&PROD_DATATRAVELER_3.0&REV_PMAP\60A44C4138F9&0"
    )
    assert stor_parsed["manufacturer"] == "KINGSTON"
    assert stor_parsed["product"] == "DATATRAVELER 3.0"
    assert stor_parsed["serial"] == "60A44C4138F9"

    # Windows-synthesized instance IDs containing '&' lack a real hardware USB serial
    no_serial = parse_windows_pnp_id(r"USB\VID_058F&PID_6387\6&2A8B1C4&0&3")
    assert no_serial["serial"] == ""


def test_windows_usb_detector_parses_cim_output_and_composite_siblings():
    mock_payload = [
        {
            "DeviceID": r"\\.\PHYSICALDRIVE1",
            "PNPDeviceID": r"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\4C530001999&0",
            "USBParentDeviceID": r"USB\VID_0781&PID_5581\4C530001999",
            "Manufacturer": "(Standard disk drives)",
            "Model": "SanDisk Ultra USB Device",
            "SerialNumber": "4C530001999",
            "Size": 64000000000,
            "DriveLetters": ["E:"],
            "SiblingClasses": ["USB", "DiskDrive"],
        },
        {
            "DeviceID": r"\\.\PHYSICALDRIVE2",
            "PNPDeviceID": r"USBSTOR\DISK&VEN_DUCK&PROD_COMPOSITE&REV_1.0\BAD999&0",
            "USBParentDeviceID": r"USB\VID_1D6B&PID_0104\BAD999",
            "Manufacturer": "(Standard disk drives)",
            "Model": "Composite Device",
            "SerialNumber": "BAD999",
            "Size": 2000000000,
            "DriveLetters": ["F:"],
            "SiblingClasses": ["USB", "DiskDrive", "HIDClass"],
        },
    ]

    detector = WindowsUSBDetector(
        runner=lambda _s: subprocess.CompletedProcess(
            ["powershell"], 0, stdout=json.dumps(mock_payload), stderr=""
        )
    )
    devices = detector.get_connected_devices()

    assert len(devices) == 2
    assert devices[0]["vendor_id"] == "0781"
    assert devices[0]["mount_point"] == "E:"
    assert devices[0]["interface_classes"] == ["08"]
    assert devices[1]["interface_classes"] == ["03", "08"]


def test_windows_controller_distinguishes_pnp_success_from_access_denied():
    dev = DeviceRecord(
        fingerprint="b" * 64,
        vendor_id="0781",
        product_id="5581",
        serial="4C530001999",
        bus_port=r"USB\VID_0781&PID_5581\4C530001999",
        platform="windows",
        source="hardware",
    )

    ok_mgr = WindowsDevicePolicyManager(
        runner=lambda _s: subprocess.CompletedProcess(["powershell"], 0, stdout="", stderr="")
    )
    ctrl_ok = WindowsUSBController(policy_manager=ok_mgr)
    res_block = ctrl_ok.block_device(dev)
    assert res_block.enforced_at_os_level is True
    assert res_block.mode == ENFORCEMENT_OS_WINDOWS_PNP

    denied_mgr = WindowsDevicePolicyManager(
        runner=lambda _s: subprocess.CompletedProcess(
            ["powershell"], 1, stdout="", stderr="Access is denied."
        )
    )
    ctrl_denied = WindowsUSBController(policy_manager=denied_mgr)
    res_unpriv = ctrl_denied.block_device(dev)
    assert res_unpriv.enforced_at_os_level is False
    assert res_unpriv.mode == ENFORCEMENT_UNPRIVILEGED_POLICY_ONLY


def test_windows_defender_kernel_block_error_is_recorded_as_malware(
    tmp_path: Path, monkeypatch
):
    sample = tmp_path / "locked_by_defender.bin"
    sample.write_bytes(b"placeholder")

    def raise_virus_infected(*_args, **_kwargs):
        err = OSError(22, "Operation did not complete because the file contains a virus")
        err.winerror = 225  # type: ignore[attr-defined]
        raise err

    monkeypatch.setattr(Path, "open", raise_virus_infected)
    scanner = MalwareScanner()
    finding = scanner._check_static_signatures(sample)

    assert finding is not None
    assert finding.category == "malware"
    assert finding.threat_name == "WindowsDefender.KernelBlocked.Malware"

"""Unit tests for Linux USB detection, USBGuard integration, and honest OS enforcement."""

import os
import subprocess
from pathlib import Path

from usb_guardian.database.models import DeviceRecord
from usb_guardian.platforms.linux.linux_device_info import (
    collect_usb_sysfs_details,
    find_mount_for_disk,
    get_block_mounts,
)
from usb_guardian.platforms.linux.usb_controller import LinuxUSBController
from usb_guardian.platforms.linux.usb_detector import USBDetector
from usb_guardian.platforms.linux.usbguard_manager import USBGuardManager
from usb_guardian.utils.constants import (
    ENFORCEMENT_OS_SYSFS,
    ENFORCEMENT_OS_USBGUARD,
    ENFORCEMENT_UNPRIVILEGED_POLICY_ONLY,
)


class FakeUdevDevice:
    def __init__(self, props: dict[str, str], device_node: str, parent_sys_path: str | None = None):
        self._props = props
        self.device_node = device_node
        self.sys_name = Path(device_node).name
        self._parent_sys_path = parent_sys_path

    def get(self, key: str):
        return self._props.get(key)

    def find_parent(self, subsystem: str, devtype: str):
        if self._parent_sys_path and subsystem == "usb" and devtype == "usb_device":
            obj = type("ParentUSB", (), {"sys_path": self._parent_sys_path})()
            return obj
        return None


class FakeUdevContext:
    def __init__(self, devices):
        self._devices = devices

    def list_devices(self, **_kwargs):
        return self._devices


def test_linux_usb_detector_filters_non_usb_and_extracts_interfaces(tmp_path: Path):
    usb_sys = tmp_path / "2-1"
    usb_sys.mkdir()
    (usb_sys / "authorized").write_text("1\n", encoding="utf-8")
    (usb_sys / "idVendor").write_text("0781\n", encoding="utf-8")
    (usb_sys / "idProduct").write_text("5581\n", encoding="utf-8")
    # Use '_' on Windows NTFS where ':' is reserved for Alternate Data Streams
    sep = "_" if os.name == "nt" else ":"
    iface0 = usb_sys / f"2-1{sep}1.0"
    iface0.mkdir()
    (iface0 / "bInterfaceClass").write_text("08\n", encoding="utf-8")

    nvme_disk = FakeUdevDevice({"ID_BUS": "pci"}, "/dev/nvme0n1")
    usb_disk = FakeUdevDevice(
        {
            "ID_BUS": "usb",
            "ID_VENDOR_ID": "0781",
            "ID_MODEL_ID": "5581",
            "ID_VENDOR": "SanDisk",
            "ID_MODEL": "Ultra",
            "ID_SERIAL_SHORT": "4C53000111222",
        },
        "/dev/sdb",
        parent_sys_path=str(usb_sys),
    )

    detector = USBDetector(context=FakeUdevContext([nvme_disk, usb_disk]))
    found = detector.get_connected_devices()

    assert len(found) == 1
    assert found[0]["device_node"] == "/dev/sdb"
    assert found[0]["vendor_id"] == "0781"
    assert found[0]["bus_port"] == "2-1"
    assert found[0]["interface_classes"] == ["08"]


def test_proc_mounts_and_sysfs_composite_detection(tmp_path: Path):
    mounts_file = tmp_path / "mounts"
    mounts_file.write_text(
        "/dev/sda1 / ext4 rw 0 0\n/dev/sdb1 /media/kali/KINGSTON\\040DRIVE vfat rw 0 0\n",
        encoding="utf-8",
    )
    mounts = get_block_mounts(mounts_file)
    assert find_mount_for_disk("/dev/sdb", mounts) == "/media/kali/KINGSTON DRIVE"

    comp = tmp_path / "1-4"
    comp.mkdir()
    sep = "_" if os.name == "nt" else ":"
    for idx, cls_code in enumerate(("08", "03")):
        sub = comp / f"1-4{sep}1.{idx}"
        sub.mkdir()
        (sub / "bInterfaceClass").write_text(f"{cls_code}\n", encoding="utf-8")
    details = collect_usb_sysfs_details(comp)
    assert details["interface_classes"] == ["03", "08"]


def test_usbguard_manager_and_honest_linux_controller(tmp_path: Path):
    sample_list = (
        '1: allow id 1d6b:0002 serial "0000:00:14.0" name "xHCI Host Controller" with-interface 09:00:00\n'
        '4: block id 0951:1666 serial "KT9988" name "DataTraveler" via-port "2-1" with-interface 08:06:50\n'
    )
    calls = []

    def fake_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        if cmd == ["usbguard", "list-devices"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=sample_list, stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="OK", stderr="")

    ug = USBGuardManager(runner=fake_runner)
    assert ug.is_available() is True
    rule_id = ug.find_matching_rule_id("0951", "1666", serial="KT9988")
    assert rule_id == "4"

    dev = DeviceRecord(
        fingerprint="a" * 64,
        vendor_id="0951",
        product_id="1666",
        serial="KT9988",
        bus_port="2-1",
        source="hardware",
    )
    controller = LinuxUSBController(usbguard=ug, sysfs_usb_root=tmp_path)
    res = controller.allow_device(dev, permanent=True)
    assert res.enforced_at_os_level is True
    assert res.mode == ENFORCEMENT_OS_USBGUARD

    # Verify honest reporting when neither USBGuard nor sysfs root access is available
    unavailable_ug = USBGuardManager(
        runner=lambda c: subprocess.CompletedProcess(c, 1, stdout="", stderr="IPC error")
    )
    unpriv_ctrl = LinuxUSBController(usbguard=unavailable_ug, sysfs_usb_root=tmp_path)
    blocked_res = unpriv_ctrl.block_device(dev)
    assert blocked_res.enforced_at_os_level is False
    assert blocked_res.mode == ENFORCEMENT_UNPRIVILEGED_POLICY_ONLY

    # Verify sysfs fallback when writable port exists
    port_dir = tmp_path / "2-1"
    port_dir.mkdir()
    auth_file = port_dir / "authorized"
    auth_file.write_text("1\n", encoding="utf-8")
    sysfs_res = unpriv_ctrl.block_device(dev)
    assert sysfs_res.enforced_at_os_level is True
    assert sysfs_res.mode == ENFORCEMENT_OS_SYSFS
    assert auth_file.read_text(encoding="utf-8").strip() == "0"

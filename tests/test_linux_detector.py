"""Unit tests for Linux USB detection (including pre-/dev/sdb locked USB devices),
binary USB descriptors, real-time monitor transitions, and honest OS enforcement."""

import os
import subprocess
from pathlib import Path

from usb_guardian.database.models import DeviceRecord
from usb_guardian.platforms.linux.linux_device_info import (
    collect_usb_sysfs_details,
    find_mount_for_disk,
    get_block_mounts,
    parse_usb_binary_descriptors,
)
from usb_guardian.platforms.linux.usb_controller import LinuxUSBController
from usb_guardian.platforms.linux.usb_detector import USBDetector
from usb_guardian.platforms.linux.usb_monitor import LinuxUSBMonitor
from usb_guardian.platforms.linux.usbguard_manager import USBGuardManager
from usb_guardian.utils.constants import (
    ENFORCEMENT_OS_SYSFS,
    ENFORCEMENT_OS_USBGUARD,
    ENFORCEMENT_UNPRIVILEGED_POLICY_ONLY,
)


class FakeUdevDevice:
    def __init__(
        self,
        props: dict[str, str],
        device_node: str = "",
        parent_sys_path: str | None = None,
        subsystem: str = "block",
        sys_path: str | None = None,
        sys_name: str | None = None,
    ):
        self._props = props
        self.device_node = device_node
        self.subsystem = subsystem
        self.sys_path = sys_path
        self.sys_name = sys_name or (Path(device_node).name if device_node else "")
        self._parent_sys_path = parent_sys_path

    def get(self, key: str):
        return self._props.get(key)

    def find_parent(self, subsystem: str, devtype: str):
        if self._parent_sys_path and subsystem == "usb" and devtype == "usb_device":
            obj = type("ParentUSB", (), {"sys_path": self._parent_sys_path})()
            return obj
        return None


class FakeUdevContext:
    def __init__(self, block_devices=None, usb_devices=None):
        self._block_devices = block_devices or []
        self._usb_devices = usb_devices or []

    def list_devices(self, **kwargs):
        if kwargs.get("subsystem") == "usb":
            return self._usb_devices
        return self._block_devices


def _make_usb_descriptors(interface_classes: list[int], dev_class: int = 0x00) -> bytes:
    """Build valid USB 2.0 binary Device + Configuration + Interface descriptors."""
    # 18-byte Device Descriptor (bLength=18, bDescriptorType=0x01, bDeviceClass at byte 4)
    dev_desc = bytearray(18)
    dev_desc[0] = 18
    dev_desc[1] = 0x01
    dev_desc[4] = dev_class

    # 9-byte Configuration Descriptor (bLength=9, bDescriptorType=0x02)
    cfg_desc = bytearray([9, 0x02, 9 + 9 * len(interface_classes), 0x00, len(interface_classes), 1, 0, 0x80, 50])

    # 9-byte Interface Descriptors (bLength=9, bDescriptorType=0x04, bInterfaceClass at byte 5)
    iface_bytes = bytearray()
    for idx, cls_code in enumerate(interface_classes):
        iface_bytes.extend([9, 0x04, idx, 0, 2, cls_code, 0x06, 0x50, 0])

    return bytes(dev_desc + cfg_desc + iface_bytes)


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

    detector = USBDetector(context=FakeUdevContext(block_devices=[nvme_disk, usb_disk]))
    found = detector.get_connected_devices()

    assert len(found) == 1
    assert found[0]["device_node"] == "/dev/sdb"
    assert found[0]["vendor_id"] == "0781"
    assert found[0]["bus_port"] == "2-1"
    assert found[0]["interface_classes"] == ["08"]
    assert found[0]["blocked_pre_sdb"] is False


def test_pre_sdb_locked_pendrive_and_badusb_detected_via_binary_descriptors(tmp_path: Path):
    """When authorized=0 stops a pendrive BEFORE /dev/sdb or 2-1:1.0 folders exist,
    USBDetector still identifies Mass Storage (08h) and BadUSB (03h+08h) from binary descriptors
    while ignoring pure HID keyboards (03h)."""
    # 1. Locked normal pendrive (authorized=0, NO child interface folders, NO /dev/sdb!)
    pendrive_sys = tmp_path / "1-2"
    pendrive_sys.mkdir()
    (pendrive_sys / "authorized").write_text("0\n", encoding="utf-8")
    (pendrive_sys / "idVendor").write_text("0951\n", encoding="utf-8")
    (pendrive_sys / "idProduct").write_text("1666\n", encoding="utf-8")
    (pendrive_sys / "manufacturer").write_text("Kingston\n", encoding="utf-8")
    (pendrive_sys / "product").write_text("DataTraveler\n", encoding="utf-8")
    (pendrive_sys / "serial").write_text("KT00998877\n", encoding="utf-8")
    (pendrive_sys / "descriptors").write_bytes(_make_usb_descriptors([0x08]))

    # 2. Locked BadUSB composite device (03h HID + 08h Mass Storage, authorized=0)
    badusb_sys = tmp_path / "1-3"
    badusb_sys.mkdir()
    (badusb_sys / "authorized").write_text("0\n", encoding="utf-8")
    (badusb_sys / "idVendor").write_text("1d6b\n", encoding="utf-8")
    (badusb_sys / "idProduct").write_text("0104\n", encoding="utf-8")
    (badusb_sys / "serial").write_text("DUCKY001\n", encoding="utf-8")
    (badusb_sys / "descriptors").write_bytes(_make_usb_descriptors([0x03, 0x08]))

    # 3. Pure HID keyboard (03h only) — must NOT be treated as USB storage
    kbd_sys = tmp_path / "1-4"
    kbd_sys.mkdir()
    (kbd_sys / "authorized").write_text("1\n", encoding="utf-8")
    (kbd_sys / "idVendor").write_text("046d\n", encoding="utf-8")
    (kbd_sys / "idProduct").write_text("c31c\n", encoding="utf-8")
    (kbd_sys / "descriptors").write_bytes(_make_usb_descriptors([0x03]))

    assert parse_usb_binary_descriptors((badusb_sys / "descriptors").read_bytes()) == ["03", "08"]

    usb_nodes = [
        FakeUdevDevice({}, subsystem="usb", sys_path=str(pendrive_sys), sys_name="1-2"),
        FakeUdevDevice({}, subsystem="usb", sys_path=str(badusb_sys), sys_name="1-3"),
        FakeUdevDevice({}, subsystem="usb", sys_path=str(kbd_sys), sys_name="1-4"),
    ]
    detector = USBDetector(context=FakeUdevContext(block_devices=[], usb_devices=usb_nodes))
    found = detector.get_connected_devices()

    assert len(found) == 2
    by_port = {d["bus_port"]: d for d in found}

    assert by_port["1-2"]["device_node"] == ""
    assert by_port["1-2"]["blocked_pre_sdb"] is True
    assert by_port["1-2"]["kernel_authorized"] is False
    assert by_port["1-2"]["interface_classes"] == ["08"]

    assert by_port["1-3"]["blocked_pre_sdb"] is True
    assert by_port["1-3"]["interface_classes"] == ["03", "08"]


def test_monitor_emits_on_pre_sdb_arrival_and_post_authorization_mount():
    """Verify LinuxUSBMonitor fires when blocked pre-/dev/sdb AND again when /dev/sdb mounts."""
    snapshots = [
        # Step 1: Plugged in, held at authorized=0 before /dev/sdb exists
        [
            {
                "bus_port": "2-1",
                "device_node": "",
                "mount_point": "",
                "kernel_authorized": False,
                "vendor_id": "0951",
                "product_id": "1666",
                "serial": "KT123456",
            }
        ],
        # Step 2: Admin clicks Authorize -> /dev/sdb created and mounted at /media/kali/USB
        [
            {
                "bus_port": "2-1",
                "device_node": "/dev/sdb",
                "mount_point": "/media/kali/USB",
                "kernel_authorized": True,
                "vendor_id": "0951",
                "product_id": "1666",
                "serial": "KT123456",
            }
        ],
        # Step 3: Unplugged
        [],
    ]

    class StubDetector:
        context = None

        def get_connected_devices(self):
            return snapshots.pop(0)

    events = []
    monitor = LinuxUSBMonitor(
        callback=lambda action, info: events.append((action, info.get("device_node"), info.get("mount_point"))),
        detector=StubDetector(),  # type: ignore[arg-type]
    )
    monitor._reconcile_snapshot()
    monitor._reconcile_snapshot()
    monitor._reconcile_snapshot()

    assert events == [
        ("add", "", ""),
        ("add", "/dev/sdb", "/media/kali/USB"),
        ("remove", "/dev/sdb", "/media/kali/USB"),
    ]


def test_proc_mounts_and_sysfs_composite_detection(tmp_path: Path):
    mounts_file = tmp_path / "mounts"
    mounts_file.write_text(
        "/dev/sdaa1 /mnt/wrong ext4 rw 0 0\n"
        "/dev/sda1 / ext4 rw 0 0\n"
        "/dev/sdb1 /media/kali/KINGSTON\\040DRIVE vfat rw 0 0\n",
        encoding="utf-8",
    )
    mounts = get_block_mounts(mounts_file)
    assert find_mount_for_disk("/dev/sda", mounts) == "/"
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


def test_privileged_enforcer_auto_gate_unlocks_pure_hid_and_holds_pendrives(tmp_path: Path):
    """Regression check: sysfs auto-gate unlocks pure HID keyboards (03h) while keeping
    Mass Storage (08h) and BadUSB (03h+08h) locked at authorized=0."""
    from scripts.privileged_enforcer import _auto_gate_sysfs_port

    kbd_dir = tmp_path / "1-1"
    kbd_dir.mkdir()
    (kbd_dir / "authorized").write_text("0\n", encoding="utf-8")
    (kbd_dir / "descriptors").write_bytes(_make_usb_descriptors([0x03]))

    usb_dir = tmp_path / "1-2"
    usb_dir.mkdir()
    (usb_dir / "authorized").write_text("0\n", encoding="utf-8")
    (usb_dir / "descriptors").write_bytes(_make_usb_descriptors([0x08]))

    badusb_dir = tmp_path / "1-3"
    badusb_dir.mkdir()
    (badusb_dir / "authorized").write_text("0\n", encoding="utf-8")
    (badusb_dir / "descriptors").write_bytes(_make_usb_descriptors([0x03, 0x08]))

    assert _auto_gate_sysfs_port("1-1", sysfs_root=tmp_path) == 0
    assert (kbd_dir / "authorized").read_text(encoding="utf-8").strip() == "1"

    assert _auto_gate_sysfs_port("1-2", sysfs_root=tmp_path) == 0
    assert (usb_dir / "authorized").read_text(encoding="utf-8").strip() == "0"

    assert _auto_gate_sysfs_port("1-3", sysfs_root=tmp_path) == 0
    assert (badusb_dir / "authorized").read_text(encoding="utf-8").strip() == "0"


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

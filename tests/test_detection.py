"""Detection: sysfs parsing, polling diffing, simulated injection, udev fallback.

The real udev/pyudev path is exercised with a fake monitor object so the test
proves our event handling and filtering, not pyudev itself. Real hardware
behaviour is covered by docs/MANUAL_TEST_PLAN.md.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from conftest import make_device

from usbguardian.core.config import DetectorConfig
from usbguardian.core.fingerprint import compute_fingerprint
from usbguardian.linux import sysfs
from usbguardian.linux.detector import (
    DetectionEvent,
    PollingDetector,
    SimulatedDetector,
    UdevDetector,
    build_detector,
)
from usbguardian.linux.sysfs import BlockDeviceResolver, SysfsResolver


def write(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value + "\n", encoding="utf-8")


@pytest.fixture
def fake_sys(tmp_path: Path) -> Path:
    """A miniature /sys tree with one storage device and one keyboard."""

    root = tmp_path / "sys"
    storage = root / "bus/usb/devices/1-1.2"
    write(storage / "idVendor", "0781")
    write(storage / "idProduct", "5567")
    write(storage / "serial", "4C530001230509116391")
    write(storage / "manufacturer", "SanDisk")
    write(storage / "product", "Cruzer Blade")
    write(storage / "bcdDevice", "0100")
    write(storage / "busnum", "1")
    write(storage / "devnum", "7")
    write(storage / "1-1.2:1.0/bInterfaceClass", "08")
    write(storage / "1-1.2:1.0/bInterfaceSubClass", "06")
    write(storage / "1-1.2:1.0/bInterfaceProtocol", "50")

    keyboard = root / "bus/usb/devices/1-1.3"
    write(keyboard / "idVendor", "046d")
    write(keyboard / "idProduct", "c31c")
    write(keyboard / "bcdDevice", "0100")
    write(keyboard / "busnum", "1")
    write(keyboard / "devnum", "8")
    write(keyboard / "1-1.3:1.0/bInterfaceClass", "03")
    write(keyboard / "1-1.3:1.0/bInterfaceSubClass", "01")
    write(keyboard / "1-1.3:1.0/bInterfaceProtocol", "01")

    # A root hub entry must be skipped entirely.
    write(root / "bus/usb/devices/usb1/idVendor", "1d6b")
    write(root / "bus/usb/devices/usb1/idProduct", "0002")
    return root


def test_sysfs_resolver_reads_identity_and_interfaces(fake_sys):
    resolver = SysfsResolver(root=fake_sys)
    devices = resolver.scan()
    assert len(devices) == 2
    storage = next(d for d in devices if d.vendor_id == "0781")
    assert storage.product == "Cruzer Blade"
    assert storage.serial == "4C530001230509116391"
    assert storage.devnode == "/dev/bus/usb/001/007"
    assert storage.port_path == "1-1.2"
    assert storage.is_storage and not storage.is_hid
    keyboard = next(d for d in devices if d.vendor_id == "046d")
    assert keyboard.is_keyboard and not keyboard.is_storage


def test_sysfs_root_hubs_are_not_reported(fake_sys):
    resolver = SysfsResolver(root=fake_sys)
    assert all(d.vendor_id != "1d6b" for d in resolver.scan())


def test_missing_sysfs_tree_is_not_fatal(tmp_path):
    resolver = SysfsResolver(root=tmp_path / "nothing")
    assert resolver.available() is False
    assert resolver.scan() == []


def test_block_device_resolver_finds_usb_disks(tmp_path):
    root = tmp_path / "sys"
    block = root / "devices/pci0000:00/usb1/1-1/1-1:1.0/host4/target4:0:0/4:0:0:0/block/sdb"
    block.mkdir(parents=True)
    (block / "size").write_text("204800\n")
    (root / "block").mkdir(parents=True)
    (root / "block/sdb").symlink_to(block)
    (root / "block/loop0").mkdir()
    mounts = tmp_path / "mounts"
    mounts.write_text("/dev/sdb1 /media/user/USBSTICK vfat rw 0 0\n", encoding="utf-8")
    resolver = BlockDeviceResolver(root=root, proc_mounts=mounts)
    found = resolver.usb_storage_block_devices()
    assert [item["block_device"] for item in found] == ["sdb"]
    # Only the partition is mounted; the whole-disk entry reports that mount.
    assert found[0]["mount_point"] == "/media/user/USBSTICK"
    assert found[0]["size_bytes"] == 204800 * 512
    assert resolver.mounts()["/dev/sdb1"] == "/media/user/USBSTICK"


def test_polling_detector_reports_additions_and_removals():
    config = DetectorConfig(use_udev=False, poll_interval_seconds=0.05)
    resolver = sysfs.SysfsResolver(root="/nonexistent")
    device_a = make_device()
    device_b = make_device(vid="1a40", pid="0101", serial=None, classes=("09",), port_path="1-1")
    state = {"devices": [device_a]}
    resolver.scan = lambda: list(state["devices"])  # type: ignore[method-assign]

    detector = PollingDetector(config, resolver=resolver)
    events: list[DetectionEvent] = []
    detector.on_connect(lambda device, event: events.append(event))
    detector.on_disconnect(lambda device, event: events.append(event))
    detector.start()
    try:
        time.sleep(0.25)
        state["devices"] = [device_a, device_b]
        time.sleep(0.35)
        state["devices"] = [device_b]
        time.sleep(0.35)
    finally:
        detector.stop()
    actions = [(e.action, e.device.vendor_id) for e in events]
    assert ("connected", "1a40") in actions
    assert ("disconnected", "0781") in actions
    assert all(e.source == "poll" for e in events)


def test_simulated_detector_marks_devices_and_reports_source():
    detector = SimulatedDetector(DetectorConfig(allow_simulation=True))
    seen: list[DetectionEvent] = []
    detector.on_connect(lambda device, event: seen.append(event))
    detector.on_disconnect(lambda device, event: seen.append(event))
    device = make_device()
    event = detector.inject(device)
    assert event.source == "simulated"
    assert event.device.simulated is True
    assert event.fingerprint == compute_fingerprint(device).value
    detector.eject(device)
    assert [e.action for e in seen] == ["connected", "disconnected"]
    assert "simulated" in detector.mode


def test_build_detector_selects_simulation_only_when_enabled():
    assert isinstance(build_detector(DetectorConfig(allow_simulation=True)), SimulatedDetector)
    assert isinstance(build_detector(DetectorConfig(allow_simulation=False)), UdevDetector)


class _FakeUdevDevice:
    def __init__(self, action, sys_path, devtype="usb_device"):
        self.action = action
        self.sys_path = str(sys_path)
        self._devtype = devtype

    def get(self, key, default=None):
        return self._devtype if key == "DEVTYPE" else default


class _FakeMonitor:
    """Returns queued events, then asks the detector to stop (a None forever
    would spin the real loop, exactly as nothing would in production if the
    monitor stopped delivering events)."""

    def __init__(self, events, on_exhausted=None):
        self._events = list(events)
        self._on_exhausted = on_exhausted

    def poll(self, timeout=None):
        if self._events:
            return self._events.pop(0)
        if self._on_exhausted is not None:
            self._on_exhausted()
        return None


def test_udev_detector_handles_add_remove_and_ignores_interfaces(fake_sys):
    resolver = SysfsResolver(root=fake_sys)
    detector = UdevDetector(DetectorConfig(), resolver=resolver)
    storage_path = fake_sys / "bus/usb/devices/1-1.2"
    detector._monitor = _FakeMonitor(  # noqa: SLF001 - injecting the fake monitor
        [
            _FakeUdevDevice("add", storage_path),
            _FakeUdevDevice("add", storage_path, devtype="usb_interface"),  # must be ignored
            _FakeUdevDevice("remove", storage_path),
        ],
        on_exhausted=detector._stop.set,  # noqa: SLF001
    )
    seen: list[DetectionEvent] = []
    detector.on_connect(lambda device, event: seen.append(event))
    detector.on_disconnect(lambda device, event: seen.append(event))
    detector._running = True  # noqa: SLF001
    detector._run_udev(detector._monitor)  # noqa: SLF001
    assert [(e.action, e.device.vendor_id) for e in seen] == [
        ("connected", "0781"),
        ("disconnected", "0781"),
    ]
    assert all(e.source == "udev" for e in seen)


def test_udev_detector_falls_back_to_polling_without_pyudev(monkeypatch):
    config = DetectorConfig(use_udev=True, poll_interval_seconds=0.05)
    detector = UdevDetector(config, resolver=SysfsResolver(root="/nonexistent"))

    def boom():
        raise RuntimeError("no netlink in this container")

    monkeypatch.setattr(detector, "_build_monitor", boom)
    detector.start()
    try:
        assert "udev unavailable" in detector.mode
        assert detector.running
    finally:
        detector.stop()


def test_detector_callback_errors_do_not_stop_the_monitor():
    detector = SimulatedDetector(DetectorConfig(allow_simulation=True))
    detector.on_connect(lambda device, event: (_ for _ in ()).throw(RuntimeError("bad listener")))
    received: list[DetectionEvent] = []
    detector.on_connect(lambda device, event: received.append(event))
    detector.inject(make_device())
    assert len(received) == 1

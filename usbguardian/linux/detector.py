"""Real-time USB connection/disconnection detection.

Primary path: udev via ``pyudev`` (netlink, no root needed for monitoring).
Fallback path: polling ``/sys/bus/usb/devices`` every ``poll_interval_seconds``.

Both paths produce the same callbacks, so the rest of the application does not
care which one is active. Each callback event says which source produced it, and
the UI displays it, because a polling detector can miss devices that are
plugged in and removed between two polls (a real limitation, stated in the docs).
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from typing import Any, Callable, Protocol

from usbguardian.core.config import DetectorConfig
from usbguardian.core.fingerprint import compute_fingerprint
from usbguardian.core.models import USBDevice
from usbguardian.linux.sysfs import SysfsResolver

log = logging.getLogger(__name__)

DeviceCallback = Callable[[USBDevice, "DetectionEvent"], None]


@dataclass
class DetectionEvent:
    action: str  # "connected" | "disconnected"
    device: USBDevice
    source: str  # "udev" | "poll" | "simulated"
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            self.fingerprint = compute_fingerprint(self.device).value

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "source": self.source,
            "fingerprint": self.fingerprint,
            "device": self.device.to_dict(),
        }


class Detector(Protocol):
    name: str

    def start(self) -> None: ...

    def stop(self) -> None: ...

    @property
    def running(self) -> bool: ...

    @property
    def mode(self) -> str: ...


class BaseDetector:
    name = "base"

    def __init__(self, config: DetectorConfig):
        self.config = config
        self._on_connect: list[DeviceCallback] = []
        self._on_disconnect: list[DeviceCallback] = []
        self._running = False

    def on_connect(self, callback: DeviceCallback) -> None:
        self._on_connect.append(callback)

    def on_disconnect(self, callback: DeviceCallback) -> None:
        self._on_disconnect.append(callback)

    @property
    def running(self) -> bool:
        return self._running

    @property
    def mode(self) -> str:
        raise NotImplementedError

    def _emit(self, event: DetectionEvent) -> None:
        callbacks = self._on_connect if event.action == "connected" else self._on_disconnect
        for callback in callbacks:
            try:
                callback(event.device, event)
            except Exception:  # noqa: BLE001 - a listener must not kill the monitor
                log.exception("device callback failed for %s", event.fingerprint)

    def start(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def stop(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError


class UdevDetector(BaseDetector):
    """pyudev monitor in a background thread with automatic fallback."""

    name = "udev"

    def __init__(self, config: DetectorConfig, *, resolver: SysfsResolver | None = None, context: Any = None):
        super().__init__(config)
        self.resolver = resolver or SysfsResolver()
        self._context = context
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._monitor = None
        self._fallback_reason: str | None = None

    @property
    def mode(self) -> str:
        if self._fallback_reason:
            return f"poll (udev unavailable: {self._fallback_reason})"
        return "udev"

    def _build_monitor(self):
        import pyudev  # imported lazily so the package works without pyudev

        context = self._context or pyudev.Context()
        monitor = pyudev.Monitor.from_netlink(context)
        monitor.filter_by(subsystem="usb")
        return monitor

    def _device_from_udev(self, udev_device) -> USBDevice | None:
        sysfs_path = udev_device.sys_path
        if not sysfs_path:
            return None
        return self.resolver.read_device(sysfs_path)

    def _run_udev(self, monitor) -> None:
        while not self._stop.is_set():
            try:
                udev_device = monitor.poll(timeout=1.0)
            except (OSError, ValueError):
                log.warning("udev monitor poll failed; switching to polling")
                self._fallback_reason = "monitor error"
                return
            if udev_device is None:
                continue
            action = udev_device.action
            if action not in ("add", "remove"):
                continue
            device = self._device_from_udev(udev_device)
            if device is None:
                continue
            if udev_device.get("DEVTYPE") not in (None, "usb_device"):
                # Interface events (usb_interface) never add a device node; the
                # parent usb_device event always fires as well.
                continue
            event = DetectionEvent("connected" if action == "add" else "disconnected", device, "udev")
            self._emit(event)

    def _run_poll(self) -> None:
        previous: dict[str, USBDevice] = {}
        # Seed with the current state so we do not report every attached device
        # as newly connected on start.
        for device in self.resolver.scan():
            previous[compute_fingerprint(device).value] = device
        while not self._stop.wait(self.config.poll_interval_seconds):
            current: dict[str, USBDevice] = {}
            for device in self.resolver.scan():
                current[compute_fingerprint(device).value] = device
            for key, device in current.items():
                if key not in previous:
                    self._emit(DetectionEvent("connected", device, "poll"))
            for key, device in previous.items():
                if key not in current:
                    device.connected = False
                    self._emit(DetectionEvent("disconnected", device, "poll"))
            previous = current

    def start(self) -> None:
        if self._running:
            return
        self._stop.clear()
        if self.config.use_udev:
            try:
                self._monitor = self._build_monitor()
                self._thread = threading.Thread(target=self._run_udev, args=(self._monitor,), name="usbg-udev", daemon=True)
            except Exception as exc:  # noqa: BLE001 - missing pyudev / no netlink in container
                log.warning("udev unavailable (%s); falling back to polling", exc)
                self._fallback_reason = str(exc)
                self._thread = threading.Thread(target=self._run_poll, name="usbg-poll", daemon=True)
        else:
            self._fallback_reason = "disabled in configuration"
            self._thread = threading.Thread(target=self._run_poll, name="usbg-poll", daemon=True)
        self._thread.start()
        self._running = True

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._thread = None
        self._running = False


class PollingDetector(BaseDetector):
    """Explicit polling detector (used for tests and for hosts without netlink)."""

    name = "poll"

    def __init__(self, config: DetectorConfig, *, resolver: SysfsResolver | None = None):
        super().__init__(config)
        self.resolver = resolver or SysfsResolver()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    @property
    def mode(self) -> str:
        return f"poll ({self.config.poll_interval_seconds:g}s interval)"

    def _run(self) -> None:
        previous: dict[str, USBDevice] = {compute_fingerprint(d).value: d for d in self.resolver.scan()}
        while not self._stop.wait(self.config.poll_interval_seconds):
            current: dict[str, USBDevice] = {compute_fingerprint(d).value: d for d in self.resolver.scan()}
            for key, device in current.items():
                if key not in previous:
                    self._emit(DetectionEvent("connected", device, "poll"))
            for key, device in previous.items():
                if key not in current:
                    device.connected = False
                    self._emit(DetectionEvent("disconnected", device, "poll"))
            previous = current

    def start(self) -> None:
        if self._running:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="usbg-poll", daemon=True)
        self._thread.start()
        self._running = True

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._thread = None
        self._running = False


class SimulatedDetector(BaseDetector):
    """Deterministic detector for demos, screenshots and automated tests.

    Devices injected here are always marked ``simulated=True`` and events carry
    ``source="simulated"``; the UI renders them with an explicit badge so they
    can never be confused with real hardware.
    """

    name = "simulated"

    def __init__(self, config: DetectorConfig):
        super().__init__(config)
        self._devices: list[USBDevice] = []

    @property
    def mode(self) -> str:
        return "simulated (no real hardware is being monitored)"

    def inject(self, device: USBDevice) -> DetectionEvent:
        device.simulated = True
        device.connected = True
        self._devices.append(device)
        event = DetectionEvent("connected", device, "simulated")
        self._emit(event)
        return event

    def eject(self, device: USBDevice) -> DetectionEvent:
        device.connected = False
        if device in self._devices:
            self._devices.remove(device)
        event = DetectionEvent("disconnected", device, "simulated")
        self._emit(event)
        return event

    def start(self) -> None:
        self._running = True

    def stop(self) -> None:
        self._running = False


def build_detector(config: DetectorConfig) -> BaseDetector:
    if config.allow_simulation:
        return SimulatedDetector(config)
    return UdevDetector(config)

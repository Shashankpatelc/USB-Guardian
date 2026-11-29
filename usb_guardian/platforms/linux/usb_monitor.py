"""Real-time Linux USB monitor watching BOTH pre-/dev/sdb USB bus and block events."""

from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Any, Callable

try:
    import pyudev
except ImportError:  # pragma: no cover
    pyudev = None  # type: ignore[assignment]

from usb_guardian.platforms.linux.usb_detector import USBDetector

logger = logging.getLogger(__name__)

MonitorCallback = Callable[[str, dict[str, Any]], None]


class LinuxUSBMonitor:
    """Monitors Linux udev events across BOTH ``usb`` and ``block`` subsystems.

    Why both subsystems are monitored:
    1. ``subsystem="usb"`` (``DEVTYPE="usb_device"``): Fires at ``0 ms`` when a pendrive
       is inserted — even when ``USBGuard`` or ``authorized_default=0`` blocks the device
       **before ``/dev/sdb`` is created**!
    2. ``subsystem="block"`` (``DEVTYPE="disk"`` / ``"partition"``): Fires after an
       administrator authorizes the pendrive so ``USBService`` learns its newly created
       ``/dev/sdX`` node and mount point and runs automated malware scanning.
    """

    def __init__(
        self,
        callback: MonitorCallback,
        detector: USBDetector | None = None,
        poll_interval: float = 2.5,
    ):
        self.callback = callback
        self.detector = detector or USBDetector()
        self.poll_interval = poll_interval
        self._observer: Any | None = None
        self._poll_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._known_devices: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()
        self.running = False
        self.mode = "stopped"

    @staticmethod
    def _device_key(info: dict[str, Any]) -> str:
        return str(
            info.get("bus_port")
            or info.get("device_node")
            or f"{info.get('vendor_id')}:{info.get('product_id')}:{info.get('serial')}"
        )

    def start(self) -> None:
        if self.running:
            return
        self._stop_event.clear()

        if pyudev is not None and self.detector.context is not None:
            try:
                monitor = pyudev.Monitor.from_netlink(self.detector.context)
                self._observer = pyudev.MonitorObserver(
                    monitor, callback=self._on_udev_event, name="usb-guardian-udev-monitor"
                )
                self._observer.daemon = True
                self._observer.start()
                # Also run lightweight mount/state sync thread so post-authorization mounts
                # (which happen via udisks2 after udev block add) trigger auto-scan promptly
                self._poll_thread = threading.Thread(
                    target=self._poll_loop, name="usb-guardian-linux-mount-sync", daemon=True
                )
                self._poll_thread.start()
                self.running = True
                self.mode = "netlink_udev+mount_sync"
                logger.info("Started Linux USB monitor (usb_device + block netlink + mount sync).")
                return
            except Exception as exc:
                logger.warning(
                    "pyudev netlink monitor unavailable (%s); falling back to polling.", exc
                )

        self._poll_thread = threading.Thread(
            target=self._poll_loop, name="usb-guardian-linux-poller", daemon=True
        )
        self._poll_thread.start()
        self.running = True
        self.mode = "polling"

    def stop(self) -> None:
        self._stop_event.set()
        if self._observer is not None:
            try:
                self._observer.stop()
            except Exception:
                pass
            self._observer = None
        if self._poll_thread is not None and self._poll_thread.is_alive():
            self._poll_thread.join(timeout=2.0)
        self.running = False
        self.mode = "stopped"

    def _on_udev_event(self, device: Any) -> None:
        subsystem = getattr(device, "subsystem", None)
        devtype = getattr(device, "device_type", None) or device.get("DEVTYPE")
        if subsystem == "usb" and devtype != "usb_device":
            return
        if subsystem == "block" and devtype not in ("disk", "partition"):
            return
        if subsystem not in ("usb", "block"):
            return

        action = getattr(device, "action", None)
        if action in ("add", "change", "bind"):
            self._reconcile_snapshot()
        elif action == "remove":
            self._reconcile_snapshot()

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._reconcile_snapshot()
            except Exception as exc:
                logger.debug("Linux USB reconciliation error: %s", exc)
            self._stop_event.wait(self.poll_interval)

    def _reconcile_snapshot(self) -> None:
        with self._lock:
            current_list = self.detector.get_connected_devices()
            current_map = {
                self._device_key(d): d for d in current_list if self._device_key(d)
            }

            for key, info in current_map.items():
                prev = self._known_devices.get(key)
                if prev is None:
                    self._known_devices[key] = info
                    self.callback("add", info)
                elif (
                    info.get("device_node") != prev.get("device_node")
                    or info.get("mount_point") != prev.get("mount_point")
                    or info.get("kernel_authorized") != prev.get("kernel_authorized")
                ):
                    # Device transitioned (e.g., authorized -> /dev/sdb created -> mounted!)
                    self._known_devices[key] = info
                    self.callback("add", info)

            for key in list(self._known_devices.keys()):
                if key not in current_map:
                    removed = self._known_devices.pop(key)
                    self.callback("remove", removed)

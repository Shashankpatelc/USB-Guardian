"""Real-time Linux USB connection and disconnection monitor."""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable

try:
    import pyudev
except ImportError:  # pragma: no cover
    pyudev = None  # type: ignore[assignment]

from usb_guardian.platforms.linux.usb_detector import USBDetector

logger = logging.getLogger(__name__)

MonitorCallback = Callable[[str, dict[str, Any]], None]


class LinuxUSBMonitor:
    """Monitors Linux udev block events for USB disk arrivals and removals.

    Uses ``pyudev.MonitorObserver`` when kernel netlink sockets are available,
    and automatically falls back to lightweight snapshot polling in container
    or restricted environments.
    """

    def __init__(
        self,
        callback: MonitorCallback,
        detector: USBDetector | None = None,
        poll_interval: float = 3.0,
    ):
        self.callback = callback
        self.detector = detector or USBDetector()
        self.poll_interval = poll_interval
        self._observer: Any | None = None
        self._poll_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._known_nodes: dict[str, dict[str, Any]] = {}
        self.running = False
        self.mode = "stopped"

    def start(self) -> None:
        if self.running:
            return
        self._stop_event.clear()

        if pyudev is not None and self.detector.context is not None:
            try:
                monitor = pyudev.Monitor.from_netlink(self.detector.context)
                monitor.filter_by(subsystem="block", device_type="disk")
                self._observer = pyudev.MonitorObserver(
                    monitor, callback=self._on_udev_event, name="usb-guardian-udev-monitor"
                )
                self._observer.daemon = True
                self._observer.start()
                self.running = True
                self.mode = "netlink_udev"
                logger.info("Started Linux USB monitor using pyudev netlink observer.")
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
        action = getattr(device, "action", None)
        if action not in ("add", "remove", "change"):
            return
        if device.get("ID_BUS") != "usb" and action != "remove":
            return

        if action == "add":
            for dev_info in self.detector.get_connected_devices():
                if dev_info.get("device_node") == getattr(device, "device_node", None):
                    self._known_nodes[dev_info["device_node"]] = dev_info
                    self.callback("add", dev_info)
                    return
        elif action == "remove":
            node = getattr(device, "device_node", "") or ""
            previous = self._known_nodes.pop(node, None)
            payload = previous or {
                "device_node": node,
                "vendor_id": device.get("ID_VENDOR_ID") or "",
                "product_id": device.get("ID_MODEL_ID") or "",
                "serial": device.get("ID_SERIAL_SHORT") or "",
                "platform": "linux",
                "source": "hardware",
            }
            self.callback("remove", payload)

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                current = {
                    d["device_node"]: d
                    for d in self.detector.get_connected_devices()
                    if d.get("device_node")
                }
                for node, info in current.items():
                    if node not in self._known_nodes:
                        self._known_nodes[node] = info
                        self.callback("add", info)
                for node in list(self._known_nodes.keys()):
                    if node not in current:
                        removed = self._known_nodes.pop(node)
                        self.callback("remove", removed)
            except Exception as exc:
                logger.debug("Linux USB polling cycle error: %s", exc)
            self._stop_event.wait(self.poll_interval)

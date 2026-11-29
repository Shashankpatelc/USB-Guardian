"""Real-time Windows USB storage arrival and removal monitor."""

from __future__ import annotations

import logging
import threading
from typing import Any, Callable

from usb_guardian.platforms.windows.usb_detector import WindowsUSBDetector

logger = logging.getLogger(__name__)

MonitorCallback = Callable[[str, dict[str, Any]], None]


class WindowsUSBMonitor:
    """Monitors Windows USB storage device arrival and removal events."""

    def __init__(
        self,
        callback: MonitorCallback,
        detector: WindowsUSBDetector | None = None,
        poll_interval: float = 3.0,
    ):
        self.callback = callback
        self.detector = detector or WindowsUSBDetector()
        self.poll_interval = poll_interval
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._known_devices: dict[str, dict[str, Any]] = {}
        self.running = False
        self.mode = "stopped"

    def start(self) -> None:
        if self.running:
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._watch_loop, name="usb-guardian-windows-monitor", daemon=True
        )
        self._thread.start()
        self.running = True
        self.mode = "cim_polling"

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self.running = False
        self.mode = "stopped"

    def _watch_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                active = {
                    (d.get("instance_id") or d.get("device_node", "")): d
                    for d in self.detector.get_connected_devices()
                    if d.get("instance_id") or d.get("device_node")
                }
                for key, info in active.items():
                    if key not in self._known_devices:
                        self._known_devices[key] = info
                        self.callback("add", info)
                for key in list(self._known_devices.keys()):
                    if key not in active:
                        removed = self._known_devices.pop(key)
                        self.callback("remove", removed)
            except Exception as exc:
                logger.debug("Windows USB monitor error: %s", exc)
            self._stop_event.wait(self.poll_interval)

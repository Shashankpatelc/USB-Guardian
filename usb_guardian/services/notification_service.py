"""Desktop and real-time dashboard notification service."""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
from collections import deque
from typing import Any

from usb_guardian.utils.helpers import utc_now_iso


class NotificationService:
    """Delivers security notifications to the web dashboard and optional OS desktop."""

    def __init__(self, enable_desktop: bool = True, max_items: int = 100):
        self.enable_desktop = enable_desktop
        self._items: deque[dict[str, Any]] = deque(maxlen=max_items)
        self._lock = threading.RLock()
        self._counter = 0

    def notify(
        self,
        title: str,
        message: str,
        severity: str = "info",
        fingerprint: str = "",
    ) -> dict[str, Any]:
        with self._lock:
            self._counter += 1
            entry = {
                "id": self._counter,
                "title": title,
                "message": message,
                "severity": severity,
                "fingerprint": fingerprint,
                "timestamp": utc_now_iso(),
            }
            self._items.appendleft(entry)

        if self.enable_desktop:
            self._try_desktop_notification(title, message, severity)
        return entry

    def list_recent(self, limit: int = 25) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._items)[:limit]

    @staticmethod
    def _try_desktop_notification(title: str, message: str, severity: str) -> None:
        # Only invoke notify-send on Linux when an active GUI display session exists
        if (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")) and shutil.which(
            "notify-send"
        ):
            urgency = "critical" if severity in ("high", "critical") else "normal"
            try:
                subprocess.run(
                    ["notify-send", "-u", urgency, f"USB Guardian: {title}", message],
                    capture_output=True,
                    timeout=3,
                    check=False,
                )
            except OSError:
                pass

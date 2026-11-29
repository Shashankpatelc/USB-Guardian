"""In-process pub/sub event bus and persistent device event coordinator."""

from __future__ import annotations

import logging
import threading
from collections import defaultdict
from typing import Any, Callable

from usb_guardian.database.models import DeviceEventRecord
from usb_guardian.database.repository import Repository

logger = logging.getLogger(__name__)

EventCallback = Callable[[str, dict[str, Any]], None]


class EventManager:
    """Dispatches USB lifecycle and security events to registered subscribers."""

    def __init__(self, repository: Repository | None = None):
        self.repository = repository
        self._subscribers: dict[str, list[EventCallback]] = defaultdict(list)
        self._lock = threading.RLock()

    def subscribe(self, event_type: str, callback: EventCallback) -> None:
        """Subscribe *callback* to *event_type* (use '*' to receive all events)."""
        with self._lock:
            self._subscribers[event_type].append(callback)

    def emit(
        self,
        event_type: str,
        payload: dict[str, Any],
        persist: bool = False,
    ) -> None:
        """Publish *event_type* to subscribers and optionally store a ``DeviceEventRecord``."""
        if persist and self.repository and payload.get("fingerprint"):
            self.repository.add_device_event(
                DeviceEventRecord(
                    fingerprint=str(payload["fingerprint"]),
                    event_type=event_type,
                    platform=str(payload.get("platform") or "linux"),
                    device_node=str(payload.get("device_node") or ""),
                    decision_action=str(payload.get("decision_action") or ""),
                    enforcement_mode=str(payload.get("enforcement_mode") or ""),
                    enforced_at_os_level=bool(payload.get("enforced_at_os_level", False)),
                    latency_ms=float(payload.get("latency_ms", 0.0)),
                    details=str(payload.get("details") or ""),
                )
            )

        with self._lock:
            callbacks = list(self._subscribers.get(event_type, [])) + list(
                self._subscribers.get("*", [])
            )

        for callback in callbacks:
            try:
                callback(event_type, payload)
            except Exception as exc:  # pragma: no cover - defensive subscriber isolation
                logger.exception("Subscriber failed handling '%s': %s", event_type, exc)

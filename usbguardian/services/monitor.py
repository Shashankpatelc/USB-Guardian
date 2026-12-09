"""The USB monitor: detector -> policy pipeline -> optional auto-scan.

The monitor runs in a background thread inside the dashboard process (or as a
standalone ``usbguardian monitor`` process). It never calls privileged APIs: all
enforcement is explicit administrator action.

Auto-scan: when a device that policy *allows* is connected and a readable mount
appears, the monitor queues a scan. It waits briefly for the desktop environment
to mount the device, retries a few times, and gives up with a recorded event
rather than silently skipping. Scans run on a single worker thread so one slow
device cannot block detection.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from usbguardian.core.models import EventType, USBDevice
from usbguardian.database.repositories import EventRepository
from usbguardian.linux.detector import DetectionEvent, build_detector
from usbguardian.services.device_service import DeviceService
from usbguardian.services.scan_service import ScanService
from usbguardian.services.trust_service import TrustService

log = logging.getLogger(__name__)


@dataclass
class MonitorStats:
    started_at: str | None = None
    events_seen: int = 0
    scans_queued: int = 0
    scans_run: int = 0
    errors: int = 0
    last_event_at: str | None = None
    detector_mode: str = "stopped"
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "started_at": self.started_at,
            "events_seen": self.events_seen,
            "scans_queued": self.scans_queued,
            "scans_run": self.scans_run,
            "errors": self.errors,
            "last_event_at": self.last_event_at,
            "detector_mode": self.detector_mode,
            "extra": self.extra,
        }


class MonitorService:
    def __init__(
        self,
        *,
        config,
        device_service: DeviceService,
        trust_service: TrustService,
        scan_service: ScanService,
        events: EventRepository,
        detector=None,
    ):
        self.config = config
        self.device_service = device_service
        self.trust_service = trust_service
        self.scan_service = scan_service
        self.events = events
        self.detector = detector or build_detector(config.detector)
        self.stats = MonitorStats()
        self._started = False
        self._lock = threading.Lock()
        self._scan_queue: "queue.Queue[tuple[str, str]]" = queue.Queue(maxsize=50)
        self._worker: threading.Thread | None = None
        self._stop_worker = threading.Event()
        self._detector_error: str | None = None
        self.detector.on_connect(self._on_connect)
        self.detector.on_disconnect(self._on_disconnect)

    # ------------------------------------------------------------------
    @property
    def running(self) -> bool:
        return self._started

    def start(self) -> None:
        with self._lock:
            if self._started:
                return
            try:
                self.detector.start()
            except Exception as exc:  # noqa: BLE001 - detector failing must not crash the app
                self._detector_error = str(exc)
                self.stats.errors += 1
                log.exception("detector failed to start")
                self.events.add(
                    EventType.MONITOR_ERROR.value,
                    f"USB detection could not start: {exc}",
                    severity="high",
                    actor="monitor",
                )
                return
            self._started = True
            self._stop_worker.clear()
            self._worker = threading.Thread(target=self._scan_worker, name="usbg-scan-worker", daemon=True)
            self._worker.start()
            self.stats.started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            self.stats.detector_mode = self.detector.mode
            if self.detector.name == "simulated":
                self.events.add(
                    EventType.MONITOR_STARTED.value,
                    "Simulation mode is active: no real USB hardware is monitored and all devices are labelled simulated.",
                    severity="medium",
                    actor="monitor",
                )
            else:
                self.events.add(
                    EventType.MONITOR_STARTED.value,
                    f"USB monitor started (detector: {self.detector.mode}).",
                    actor="monitor",
                )

    def stop(self) -> None:
        with self._lock:
            if not self._started:
                return
            try:
                self.detector.stop()
            finally:
                self._started = False
                self._stop_worker.set()
                if self._worker is not None:
                    self._worker.join(timeout=5)
                self._worker = None
                self.stats.detector_mode = "stopped"
            self.events.add(EventType.MONITOR_STOPPED.value, "USB monitor stopped.", actor="monitor")

    # ------------------------------------------------------------------
    def _on_connect(self, device: USBDevice, event: DetectionEvent) -> None:
        self.stats.events_seen += 1
        self.stats.last_event_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        try:
            record = self.device_service.record_from_event(device, event)
        except Exception as exc:  # noqa: BLE001
            self.stats.errors += 1
            log.exception("failed to ingest connected device")
            self.events.add(
                EventType.MONITOR_ERROR.value,
                f"Could not process connected device: {exc}",
                severity="medium",
                actor="monitor",
            )
            return
        if record.simulated:
            self.events.add(
                EventType.DEVICE_CONNECTED.value,
                f"SIMULATED device inserted: {device.display_name}.",
                severity="info",
                fingerprint=record.fingerprint,
                actor="simulation",
            )
        if self.device_service.policy().scan_authorized_devices and record.decision.allowed and device.is_storage:
            self._queue_scan(record.fingerprint, "auto")

    def _on_disconnect(self, device: USBDevice, event: DetectionEvent) -> None:
        self.stats.events_seen += 1
        self.stats.last_event_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        try:
            self.device_service.mark_disconnected(device, source=event.source)
        except Exception:  # noqa: BLE001
            self.stats.errors += 1
            log.exception("failed to process disconnect")

    # ------------------------------------------------------------------
    def _queue_scan(self, fingerprint: str, reason: str) -> None:
        try:
            self._scan_queue.put_nowait((fingerprint, reason))
            self.stats.scans_queued += 1
        except queue.Full:
            self.events.add(
                EventType.MONITOR_ERROR.value,
                "Scan queue is full; automatic scan skipped.",
                severity="low",
                actor="monitor",
            )

    def _scan_worker(self) -> None:
        while not self._stop_worker.is_set():
            try:
                fingerprint, reason = self._scan_queue.get(timeout=1.0)
            except queue.Empty:
                continue
            try:
                self._run_auto_scan(fingerprint, reason)
            except Exception as exc:  # noqa: BLE001
                self.stats.errors += 1
                log.exception("automatic scan failed")
                self.events.add(
                    EventType.SCAN_ERROR.value,
                    f"Automatic scan failed: {exc}",
                    severity="low",
                    fingerprint=fingerprint,
                    actor="monitor",
                )
            finally:
                self._scan_queue.task_done()

    def _run_auto_scan(self, fingerprint: str, reason: str) -> None:
        # Desktops mount removable media a moment after it appears; retry a few
        # times before reporting that nothing could be scanned.
        for attempt in range(6):
            if self._stop_worker.wait(2.0):
                return
            mount = None
            try:
                mount = self.scan_service.find_mount(fingerprint)
            except Exception:  # noqa: BLE001
                mount = None
            if mount:
                break
        if not mount:
            self.events.add(
                EventType.SCAN_ERROR.value,
                "Automatic scan skipped: the device was never mounted under the allowed prefix.",
                severity="low",
                fingerprint=fingerprint,
                actor="monitor",
                metadata={"reason": reason},
            )
            return
        try:
            report = self.scan_service.scan_device(fingerprint, actor="monitor")
            self.stats.scans_run += 1
            log.info("auto scan %s -> %s (%s files)", fingerprint[:16], report.status.value, report.files_scanned)
        except Exception as exc:  # noqa: BLE001 - e.g. device removed mid-scan
            self.stats.errors += 1
            self.events.add(
                EventType.SCAN_ERROR.value,
                f"Automatic scan could not complete: {exc}",
                severity="low",
                fingerprint=fingerprint,
                actor="monitor",
            )

    # ------------------------------------------------------------------
    def tick(self) -> None:
        """Housekeeping called periodically by the app (expire temporary auths)."""

        try:
            self.trust_service.expire_due(actor="system")
        except Exception:  # noqa: BLE001
            log.exception("expiry sweep failed")

    def status(self) -> dict[str, Any]:
        payload = self.stats.to_dict()
        payload.update(
            {
                "running": self._started,
                "detector": self.detector.name,
                "detector_mode": self.detector.mode if self._started else "stopped",
                "queue_depth": self._scan_queue.qsize(),
                "detector_error": self._detector_error,
                "simulated": self.detector.name == "simulated",
            }
        )
        return payload

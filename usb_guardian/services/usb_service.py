"""Primary USB monitoring, Zero-Trust enforcement, and testbench coordination service."""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any

from usb_guardian.core.authorization_manager import AuthorizationManager
from usb_guardian.core.device_manager import DeviceManager
from usb_guardian.core.event_manager import EventManager
from usb_guardian.core.policy_manager import PolicyManager
from usb_guardian.core.security_engine import SecurityDecision, SecurityEngine
from usb_guardian.core.trust_manager import TrustManager
from usb_guardian.database.models import DeviceEventRecord, DeviceRecord
from usb_guardian.database.repository import Repository
from usb_guardian.platforms import PlatformBundle
from usb_guardian.security.alert_manager import AlertManager
from usb_guardian.security.security_logger import SecurityLogger
from usb_guardian.services.notification_service import NotificationService
from usb_guardian.services.scanning_service import ScanningService
from usb_guardian.utils.constants import get_controlled_malware_test_bytes

logger = logging.getLogger(__name__)


class USBService:
    """Coordinates hardware USB detection, Zero-Trust policy enforcement, and scanning."""

    def __init__(
        self,
        repository: Repository,
        device_manager: DeviceManager,
        trust_manager: TrustManager,
        policy_manager: PolicyManager,
        authorization_manager: AuthorizationManager,
        security_engine: SecurityEngine,
        event_manager: EventManager,
        alert_manager: AlertManager,
        scanning_service: ScanningService,
        notification_service: NotificationService,
        security_logger: SecurityLogger,
        platform_bundle: PlatformBundle,
        data_dir: str | Path,
    ):
        self.repository = repository
        self.device_manager = device_manager
        self.trust_manager = trust_manager
        self.policy_manager = policy_manager
        self.authorization_manager = authorization_manager
        self.security_engine = security_engine
        self.event_manager = event_manager
        self.alert_manager = alert_manager
        self.scanning_service = scanning_service
        self.notification_service = notification_service
        self.security_logger = security_logger
        self.platform_bundle = platform_bundle
        self.sim_mounts_dir = Path(data_dir) / "simulated_mounts"
        self._monitor: Any | None = None

    # ------------------------------------------------------------------
    # Background OS monitoring
    # ------------------------------------------------------------------
    def start_monitoring(self) -> None:
        if self._monitor is not None and getattr(self._monitor, "running", False):
            return
        self.refresh_hardware_devices()
        self._monitor = self.platform_bundle.monitor_factory(self._handle_monitor_event)
        self._monitor.start()

    def stop_monitoring(self) -> None:
        if self._monitor is not None:
            self._monitor.stop()

    def get_runtime_status(self) -> dict[str, Any]:
        capabilities = self.platform_bundle.controller.get_capabilities()
        return {
            "active_platform": self.platform_bundle.platform_name,
            "monitor_running": bool(self._monitor and getattr(self._monitor, "running", False)),
            "monitor_mode": getattr(self._monitor, "mode", "stopped"),
            "enforcement_capabilities": capabilities,
        }

    def _handle_monitor_event(self, action: str, raw_info: dict[str, Any]) -> None:
        if action == "add":
            self.process_device_arrival(raw_info)
        elif action == "remove":
            self.process_device_removal(raw_info)

    # ------------------------------------------------------------------
    # Device arrival, decision, enforcement, and removal
    # ------------------------------------------------------------------
    def refresh_hardware_devices(self) -> list[dict[str, Any]]:
        """Poll the active OS detector, evaluate connected USB disks, and mark removals."""
        raw_devices = self.platform_bundle.detector.get_connected_devices()
        active_fps: set[str] = set()
        results: list[dict[str, Any]] = []

        for raw in raw_devices:
            identity = self.device_manager.identifier.identify(raw)
            fp = self.device_manager.fingerprint_generator.generate(identity).fingerprint
            prev = self.repository.get_device(fp)
            is_unchanged_connected = (
                prev is not None
                and prev.connection_state == "connected"
                and prev.device_node == identity.device_node
                and prev.mount_point == identity.mount_point
            )
            outcome = self.process_device_arrival(raw, quiet_if_unchanged=is_unchanged_connected)
            active_fps.add(outcome["device"]["fingerprint"])
            results.append(outcome)

        disconnected = self.device_manager.sync_connected_hardware_devices(active_fps)
        for dev in disconnected:
            self.repository.add_device_event(
                DeviceEventRecord(
                    fingerprint=dev.fingerprint,
                    event_type="device_disconnected",
                    platform=dev.platform,
                    details="Hardware USB storage device disconnected.",
                )
            )
            self.event_manager.emit(
                "device_disconnected", {"fingerprint": dev.fingerprint, "platform": dev.platform}
            )
        return results

    def process_device_arrival(
        self, raw_info: dict[str, Any], quiet_if_unchanged: bool = False
    ) -> dict[str, Any]:
        """Run full Zero-Trust pipeline for a newly detected or simulated USB device."""
        t0 = time.perf_counter()
        device, decision = self.security_engine.evaluate_raw_connection(raw_info)

        if decision.allow_storage_access:
            enf = self.platform_bundle.controller.allow_device(
                device, permanent=(decision.trust_state == "trusted")
            )
        else:
            enf = self.platform_bundle.controller.block_device(device)

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        self.repository.update_device_enforcement(
            device.fingerprint, enf.mode, enf.enforced_at_os_level
        )
        device.enforcement_mode = enf.mode
        device.enforced_at_os_level = enf.enforced_at_os_level

        if not quiet_if_unchanged:
            self.repository.add_device_event(
                DeviceEventRecord(
                    fingerprint=device.fingerprint,
                    event_type="device_connected",
                    platform=device.platform,
                    device_node=device.device_node,
                    decision_action=decision.action,
                    enforcement_mode=enf.mode,
                    enforced_at_os_level=enf.enforced_at_os_level,
                    latency_ms=latency_ms,
                    details=f"{decision.reason} | {enf.message}",
                )
            )

            self.security_logger.log_event(
                category="usb_arrival",
                event=decision.action,
                severity=decision.alert_severity,
                fingerprint=device.fingerprint,
                details={
                    "vid_pid": f"{device.vendor_id}:{device.product_id}",
                    "product": f"{device.manufacturer} {device.product}".strip(),
                    "source": device.source,
                    "trust_state": decision.trust_state,
                    "enforced_at_os_level": enf.enforced_at_os_level,
                    "enforcement_mode": enf.mode,
                    "latency_ms": latency_ms,
                },
            )

            if decision.requires_alert:
                label = (
                    f"{device.manufacturer} {device.product}".strip()
                    or f"USB {device.vendor_id}:{device.product_id}"
                )
                self.alert_manager.raise_alert(
                    alert_type=decision.alert_type,
                    severity=decision.alert_severity,
                    title=f"USB Access Denied: {label}",
                    description=f"{decision.reason} ({enf.message})",
                    fingerprint=device.fingerprint,
                )
                self.notification_service.notify(
                    title=f"USB Blocked: {label}",
                    message=decision.reason,
                    severity=decision.alert_severity,
                    fingerprint=device.fingerprint,
                )

        scan_outcome = None
        should_scan = (
            decision.allow_storage_access
            and decision.requires_file_scan
            and bool(device.mount_point)
            and (not quiet_if_unchanged or device.scan_status == "not_scanned")
        )
        if should_scan and Path(device.mount_point).exists():
            scan_outcome = self.scanning_service.scan_device_storage(
                device.fingerprint, device.mount_point, actor="auto_policy"
            )
            refreshed = self.repository.get_device(device.fingerprint)
            if refreshed:
                device = refreshed

        self.event_manager.emit(
            "device_evaluated",
            {
                "device": device.to_dict(),
                "decision": decision.to_dict(),
                "enforcement": enf.to_dict(),
            },
        )

        return {
            "device": self.serialize_device_with_trust(device),
            "decision": decision.to_dict(),
            "enforcement": enf.to_dict(),
            "scan": scan_outcome,
            "latency_ms": latency_ms,
        }

    def process_device_removal(self, raw_info: dict[str, Any]) -> None:
        identity = self.device_manager.identifier.identify(raw_info)
        fp = self.device_manager.fingerprint_generator.generate(identity).fingerprint
        existing = self.repository.get_device(fp)
        if not existing and raw_info.get("device_node"):
            for dev in self.repository.list_devices(connection_state="connected"):
                if dev.device_node == raw_info["device_node"]:
                    existing = dev
                    break
        if existing:
            self.device_manager.mark_disconnected(existing.fingerprint)
            self.repository.add_device_event(
                DeviceEventRecord(
                    fingerprint=existing.fingerprint,
                    event_type="device_disconnected",
                    platform=existing.platform,
                    device_node=existing.device_node,
                    details="USB storage device removed.",
                )
            )

    # ------------------------------------------------------------------
    # Admin authorization + immediate OS enforcement & scan coordination
    # ------------------------------------------------------------------
    def authorize_and_enforce(
        self,
        fingerprint: str,
        mode: str = "permanent",
        duration_minutes: int | None = None,
        label: str = "",
        notes: str = "",
        actor: str = "admin",
        ip_address: str = "",
    ) -> dict[str, Any]:
        device = self.repository.get_device(fingerprint)
        if device is None:
            raise LookupError(f"Device '{fingerprint}' not found.")

        # Reject authorization upfront if hardware-level security rules hard-block this device
        # (e.g., composite HID+Storage BadUSB, serial spoofing collision, or prohibited USB class)
        pre_check = self.security_engine.evaluate_device(device)
        if pre_check.alert_type in (
            "composite_badusb_blocked",
            "serial_spoofing_detected",
            "disallowed_usb_class",
        ):
            raise ValueError(f"Cannot authorize device: {pre_check.reason}")

        trusted_rec = self.authorization_manager.authorize_device(
            fingerprint=fingerprint,
            mode=mode,
            duration_minutes=duration_minutes,
            label=label,
            notes=notes,
            actor=actor,
            ip_address=ip_address,
        )

        # Clear previous file-level status if admin explicitly re-authorized after cleanup
        if device.scan_status in ("infected", "suspicious"):
            self.repository.update_device_scan_status(fingerprint, "not_scanned")
            device.scan_status = "not_scanned"

        decision: SecurityDecision = self.security_engine.evaluate_device(device)
        if decision.allow_storage_access:
            enf = self.platform_bundle.controller.allow_device(
                device, permanent=(mode == "permanent")
            )
        else:
            enf = self.platform_bundle.controller.block_device(device)

        self.repository.update_device_enforcement(
            fingerprint, enf.mode, enf.enforced_at_os_level
        )

        # If a physical device was held pre-/dev/sdb (authorized=0) and just got unlocked at
        # the OS kernel level, poll briefly so /dev/sdX creation & fast automounts are captured
        if (
            decision.allow_storage_access
            and enf.enforced_at_os_level
            and device.source == "hardware"
            and not device.mount_point
        ):
            for _ in range(3):
                time.sleep(0.35)
                self.refresh_hardware_devices()
                refreshed = self.repository.get_device(fingerprint)
                if refreshed and refreshed.mount_point:
                    device = refreshed
                    break
                if refreshed:
                    device = refreshed

        scan_outcome = None
        if (
            decision.allow_storage_access
            and decision.requires_file_scan
            and device.mount_point
            and device.scan_status not in ("infected", "suspicious")
        ):
            if Path(device.mount_point).exists():
                scan_outcome = self.scanning_service.scan_device_storage(
                    fingerprint, device.mount_point, actor=actor
                )

        updated_device = self.repository.get_device(fingerprint)
        assert updated_device is not None
        return {
            "trusted_record": trusted_rec.to_dict(),
            "device": self.serialize_device_with_trust(updated_device),
            "decision": self.security_engine.evaluate_device(updated_device).to_dict(),
            "enforcement": enf.to_dict(),
            "scan": scan_outcome,
        }

    def block_and_enforce(
        self,
        fingerprint: str,
        reason: str = "Manually blocked by administrator",
        severity: str = "high",
        actor: str = "admin",
        ip_address: str = "",
    ) -> dict[str, Any]:
        device = self.repository.get_device(fingerprint)
        if device is None:
            raise LookupError(f"Device '{fingerprint}' not found.")
        blocked_rec = self.authorization_manager.block_device(
            fingerprint=fingerprint,
            reason=reason,
            severity=severity,
            actor=actor,
            ip_address=ip_address,
        )
        enf = self.platform_bundle.controller.block_device(device, permanent=True)
        self.repository.update_device_enforcement(
            fingerprint, enf.mode, enf.enforced_at_os_level
        )
        updated = self.repository.get_device(fingerprint)
        assert updated is not None
        return {
            "blocked_record": blocked_rec.to_dict(),
            "device": self.serialize_device_with_trust(updated),
            "enforcement": enf.to_dict(),
        }

    def revoke_and_enforce(
        self,
        fingerprint: str,
        actor: str = "admin",
        ip_address: str = "",
    ) -> dict[str, Any]:
        revoked = self.authorization_manager.revoke_device(
            fingerprint=fingerprint, actor=actor, ip_address=ip_address
        )
        device = self.repository.get_device(fingerprint)
        enf_dict = None
        if device:
            decision = self.security_engine.evaluate_device(device)
            if not decision.allow_storage_access:
                enf = self.platform_bundle.controller.block_device(device)
                self.repository.update_device_enforcement(
                    fingerprint, enf.mode, enf.enforced_at_os_level
                )
                enf_dict = enf.to_dict()
            device = self.repository.get_device(fingerprint)
        return {
            "revoked": revoked,
            "device": self.serialize_device_with_trust(device) if device else None,
            "enforcement": enf_dict,
        }

    def run_emergency_recovery(self, actor: str = "admin", ip_address: str = "") -> dict[str, Any]:
        res = self.platform_bundle.controller.emergency_recovery()
        self.security_logger.log_admin_action(
            actor=actor,
            action="emergency_input_recovery",
            details=res.get("message", ""),
            ip_address=ip_address,
        )
        return res

    # ------------------------------------------------------------------
    # Enriched serialization
    # ------------------------------------------------------------------
    def serialize_device_with_trust(self, device: DeviceRecord) -> dict[str, Any]:
        data = device.to_dict()
        trust = self.trust_manager.evaluate_trust(device.fingerprint)
        decision = self.security_engine.evaluate_device(device)
        data["trust_state"] = decision.trust_state
        data["trust_reason"] = trust.reason
        data["decision_action"] = decision.action
        data["allow_storage_access"] = decision.allow_storage_access
        data["expires_at"] = (
            trust.trusted_record.expires_at if trust.trusted_record else None
        )
        data["label"] = trust.trusted_record.label if trust.trusted_record else ""
        return data

    def list_enriched_devices(self, connection_state: str | None = None) -> list[dict[str, Any]]:
        return [
            self.serialize_device_with_trust(d)
            for d in self.repository.list_devices(connection_state=connection_state)
        ]

    # ------------------------------------------------------------------
    # Clearly-labeled Simulation Testbench for controlled evaluation
    # ------------------------------------------------------------------
    def simulate_device_scenario(self, scenario: str) -> dict[str, Any]:
        """Inject a clearly-labeled ``source='simulated'`` USB test case."""
        self.sim_mounts_dir.mkdir(parents=True, exist_ok=True)
        scenario_key = scenario.strip().lower()

        if scenario_key == "unknown_drive":
            clean_mount = self.sim_mounts_dir / "kingston_dt_clean"
            clean_mount.mkdir(parents=True, exist_ok=True)
            (clean_mount / "project_notes.txt").write_text(
                "MCA Cybersecurity Lecture Notes - Safe Document.\n", encoding="utf-8"
            )
            raw = {
                "vendor_id": "0951",
                "product_id": "1666",
                "manufacturer": "Kingston",
                "product": "DataTraveler 100 G3",
                "serial": "KT992817465501",
                "interface_classes": ["08"],
                "device_node": "/dev/sim_sdb",
                "bus_port": "sim-1-1",
                "mount_point": str(clean_mount),
                "capacity_bytes": 32 * 1024**3,
                "platform": self.platform_bundle.platform_name,
                "source": "simulated",
            }
        elif scenario_key == "missing_serial":
            raw = {
                "vendor_id": "058f",
                "product_id": "6387",
                "manufacturer": "Generic",
                "product": "Flash Disk",
                "serial": "00000000",
                "interface_classes": ["08"],
                "device_node": "/dev/sim_sdc",
                "bus_port": "sim-1-2",
                "mount_point": "",
                "capacity_bytes": 8 * 1024**3,
                "platform": self.platform_bundle.platform_name,
                "source": "simulated",
            }
        elif scenario_key == "composite_badusb":
            raw = {
                "vendor_id": "1d6b",
                "product_id": "0104",
                "manufacturer": "SpoofedVendor",
                "product": "Composite HID Duck Storage",
                "serial": "DUCKY9001BAD",
                "interface_classes": ["03", "08"],
                "device_node": "/dev/sim_sdd",
                "bus_port": "sim-1-3",
                "mount_point": "",
                "capacity_bytes": 2 * 1024**3,
                "platform": self.platform_bundle.platform_name,
                "source": "simulated",
            }
        elif scenario_key == "trusted_clean_drive":
            corp_mount = self.sim_mounts_dir / "sandisk_extreme_corp"
            corp_mount.mkdir(parents=True, exist_ok=True)
            (corp_mount / "quarterly_audit.csv").write_text(
                "quarter,status\nQ4,compliant\n", encoding="utf-8"
            )
            raw = {
                "vendor_id": "0781",
                "product_id": "5581",
                "manufacturer": "SanDisk",
                "product": "Extreme Pro USB 3.2",
                "serial": "4C5300012908221144",
                "interface_classes": ["08"],
                "device_node": "/dev/sim_sde",
                "bus_port": "sim-1-4",
                "mount_point": str(corp_mount),
                "capacity_bytes": 64 * 1024**3,
                "platform": self.platform_bundle.platform_name,
                "source": "simulated",
            }
        elif scenario_key == "infected_eicar_drive":
            inf_mount = self.sim_mounts_dir / "infected_usb_volume"
            inf_mount.mkdir(parents=True, exist_ok=True)
            (inf_mount / "readme_safe.txt").write_text(
                "Harmless text file alongside controlled malware simulation test files.\n",
                encoding="utf-8",
            )
            (inf_mount / "simulated_malware_sample.com").write_bytes(
                get_controlled_malware_test_bytes()
            )
            (inf_mount / "autorun.inf").write_text(
                "[autorun]\nopen=payload.exe\n", encoding="utf-8"
            )
            raw = {
                "vendor_id": "8564",
                "product_id": "1000",
                "manufacturer": "Transcend",
                "product": "JetFlash 790",
                "serial": "TS64GJF790EICAR1",
                "interface_classes": ["08"],
                "device_node": "/dev/sim_sdf",
                "bus_port": "sim-1-5",
                "mount_point": str(inf_mount),
                "capacity_bytes": 64 * 1024**3,
                "platform": self.platform_bundle.platform_name,
                "source": "simulated",
            }
        else:
            raise ValueError(
                f"Unknown simulation scenario '{scenario}'. Choose from: "
                "unknown_drive, missing_serial, composite_badusb, trusted_clean_drive, infected_eicar_drive."
            )

        return self.process_device_arrival(raw)

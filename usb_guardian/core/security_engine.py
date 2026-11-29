"""Central Zero-Trust Security Decision Engine for USB Guardian."""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass, field
from typing import Any

from usb_guardian.core.device_manager import DeviceManager
from usb_guardian.core.policy_manager import PolicyManager
from usb_guardian.core.risk_analyzer import RiskAssessment
from usb_guardian.core.trust_manager import TrustEvaluation, TrustManager
from usb_guardian.database.models import DeviceRecord
from usb_guardian.utils.constants import (
    ACTION_ALLOW,
    ACTION_ALLOW_TEMPORARY,
    ACTION_BLOCK,
    ACTION_BLOCK_ALERT,
    ACTION_RESTRICT_INVESTIGATE,
    RISK_CRITICAL,
    RISK_HIGH,
    SCAN_INFECTED,
    SCAN_SUSPICIOUS,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    TRUST_BLOCKED,
    TRUST_RESTRICTED,
    TRUST_SUSPICIOUS,
    TRUST_TEMPORARY,
    TRUST_TRUSTED,
    TRUST_UNKNOWN,
)

logger = logging.getLogger(__name__)


@dataclass
class SecurityDecision:
    """Authoritative Zero-Trust access decision produced by ``SecurityEngine``."""

    fingerprint: str
    trust_state: str
    action: str
    allow_storage_access: bool
    requires_alert: bool
    alert_severity: str
    alert_type: str
    requires_file_scan: bool
    reason: str
    expires_at: str | None = None
    risk_level: str = "low"
    risk_score: int = 0
    risk_reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SecurityEngine:
    """Coordinates device identity, risk scoring, trust verification, and policy rules.

    Enforces the core security table from the USB Guardian specification:
    - Trusted device -> Allow according to security policy (+ schedule malware scan)
    - Unknown device -> Block (Default Deny) + generate alert
    - Blocked device -> Keep blocked
    - Suspicious device -> Block and generate high/critical alert
    - Authorized temporarily -> Allow for the approved period
    - Trusted device with suspicious files -> Restrict file access and investigate
    """

    def __init__(
        self,
        device_manager: DeviceManager,
        trust_manager: TrustManager,
        policy_manager: PolicyManager,
    ):
        self.device_manager = device_manager
        self.trust_manager = trust_manager
        self.policy_manager = policy_manager

    def evaluate_raw_connection(
        self, raw_info: dict[str, Any]
    ) -> tuple[DeviceRecord, SecurityDecision]:
        """Register a connected raw device and return its ``(DeviceRecord, SecurityDecision)``."""
        device, _identity, _fp, risk = self.device_manager.register_raw_device(
            raw_info, connection_state="connected"
        )
        decision = self.evaluate_device(device, risk_override=risk)
        return device, decision

    def evaluate_device(
        self,
        device: DeviceRecord,
        risk_override: RiskAssessment | None = None,
    ) -> SecurityDecision:
        """Compute the access-control decision for an already-registered ``DeviceRecord``."""
        try:
            return self._evaluate_internal(device, risk_override)
        except Exception as exc:
            logger.exception("Security engine internal failure for %s: %s", device.fingerprint, exc)
            # Fail-safe lockdown requirement (Section 10): never fail open!
            return SecurityDecision(
                fingerprint=device.fingerprint,
                trust_state=TRUST_SUSPICIOUS,
                action=ACTION_BLOCK_ALERT,
                allow_storage_access=False,
                requires_alert=True,
                alert_severity=SEVERITY_CRITICAL,
                alert_type="engine_fail_safe_block",
                requires_file_scan=False,
                reason=f"Fail-safe Default Deny triggered due to verification error: {exc}",
                risk_level=device.risk_level,
                risk_score=device.risk_score,
                risk_reasons=device.risk_reasons,
            )

    def _evaluate_internal(
        self,
        device: DeviceRecord,
        risk_override: RiskAssessment | None = None,
    ) -> SecurityDecision:
        risk_level = risk_override.level if risk_override else device.risk_level
        risk_score = risk_override.score if risk_override else device.risk_score
        risk_reasons = risk_override.reasons if risk_override else device.risk_reasons

        is_composite_hid_storage = (
            risk_override.is_composite_hid_storage
            if risk_override
            else ("03" in device.interface_classes and "08" in device.interface_classes)
        )
        if risk_override is not None:
            has_serial_collision = risk_override.has_serial_collision
        elif device.has_complete_identity and device.serial:
            same_serial = self.device_manager.repository.find_devices_by_serial(device.serial)
            has_serial_collision = any(
                d.vendor_id != device.vendor_id or d.product_id != device.product_id
                for d in same_serial
            )
        else:
            has_serial_collision = False

        # 1. Hard hardware-level threat overrides (BadUSB composite HID+Storage or serial spoofing)
        if is_composite_hid_storage and self.policy_manager.get_bool(
            "block_composite_hid_storage", True
        ):
            return SecurityDecision(
                fingerprint=device.fingerprint,
                trust_state=TRUST_SUSPICIOUS,
                action=ACTION_BLOCK_ALERT,
                allow_storage_access=False,
                requires_alert=True,
                alert_severity=SEVERITY_CRITICAL,
                alert_type="composite_badusb_blocked",
                requires_file_scan=False,
                reason="Blocked composite USB device exposing both HID and Mass Storage interfaces (BadUSB protection).",
                risk_level=risk_level,
                risk_score=risk_score,
                risk_reasons=risk_reasons,
            )

        if has_serial_collision:
            return SecurityDecision(
                fingerprint=device.fingerprint,
                trust_state=TRUST_SUSPICIOUS,
                action=ACTION_BLOCK_ALERT,
                allow_storage_access=False,
                requires_alert=True,
                alert_severity=SEVERITY_CRITICAL,
                alert_type="serial_spoofing_detected",
                requires_file_scan=False,
                reason="Blocked USB device due to hardware serial collision across mismatched VID/PID descriptors.",
                risk_level=risk_level,
                risk_score=risk_score,
                risk_reasons=risk_reasons,
            )

        # 2. USB interface class allowlist check
        allowed_classes = set(self.policy_manager.get_allowed_classes())
        disallowed_classes = [c for c in device.interface_classes if c not in allowed_classes]
        if disallowed_classes:
            return SecurityDecision(
                fingerprint=device.fingerprint,
                trust_state=TRUST_SUSPICIOUS,
                action=ACTION_BLOCK_ALERT,
                allow_storage_access=False,
                requires_alert=True,
                alert_severity=SEVERITY_HIGH,
                alert_type="disallowed_usb_class",
                requires_file_scan=False,
                reason=f"Blocked USB device exposing prohibited interface class(es): {', '.join(disallowed_classes)}.",
                risk_level=risk_level,
                risk_score=risk_score,
                risk_reasons=risk_reasons,
            )

        # 3. Evaluate explicit trust / block records
        trust: TrustEvaluation = self.trust_manager.evaluate_trust(device.fingerprint)

        if trust.state == TRUST_BLOCKED:
            return SecurityDecision(
                fingerprint=device.fingerprint,
                trust_state=TRUST_BLOCKED,
                action=ACTION_BLOCK,
                allow_storage_access=False,
                requires_alert=True,
                alert_severity=SEVERITY_HIGH,
                alert_type="blocked_device_connected",
                requires_file_scan=False,
                reason=trust.reason,
                risk_level=risk_level,
                risk_score=risk_score,
                risk_reasons=risk_reasons,
            )

        # 4. Separate hardware identity from file security:
        #    A trusted device with suspicious/infected files is restricted immediately!
        restrict_on_malware = self.policy_manager.get_bool(
            "restrict_trusted_device_on_malware", True
        )
        if trust.state == TRUST_RESTRICTED or (
            trust.state in (TRUST_TRUSTED, TRUST_TEMPORARY)
            and restrict_on_malware
            and device.scan_status in (SCAN_INFECTED, SCAN_SUSPICIOUS)
        ):
            return SecurityDecision(
                fingerprint=device.fingerprint,
                trust_state=TRUST_RESTRICTED,
                action=ACTION_RESTRICT_INVESTIGATE,
                allow_storage_access=False,
                requires_alert=True,
                alert_severity=SEVERITY_CRITICAL,
                alert_type="trusted_device_infected",
                requires_file_scan=True,
                reason="Trusted device restricted because malicious or suspicious files were detected on its storage volume.",
                risk_level=risk_level,
                risk_score=risk_score,
                risk_reasons=risk_reasons,
            )

        auto_scan = self.policy_manager.get_bool("auto_scan_authorized_storage", True)

        if trust.state == TRUST_TRUSTED:
            return SecurityDecision(
                fingerprint=device.fingerprint,
                trust_state=TRUST_TRUSTED,
                action=ACTION_ALLOW,
                allow_storage_access=True,
                requires_alert=False,
                alert_severity="info",
                alert_type="trusted_device_allowed",
                requires_file_scan=auto_scan,
                reason=trust.reason,
                risk_level=risk_level,
                risk_score=risk_score,
                risk_reasons=risk_reasons,
            )

        if trust.state == TRUST_TEMPORARY:
            expires_at = trust.trusted_record.expires_at if trust.trusted_record else None
            return SecurityDecision(
                fingerprint=device.fingerprint,
                trust_state=TRUST_TEMPORARY,
                action=ACTION_ALLOW_TEMPORARY,
                allow_storage_access=True,
                requires_alert=False,
                alert_severity="info",
                alert_type="temporary_device_allowed",
                requires_file_scan=auto_scan,
                reason=trust.reason,
                expires_at=expires_at,
                risk_level=risk_level,
                risk_score=risk_score,
                risk_reasons=risk_reasons,
            )

        # 5. Unknown device handling: evaluate suspicious indicators + Default Deny
        if risk_level in (RISK_HIGH, RISK_CRITICAL):
            return SecurityDecision(
                fingerprint=device.fingerprint,
                trust_state=TRUST_SUSPICIOUS,
                action=ACTION_BLOCK_ALERT,
                allow_storage_access=False,
                requires_alert=True,
                alert_severity=(
                    SEVERITY_CRITICAL if risk_level == RISK_CRITICAL else SEVERITY_HIGH
                ),
                alert_type="suspicious_device_blocked",
                requires_file_scan=False,
                reason=(
                    f"Suspicious unknown USB device blocked (risk={risk_level}, score={risk_score}): "
                    + ("; ".join(risk_reasons) if risk_reasons else "Hardware anomalies detected.")
                ),
                risk_level=risk_level,
                risk_score=risk_score,
                risk_reasons=risk_reasons,
            )

        if not device.has_complete_identity and self.policy_manager.get_bool(
            "block_missing_serial", True
        ):
            return SecurityDecision(
                fingerprint=device.fingerprint,
                trust_state=TRUST_SUSPICIOUS,
                action=ACTION_BLOCK_ALERT,
                allow_storage_access=False,
                requires_alert=True,
                alert_severity=SEVERITY_HIGH,
                alert_type="incomplete_identity_blocked",
                requires_file_scan=False,
                reason="Blocked USB storage device with missing or unverifiable serial number.",
                risk_level=risk_level,
                risk_score=risk_score,
                risk_reasons=risk_reasons,
            )

        if self.policy_manager.get_bool("default_deny", True):
            reason = (
                trust.reason
                if trust.expired
                else "Default-Deny policy: unknown USB storage device blocked pending administrator authorization."
            )
            return SecurityDecision(
                fingerprint=device.fingerprint,
                trust_state=TRUST_UNKNOWN,
                action=ACTION_BLOCK_ALERT,
                allow_storage_access=False,
                requires_alert=True,
                alert_severity=SEVERITY_MEDIUM,
                alert_type="unknown_device_blocked",
                requires_file_scan=False,
                reason=reason,
                risk_level=risk_level,
                risk_score=risk_score,
                risk_reasons=risk_reasons,
            )

        # Only reached if administrator explicitly turned default_deny=false AND device has low risk + full identity
        return SecurityDecision(
            fingerprint=device.fingerprint,
            trust_state=TRUST_UNKNOWN,
            action=ACTION_ALLOW,
            allow_storage_access=True,
            requires_alert=True,
            alert_severity=SEVERITY_MEDIUM,
            alert_type="permissive_mode_connection",
            requires_file_scan=auto_scan,
            reason="Allowed under permissive mode (Default Deny is disabled by policy).",
            risk_level=risk_level,
            risk_score=risk_score,
            risk_reasons=risk_reasons,
        )

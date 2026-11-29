"""Windows USB controller providing honest OS-level vs policy-only enforcement."""

from __future__ import annotations

import sys
from typing import Any

from usb_guardian.database.models import DeviceRecord
from usb_guardian.platforms.linux.usb_controller import EnforcementResult
from usb_guardian.platforms.windows.device_policy_manager import (
    WindowsDevicePolicyManager,
)
from usb_guardian.utils.constants import (
    ENFORCEMENT_OS_WINDOWS_PNP,
    ENFORCEMENT_SIMULATED,
    ENFORCEMENT_UNPRIVILEGED_POLICY_ONLY,
)


class WindowsUSBController:
    """Enforces USB storage allow/block actions on Windows 11 via PnP management."""

    def __init__(self, policy_manager: WindowsDevicePolicyManager | None = None):
        self.policy_manager = policy_manager or WindowsDevicePolicyManager()

    def get_capabilities(self) -> dict[str, Any]:
        elevated = self.policy_manager.is_elevated_admin()
        usbstor = self.policy_manager.get_usbstor_start_mode()
        return {
            "platform": "windows",
            "elevated_admin": elevated,
            "usbstor_status": usbstor,
            "real_os_enforcement_ready": elevated,
            "note": (
                "Windows PnP per-instance control operates at the driver/PnP layer and "
                "differs from Linux USBGuard pre-enumeration gating."
            ),
        }

    def allow_device(self, device: DeviceRecord, permanent: bool = False) -> EnforcementResult:
        if device.source == "simulated":
            return EnforcementResult(
                success=True,
                enforced_at_os_level=False,
                mode=ENFORCEMENT_SIMULATED,
                message="Simulated Windows USB device marked allowed in testbench.",
            )

        if sys.platform != "win32" and not self.policy_manager.is_elevated_admin():
            return EnforcementResult(
                success=False,
                enforced_at_os_level=False,
                mode=ENFORCEMENT_UNPRIVILEGED_POLICY_ONLY,
                message="Windows PnP enforcement unavailable on non-Windows/unprivileged runtime.",
            )

        ok, msg = self.policy_manager.set_pnp_device_enabled(device.bus_port, enabled=True)
        if ok:
            return EnforcementResult(
                success=True,
                enforced_at_os_level=True,
                mode=ENFORCEMENT_OS_WINDOWS_PNP,
                message=msg,
            )
        return EnforcementResult(
            success=False,
            enforced_at_os_level=False,
            mode=ENFORCEMENT_UNPRIVILEGED_POLICY_ONLY,
            message=f"Recorded in database; Windows OS PnP enable did not run ({msg}).",
        )

    def block_device(self, device: DeviceRecord, permanent: bool = False) -> EnforcementResult:
        if device.source == "simulated":
            return EnforcementResult(
                success=True,
                enforced_at_os_level=False,
                mode=ENFORCEMENT_SIMULATED,
                message="Simulated Windows USB device blocked in testbench (not OS PnP enforcement).",
            )

        ok, msg = self.policy_manager.set_pnp_device_enabled(device.bus_port, enabled=False)
        if ok:
            return EnforcementResult(
                success=True,
                enforced_at_os_level=True,
                mode=ENFORCEMENT_OS_WINDOWS_PNP,
                message=msg,
            )
        return EnforcementResult(
            success=False,
            enforced_at_os_level=False,
            mode=ENFORCEMENT_UNPRIVILEGED_POLICY_ONLY,
            message=(
                "Blocked in USB Guardian policy database ONLY (NOT enforced by Windows PnP: "
                f"elevated system service required — {msg})."
            ),
        )

    def emergency_recovery(self) -> dict[str, Any]:
        ok, msg = self.policy_manager.emergency_reenable_usbstor()
        return {
            "success": ok,
            "mode": ENFORCEMENT_OS_WINDOWS_PNP if ok else ENFORCEMENT_UNPRIVILEGED_POLICY_ONLY,
            "message": msg,
        }

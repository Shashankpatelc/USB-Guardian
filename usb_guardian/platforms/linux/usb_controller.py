"""Linux USB access controller coordinating privileged helper, USBGuard, and sysfs."""

from __future__ import annotations

import os
import shlex
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from usb_guardian.database.models import DeviceRecord
from usb_guardian.platforms.linux.usbguard_manager import USBGuardManager
from usb_guardian.utils.constants import (
    ENFORCEMENT_OS_SYSFS,
    ENFORCEMENT_OS_USBGUARD,
    ENFORCEMENT_PRIVILEGED_HELPER,
    ENFORCEMENT_SIMULATED,
    ENFORCEMENT_UNPRIVILEGED_POLICY_ONLY,
)


@dataclass
class EnforcementResult:
    """Explicitly distinguishes real OS-level USB blocking from policy-only/simulated states."""

    success: bool
    enforced_at_os_level: bool
    mode: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class LinuxUSBController:
    """Enforces USB allow/block decisions on Linux without requiring the web app to run as root."""

    def __init__(
        self,
        usbguard: USBGuardManager | None = None,
        privileged_helper_cmd: str = "",
        sysfs_usb_root: str | Path = "/sys/bus/usb/devices",
    ):
        self.usbguard = usbguard or USBGuardManager()
        self.privileged_helper_cmd = privileged_helper_cmd.strip()
        self.sysfs_usb_root = Path(sysfs_usb_root)

    def get_capabilities(self) -> dict[str, Any]:
        usbguard_ok = self.usbguard.is_available()
        is_root = hasattr(os, "geteuid") and os.geteuid() == 0
        return {
            "platform": "linux",
            "usbguard_available": usbguard_ok,
            "privileged_helper_configured": bool(self.privileged_helper_cmd),
            "sysfs_writable": is_root,
            "real_os_enforcement_ready": bool(
                usbguard_ok or self.privileged_helper_cmd or is_root
            ),
        }

    def allow_device(self, device: DeviceRecord, permanent: bool = False) -> EnforcementResult:
        if device.source == "simulated":
            return EnforcementResult(
                success=True,
                enforced_at_os_level=False,
                mode=ENFORCEMENT_SIMULATED,
                message="Simulated device marked allowed in testbench (no physical USB hardware attached).",
            )

        if self.privileged_helper_cmd:
            helper_res = self._invoke_helper("allow", device)
            if helper_res is not None:
                return helper_res

        if self.usbguard.is_available():
            ok, msg = self.usbguard.allow_device(
                device.vendor_id,
                device.product_id,
                device.serial,
                device.bus_port,
                permanent=permanent,
            )
            if ok:
                return EnforcementResult(
                    success=True,
                    enforced_at_os_level=True,
                    mode=ENFORCEMENT_OS_USBGUARD,
                    message=msg,
                )

        sysfs_res = self._write_sysfs_authorized(device.bus_port, authorize=True)
        if sysfs_res is not None:
            return sysfs_res

        return EnforcementResult(
            success=False,
            enforced_at_os_level=False,
            mode=ENFORCEMENT_UNPRIVILEGED_POLICY_ONLY,
            message=(
                "Authorization recorded in USB Guardian database, but OS-level USB unblocking "
                "requires the USBGuard IPC service or the isolated privileged helper."
            ),
        )

    def block_device(self, device: DeviceRecord, permanent: bool = False) -> EnforcementResult:
        if device.source == "simulated":
            return EnforcementResult(
                success=True,
                enforced_at_os_level=False,
                mode=ENFORCEMENT_SIMULATED,
                message="Simulated device blocked in testbench (simulated mode; not OS kernel enforcement).",
            )

        if self.privileged_helper_cmd:
            helper_res = self._invoke_helper("block", device)
            if helper_res is not None:
                return helper_res

        if self.usbguard.is_available():
            ok, msg = self.usbguard.block_device(
                device.vendor_id,
                device.product_id,
                device.serial,
                device.bus_port,
                permanent=permanent,
            )
            if ok:
                return EnforcementResult(
                    success=True,
                    enforced_at_os_level=True,
                    mode=ENFORCEMENT_OS_USBGUARD,
                    message=msg,
                )

        sysfs_res = self._write_sysfs_authorized(device.bus_port, authorize=False)
        if sysfs_res is not None:
            return sysfs_res

        return EnforcementResult(
            success=False,
            enforced_at_os_level=False,
            mode=ENFORCEMENT_UNPRIVILEGED_POLICY_ONLY,
            message=(
                "Blocked in USB Guardian policy database ONLY (NOT enforced at OS kernel level: "
                "USBGuard daemon or privileged helper service is not active)."
            ),
        )

    def emergency_recovery(self) -> dict[str, Any]:
        """Ensure essential HID input and USB hub devices remain authorized."""
        if self.usbguard.is_available():
            ok, msg = self.usbguard.emergency_recover_input_devices()
            return {"success": ok, "mode": ENFORCEMENT_OS_USBGUARD, "message": msg}
        return {
            "success": True,
            "mode": ENFORCEMENT_UNPRIVILEGED_POLICY_ONLY,
            "message": "USBGuard daemon is not active; host HID input devices are unaffected.",
        }

    def _invoke_helper(self, action: str, device: DeviceRecord) -> EnforcementResult | None:
        try:
            cmd = shlex.split(self.privileged_helper_cmd) + [
                action,
                "--vid",
                device.vendor_id,
                "--pid",
                device.product_id,
                "--bus-port",
                device.bus_port or "",
                "--serial",
                device.serial or "",
            ]
            res = subprocess.run(
                cmd, capture_output=True, text=True, timeout=8, check=False
            )
            if res.returncode == 0:
                return EnforcementResult(
                    success=True,
                    enforced_at_os_level=True,
                    mode=ENFORCEMENT_PRIVILEGED_HELPER,
                    message=(res.stdout or f"Privileged helper executed '{action}'.").strip(),
                )
        except OSError:
            return None
        return None

    def _write_sysfs_authorized(
        self, bus_port: str, authorize: bool
    ) -> EnforcementResult | None:
        if not bus_port or "/" in bus_port or ".." in bus_port:
            return None
        auth_file = self.sysfs_usb_root / bus_port / "authorized"
        if not auth_file.exists():
            return None
        try:
            auth_file.write_text("1\n" if authorize else "0\n", encoding="utf-8")
            state_word = "authorized" if authorize else "deauthorized"
            return EnforcementResult(
                success=True,
                enforced_at_os_level=True,
                mode=ENFORCEMENT_OS_SYSFS,
                message=f"Linux kernel sysfs USB port {bus_port} {state_word}.",
            )
        except PermissionError:
            return None
        except OSError:
            return None

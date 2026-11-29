"""Windows device-control policy manager (PnP per-instance & USBSTOR controls)."""

from __future__ import annotations

import ctypes
import subprocess
import sys
from typing import Any, Callable

WindowsCmdRunner = Callable[[str], subprocess.CompletedProcess[str]]


def _default_ps_runner(script: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )


class WindowsDevicePolicyManager:
    """Applies Windows PnP device enable/disable controls and inspects USBSTOR policy.

    Architectural note (per project specification):
    Windows PnP instance disablement (``Disable-PnpDevice``) and removable-storage
    registry policies operate post-enumeration at the PnP/driver layer and do NOT
    provide identical kernel pre-enumeration bus gating to Linux ``USBGuard``.
    All enforcement responses report ``os_windows_pnp`` explicitly.
    """

    def __init__(self, runner: WindowsCmdRunner | None = None):
        self.runner = runner or _default_ps_runner

    @staticmethod
    def is_elevated_admin() -> bool:
        if sys.platform != "win32":
            return False
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    def set_pnp_device_enabled(
        self, instance_id: str, enabled: bool
    ) -> tuple[bool, str]:
        if not instance_id or "'" in instance_id or ";" in instance_id:
            return False, "Invalid or unsafe Windows PnP InstanceId."

        cmdlet = "Enable-PnpDevice" if enabled else "Disable-PnpDevice"
        script = f"{cmdlet} -InstanceId '{instance_id}' -Confirm:$false -ErrorAction Stop"
        res = self.runner(script)
        if res.returncode == 0:
            verb = "enabled" if enabled else "disabled"
            return True, f"Windows PnP device '{instance_id}' {verb} via {cmdlet}."
        return False, (res.stderr or res.stdout or f"{cmdlet} failed").strip()

    def get_usbstor_start_mode(self) -> dict[str, Any]:
        """Inspect HKLM USBSTOR driver start value (3 = enabled, 4 = disabled globally)."""
        if self.runner is _default_ps_runner and sys.platform != "win32":
            return {"available": False, "start_value": None}
        script = (
            "(Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR' "
            "-Name Start -ErrorAction SilentlyContinue).Start"
        )
        res = self.runner(script)
        val = res.stdout.strip()
        return {
            "available": res.returncode == 0 and val.isdigit(),
            "start_value": int(val) if val.isdigit() else None,
            "globally_blocked": val == "4",
        }

    def emergency_reenable_usbstor(self) -> tuple[bool, str]:
        """Recovery helper ensuring USBSTOR service start value is restored to 3 (manual/on-demand)."""
        if self.runner is _default_ps_runner and sys.platform != "win32":
            return False, "Windows USBSTOR recovery is only applicable on Windows hosts."
        script = (
            "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR' "
            "-Name Start -Value 3 -ErrorAction Stop"
        )
        res = self.runner(script)
        if res.returncode == 0:
            return True, "Restored Windows USBSTOR driver Start=3."
        return False, (res.stderr or res.stdout or "Failed to update USBSTOR registry").strip()

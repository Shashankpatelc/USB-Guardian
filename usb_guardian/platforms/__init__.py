"""Cross-platform factory selecting the active OS USB detector, monitor, and controller."""

from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import Any, Callable

from usb_guardian.platforms.linux.usb_controller import (
    EnforcementResult,
    LinuxUSBController,
)
from usb_guardian.platforms.linux.usb_detector import USBDetector as LinuxUSBDetector
from usb_guardian.platforms.linux.usb_monitor import LinuxUSBMonitor
from usb_guardian.platforms.linux.usbguard_manager import USBGuardManager
from usb_guardian.platforms.windows.usb_controller import WindowsUSBController
from usb_guardian.platforms.windows.usb_detector import WindowsUSBDetector
from usb_guardian.platforms.windows.usb_monitor import WindowsUSBMonitor


@dataclass
class PlatformBundle:
    """Active operating-system USB integration components."""

    platform_name: str
    detector: Any
    controller: Any
    monitor_factory: Callable[[Callable[[str, dict[str, Any]], None]], Any]


def get_platform_bundle(
    platform_override: str | None = None,
    privileged_helper_cmd: str = "",
) -> PlatformBundle:
    """Create the appropriate OS adapter bundle for Linux or Windows."""
    target = (platform_override or sys.platform).lower()
    if target.startswith("win"):
        detector = WindowsUSBDetector()
        controller = WindowsUSBController()
        return PlatformBundle(
            platform_name="windows",
            detector=detector,
            controller=controller,
            monitor_factory=lambda cb: WindowsUSBMonitor(callback=cb, detector=detector),
        )

    usbguard = USBGuardManager()
    detector = LinuxUSBDetector(usbguard=usbguard)
    controller = LinuxUSBController(
        usbguard=usbguard, privileged_helper_cmd=privileged_helper_cmd
    )
    return PlatformBundle(
        platform_name="linux",
        detector=detector,
        controller=controller,
        monitor_factory=lambda cb: LinuxUSBMonitor(callback=cb, detector=detector),
    )


__all__ = [
    "EnforcementResult",
    "LinuxUSBController",
    "LinuxUSBDetector",
    "LinuxUSBMonitor",
    "PlatformBundle",
    "USBGuardManager",
    "WindowsUSBController",
    "WindowsUSBDetector",
    "WindowsUSBMonitor",
    "get_platform_bundle",
]

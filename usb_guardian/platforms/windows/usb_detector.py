"""Windows 11 USB storage detector using PowerShell CIM / WMI queries."""

from __future__ import annotations

import json
import subprocess
import sys
from typing import Any, Callable

from usb_guardian.platforms.windows.windows_device_info import (
    normalize_windows_disk_entry,
)

WindowsQueryRunner = Callable[[str], subprocess.CompletedProcess[str]]

POWERSHELL_ENUMERATE_USB_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$usbEntities = Get-CimInstance Win32_PnPEntity | Where-Object { $_.PNPDeviceID -like 'USB\VID_*' }
$allPnp = Get-PnpDevice -PresentOnly
$disks = Get-CimInstance Win32_DiskDrive | Where-Object { $_.InterfaceType -eq 'USB' }
$results = @()
foreach ($d in $disks) {
    $serialPart = ($d.PNPDeviceID -split '\\')[-1] -replace '&0$',''
    $parentUsb = $usbEntities | Where-Object { $serialPart -and ($_.PNPDeviceID -like "*$serialPart*") } | Select-Object -First 1
    $siblingClasses = @()
    if ($parentUsb) {
        $pnpDev = $allPnp | Where-Object { $_.InstanceId -eq $parentUsb.PNPDeviceID } | Select-Object -First 1
        if ($pnpDev) {
            $containerProp = Get-PnpDeviceProperty -InstanceId $pnpDev.InstanceId -KeyName 'DEVPKEY_Device_ContainerId'
            if ($containerProp -and $containerProp.Data) {
                $cid = $containerProp.Data
                $siblingClasses = @($allPnp | ForEach-Object {
                    $cp = Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName 'DEVPKEY_Device_ContainerId'
                    if ($cp -and $cp.Data -eq $cid) { $_.Class }
                } | Where-Object { $_ })
            }
        }
    }
    $partitions = Get-CimAssociatedInstance -InputObject $d -ResultClassName Win32_DiskPartition
    $letters = @()
    foreach ($p in $partitions) {
        $logical = Get-CimAssociatedInstance -InputObject $p -ResultClassName Win32_LogicalDisk
        foreach ($l in $logical) { if ($l.DeviceID) { $letters += $l.DeviceID } }
    }
    $results += [PSCustomObject]@{
        DeviceID = $d.DeviceID
        PNPDeviceID = $d.PNPDeviceID
        USBParentDeviceID = if ($parentUsb) { $parentUsb.PNPDeviceID } else { '' }
        Manufacturer = $d.Manufacturer
        Model = $d.Model
        SerialNumber = $d.SerialNumber
        Size = $d.Size
        DriveLetters = $letters
        SiblingClasses = $siblingClasses
    }
}
$results | ConvertTo-Json -Compress -Depth 4
"""


def _default_ps_runner(script: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        timeout=12,
        check=False,
    )


class WindowsUSBDetector:
    """Detects connected USB mass-storage drives and composite siblings on Windows 11."""

    def __init__(self, runner: WindowsQueryRunner | None = None):
        self.runner = runner or _default_ps_runner

    def get_connected_devices(self) -> list[dict[str, Any]]:
        if self.runner is _default_ps_runner and sys.platform != "win32":
            return []

        res = self.runner(POWERSHELL_ENUMERATE_USB_SCRIPT)
        if res.returncode != 0 or not res.stdout.strip():
            return []

        try:
            parsed = json.loads(res.stdout.strip())
        except json.JSONDecodeError:
            return []

        raw_list = [parsed] if isinstance(parsed, dict) else list(parsed)
        return [normalize_windows_disk_entry(item) for item in raw_list if isinstance(item, dict)]

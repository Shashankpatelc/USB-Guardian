"""USBGuard CLI integration and safe baseline policy generation on Linux."""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Callable

CommandRunner = Callable[[list[str]], subprocess.CompletedProcess[str]]

USBGUARD_LINE_RE = re.compile(
    r"^(?P<rule_id>\d+):\s+(?P<target>allow|block|reject)\s+(?P<body>.+)$"
)
ID_TOKEN_RE = re.compile(r"\bid\s+(?P<vid>[0-9a-fA-F]{4}):(?P<pid>[0-9a-fA-F]{4})\b")
SERIAL_TOKEN_RE = re.compile(r'\bserial\s+"(?P<serial>[^"]*)"')
NAME_TOKEN_RE = re.compile(r'\bname\s+"(?P<name>[^"]*)"')
PORT_TOKEN_RE = re.compile(r'\bvia-port\s+"(?P<port>[^"]*)"')
IFACE_TOKEN_RE = re.compile(r"\swith-interface\s+\{?(?P<ifaces>[^}]+)\}?")
IFACE_CODE_RE = re.compile(r"\b([0-9a-fA-F]{2}):[0-9a-fA-F*]{2}:[0-9a-fA-F*]{2}\b")


def _default_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=8,
        check=False,
    )


@dataclass
class USBGuardDeviceEntry:
    """Parsed device line from ``usbguard list-devices``."""

    rule_id: str
    target: str
    vendor_id: str
    product_id: str
    serial: str
    via_port: str
    raw_rule: str
    name: str = ""
    interface_classes: list[str] = field(default_factory=list)


class USBGuardManager:
    """Interfaces with the Linux ``usbguard`` daemon for real pre-``/dev/sdb`` USB control."""

    def __init__(self, runner: CommandRunner | None = None):
        self.runner = runner or _default_runner

    def is_available(self) -> bool:
        """Return True if ``usbguard`` CLI is installed and can reach its IPC socket."""
        if self.runner is _default_runner and shutil.which("usbguard") is None:
            return False
        res = self.runner(["usbguard", "list-devices"])
        return res.returncode == 0

    def list_devices(self) -> list[USBGuardDeviceEntry]:
        res = self.runner(["usbguard", "list-devices"])
        if res.returncode != 0:
            return []

        entries: list[USBGuardDeviceEntry] = []
        for line in res.stdout.splitlines():
            match = USBGUARD_LINE_RE.match(line.strip())
            if not match:
                continue
            body = match.group("body")
            id_match = ID_TOKEN_RE.search(body)
            serial_match = SERIAL_TOKEN_RE.search(body)
            name_match = NAME_TOKEN_RE.search(body)
            port_match = PORT_TOKEN_RE.search(body)
            iface_match = IFACE_TOKEN_RE.search(body)
            iface_text = iface_match.group("ifaces") if iface_match else ""
            iface_classes = sorted(
                {m.group(1).lower() for m in IFACE_CODE_RE.finditer(iface_text)}
            )
            entries.append(
                USBGuardDeviceEntry(
                    rule_id=match.group("rule_id"),
                    target=match.group("target"),
                    vendor_id=(id_match.group("vid").lower() if id_match else ""),
                    product_id=(id_match.group("pid").lower() if id_match else ""),
                    serial=(serial_match.group("serial") if serial_match else ""),
                    via_port=(port_match.group("port") if port_match else ""),
                    raw_rule=body,
                    name=(name_match.group("name") if name_match else ""),
                    interface_classes=iface_classes,
                )
            )
        return entries

    def find_matching_rule_id(
        self,
        vendor_id: str,
        product_id: str,
        serial: str = "",
        bus_port: str = "",
    ) -> str | None:
        vid = vendor_id.lower()
        pid = product_id.lower()
        for entry in self.list_devices():
            if entry.vendor_id != vid or entry.product_id != pid:
                continue
            if serial and entry.serial and entry.serial == serial:
                return entry.rule_id
            if bus_port and entry.via_port and entry.via_port == bus_port:
                return entry.rule_id
            if not serial and not entry.serial:
                return entry.rule_id
        return None

    def allow_device(
        self,
        vendor_id: str,
        product_id: str,
        serial: str = "",
        bus_port: str = "",
        permanent: bool = False,
    ) -> tuple[bool, str]:
        rule_id = self.find_matching_rule_id(vendor_id, product_id, serial, bus_port)
        if not rule_id:
            return False, "Device not found in usbguard active device table."
        cmd = ["usbguard", "allow-device"]
        if permanent:
            cmd.append("-p")
        cmd.append(rule_id)
        res = self.runner(cmd)
        if res.returncode == 0:
            return True, f"USBGuard allowed device id #{rule_id} (kernel will now bind storage driver)."
        return False, (res.stderr or res.stdout or "usbguard allow-device failed").strip()

    def block_device(
        self,
        vendor_id: str,
        product_id: str,
        serial: str = "",
        bus_port: str = "",
        permanent: bool = False,
    ) -> tuple[bool, str]:
        rule_id = self.find_matching_rule_id(vendor_id, product_id, serial, bus_port)
        if not rule_id:
            return False, "Device not found in usbguard active device table."
        cmd = ["usbguard", "block-device"]
        if permanent:
            cmd.append("-p")
        cmd.append(rule_id)
        res = self.runner(cmd)
        if res.returncode == 0:
            return True, f"USBGuard blocked device id #{rule_id} at USB bus (no /dev/sdX access)."
        return False, (res.stderr or res.stdout or "usbguard block-device failed").strip()

    def generate_safe_baseline_rules(self) -> list[str]:
        """Generate initial USBGuard rules keeping essential hubs & pure HID input working.

        Protects administrators from locking out their keyboard/mouse during initial setup
        while blocking Mass Storage (08h) and composite HID+Storage BEFORE /dev/sdb exists.
        """
        rules = [
            "# USB Guardian Safe Baseline Policy (/etc/usbguard/rules.conf)",
            "# 1. Allow internal/external USB Hubs",
            "allow with-interface equals { 09:*:* }",
            "# 2. Allow pure HID input devices (keyboards/mice) that do NOT expose Mass Storage",
            "allow with-interface all-of { 03:*:* } !08:*:*",
            "# 3. Explicitly block composite HID + Mass Storage (BadUSB protection) pre-/dev/sdb",
            "block with-interface all-of { 03:*:* 08:*:* }",
            "# 4. Default-Deny unknown USB Mass Storage BEFORE usb-storage creates /dev/sdX",
            "block with-interface one-of { 08:*:* }",
        ]
        return rules

    def emergency_recover_input_devices(self) -> tuple[bool, str]:
        """Re-authorize pure HID and USB Hub devices to recover from accidental input lockout."""
        recovered = 0
        for entry in self.list_devices():
            has_hid_or_hub = ("03" in entry.interface_classes) or (
                "09" in entry.interface_classes
            )
            has_storage = "08" in entry.interface_classes
            if entry.target != "allow" and has_hid_or_hub and not has_storage:
                res = self.runner(["usbguard", "allow-device", entry.rule_id])
                if res.returncode == 0:
                    recovered += 1
        return True, f"Emergency input recovery checked devices; re-authorized {recovered} HID/Hub device(s)."

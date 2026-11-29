#!/usr/bin/env python3
"""Isolated privileged USB enforcement helper for Linux hosts.

Security design (Section 10 of USB Guardian specification):
The Flask web application MUST NOT run as root. Instead, administrators can allow
the unprivileged web/service user to invoke ONLY this minimal validated helper
via sudoers or udev rules to apply USBGuard or sysfs port controls.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from usb_guardian.platforms.linux.linux_device_info import collect_usb_sysfs_details  # noqa: E402
from usb_guardian.platforms.linux.usbguard_manager import USBGuardManager  # noqa: E402

SAFE_PORT_RE = re.compile(r"^[0-9]+-[0-9]+(\.[0-9]+)*$")
SAFE_HEX_RE = re.compile(r"^[0-9a-fA-F]{4}$")


def _recover_sysfs_input_devices(sysfs_root: Path = Path("/sys/bus/usb/devices")) -> int:
    """Re-authorize pure HID (03h) and Hub (09h) ports in sysfs that do NOT expose Mass Storage."""
    recovered = 0
    if not sysfs_root.exists():
        return 0
    for child in sysfs_root.iterdir():
        if not SAFE_PORT_RE.match(child.name):
            continue
        details = collect_usb_sysfs_details(child)
        classes = set(details["interface_classes"])
        if (
            details["authorized"] is False
            and ("03" in classes or "09" in classes)
            and "08" not in classes
        ):
            try:
                (child / "authorized").write_text("1\n", encoding="utf-8")
                recovered += 1
            except OSError:
                pass
    return recovered


def _auto_gate_sysfs_port(
    bus_port: str, sysfs_root: Path = Path("/sys/bus/usb/devices")
) -> int:
    """Udev pre-/dev/sdb gate: unlock pure Hubs (09h) & pure HID (03h without 08h),
    while keeping Mass Storage (08h) & Composite BadUSB (03h+08h) locked at authorized=0."""
    if not bus_port or not SAFE_PORT_RE.match(bus_port):
        return 2
    port_dir = sysfs_root / bus_port
    auth_file = port_dir / "authorized"
    if not auth_file.exists():
        return 0

    details = collect_usb_sysfs_details(port_dir)
    classes = set(details["interface_classes"])
    if ("09" in classes or "03" in classes) and "08" not in classes:
        try:
            auth_file.write_text("1\n", encoding="utf-8")
            print(f"Auto-authorized safe pure HID/Hub port {bus_port}.")
        except OSError:
            return 1
    else:
        try:
            auth_file.write_text("0\n", encoding="utf-8")
            print(f"Held USB port {bus_port} at authorized=0 (classes={sorted(classes)}).")
        except OSError:
            return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="USB Guardian isolated privileged enforcer")
    parser.add_argument("action", choices=["allow", "block", "recover", "auto-gate"])
    parser.add_argument("--vid", default="")
    parser.add_argument("--pid", default="")
    parser.add_argument("--bus-port", default="")
    parser.add_argument("--serial", default="")
    args = parser.parse_args()

    if args.action == "auto-gate":
        return _auto_gate_sysfs_port(args.bus_port)

    manager = USBGuardManager()

    if args.action == "recover":
        messages: list[str] = []
        if manager.is_available():
            _ok, msg = manager.emergency_recover_input_devices()
            messages.append(msg)
        sysfs_cnt = _recover_sysfs_input_devices()
        messages.append(f"Sysfs recovery re-authorized {sysfs_cnt} pure HID/Hub port(s).")
        print(" ".join(messages))
        return 0

    if not SAFE_HEX_RE.match(args.vid) or not SAFE_HEX_RE.match(args.pid):
        print("Rejected: invalid 4-digit hex VID/PID.", file=sys.stderr)
        return 2

    if manager.is_available():
        if args.action == "allow":
            ok, msg = manager.allow_device(args.vid, args.pid, args.serial, args.bus_port)
        else:
            ok, msg = manager.block_device(args.vid, args.pid, args.serial, args.bus_port)
        if ok:
            print(msg)
            return 0

    if args.bus_port and SAFE_PORT_RE.match(args.bus_port):
        auth_file = Path("/sys/bus/usb/devices") / args.bus_port / "authorized"
        if auth_file.exists():
            auth_file.write_text("1\n" if args.action == "allow" else "0\n", encoding="utf-8")
            print(f"Sysfs port {args.bus_port} set to {args.action}.")
            return 0

    print("Unable to enforce USB state via USBGuard or sysfs.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

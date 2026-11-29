#!/usr/bin/env python3
"""Isolated privileged USB enforcement helper for Linux hosts.

Security design (Section 10 of USB Guardian specification):
The Flask web application MUST NOT run as root. Instead, administrators can allow
the unprivileged web/service user to invoke ONLY this minimal validated helper
via sudoers or a systemd socket unit to apply USBGuard or sysfs port controls.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from usb_guardian.platforms.linux.usbguard_manager import USBGuardManager  # noqa: E402

SAFE_PORT_RE = re.compile(r"^[0-9]+-[0-9]+(\.[0-9]+)*$")
SAFE_HEX_RE = re.compile(r"^[0-9a-fA-F]{4}$")


def main() -> int:
    parser = argparse.ArgumentParser(description="USB Guardian isolated privileged enforcer")
    parser.add_argument("action", choices=["allow", "block", "recover"])
    parser.add_argument("--vid", default="")
    parser.add_argument("--pid", default="")
    parser.add_argument("--bus-port", default="")
    parser.add_argument("--serial", default="")
    args = parser.parse_args()

    manager = USBGuardManager()

    if args.action == "recover":
        ok, msg = manager.emergency_recover_input_devices()
        print(msg)
        return 0 if ok else 1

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

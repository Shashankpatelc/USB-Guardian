#!/usr/bin/env python3
"""USB Guardian privileged helper (the only component that needs root).

Design goals, in order: tiny, auditable, and incapable of doing anything a
member of the ``usbguardian`` group could not do by hand as root.

Protocol: one JSON object per connection over a Unix socket, one response line.

    request : {"action": "<name>", "params": {...}}
    response: {"ok": true|false, "message": "...", "verified": bool, ...}

Allowed actions and exactly what they touch:

``status``            read-only; reports paths and whether USBGuard is present.
``authorize``         write ``1`` to ``/sys/bus/usb/devices/<port>/authorized``.
``deauthorize``       write ``0`` to the same file.
``recover_all``       write ``1`` to every ``authorized`` file (emergency).
``usbguard_status``   run ``usbguard list-devices``.
``usbguard_apply``    run ``usbguard append-rule`` with a rule built here.

Safety properties:

* only those six actions exist; anything else is refused
* port names are validated against ``^[0-9]+-[0-9.]+$`` and the resolved path
  must stay inside the real sysfs USB directory (no traversal, no symlink escape)
* USBGuard rules are constructed from validated 4-hex-digit IDs, never from
  client-supplied rule text — the client cannot inject arbitrary rules
* every command runs without a shell, with a fixed PATH and a timeout
* the socket is owned by group ``usbguardian`` with mode 0660; a socket that
  already exists is refused rather than silently replaced
* the helper never reads or writes the database and knows nothing about devices
  beyond the port string it is given

This file is deliberately dependency-free (standard library only) so it can be
audited in one sitting. Run it with ``--dry-run`` to exercise it unprivileged.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socketserver
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

DEFAULT_SOCKET = "/run/usbguardian/helper.sock"
DEFAULT_GROUP = "usbguardian"
SYSFS_USB = "/sys/bus/usb/drivers/usb"
PORT_RE = re.compile(r"^[0-9]{1,3}-[0-9]{1,3}(\.[0-9]{1,3}){0,3}$")
HEX_ID_RE = re.compile(r"^[0-9a-f]{4}$")
SERIAL_MAX = 128
ALLOWED_ACTIONS = {"status", "authorize", "deauthorize", "recover_all", "usbguard_status", "usbguard_apply"}
MAX_REQUEST_BYTES = 8192


class HelperError(Exception):
    pass


class Helper:
    def __init__(self, *, sysfs_usb: str = SYSFS_USB, dry_run: bool = False, socket_path: str = DEFAULT_SOCKET):
        self.sysfs_usb = Path(sysfs_usb)
        self.dry_run = dry_run
        self.socket_path = socket_path

    # ------------------------------------------------------------------
    def _authorized_file(self, port: str) -> Path:
        if not isinstance(port, str) or not PORT_RE.match(port):
            raise HelperError("invalid USB port name")
        root = self.sysfs_usb.resolve()
        candidate = (self.sysfs_usb / port / "authorized")
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise HelperError(f"port {port} does not exist") from exc
        if root not in resolved.parents:
            raise HelperError("refusing to touch a path outside the USB sysfs tree")
        if resolved.name != "authorized":
            raise HelperError("unexpected sysfs target")
        return resolved

    def _write_authorized(self, port: str, value: str) -> bool:
        path = self._authorized_file(port)
        if self.dry_run:
            # Reporting True here would let the dashboard claim a device was
            # blocked when nothing was written. Refuse honestly instead.
            raise HelperError("helper is in dry-run mode: no USB authorization change was made")
        try:
            with open(path, "w", encoding="ascii") as handle:
                handle.write(value)
        except OSError as exc:
            raise HelperError(f"kernel refused the authorization change: {exc}") from exc
        try:
            return path.read_text(encoding="ascii").strip() == value
        except OSError:
            return False

    # ------------------------------------------------------------------
    def status(self) -> dict[str, Any]:
        return {
            "ok": True,
            "message": "helper reachable",
            "root": os.geteuid() == 0,
            "dry_run": self.dry_run,
            "sysfs_usb": str(self.sysfs_usb),
            "sysfs_present": self.sysfs_usb.is_dir(),
            "usbguard_present": shutil.which("usbguard") is not None,
            "actions": sorted(ALLOWED_ACTIONS),
        }

    def authorize(self, port: str) -> dict[str, Any]:
        verified = self._write_authorized(port, "1")
        return {"ok": True, "verified": verified, "message": f"authorized port {port}" if verified else f"wrote 1 but could not verify port {port}"}

    def deauthorize(self, port: str) -> dict[str, Any]:
        verified = self._write_authorized(port, "0")
        return {
            "ok": True,
            "verified": verified,
            "message": f"deauthorized port {port}" if verified else f"wrote 0 but could not verify port {port}",
        }

    def recover_all(self) -> dict[str, Any]:
        changed = 0
        failed: list[str] = []
        for entry in sorted(self.sysfs_usb.glob("*-*")):
            if not PORT_RE.match(entry.name):
                continue
            try:
                self._write_authorized(entry.name, "1")
                changed += 1
            except HelperError as exc:
                failed.append(f"{entry.name}: {exc}")
        return {
            "ok": True,
            "verified": not failed,
            "message": f"re-authorized {changed} ports" + (f"; {len(failed)} failed" if failed else ""),
            "failed": failed,
        }

    # ------------------------------------------------------------------
    def _usbguard(self, arguments: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
        binary = shutil.which("usbguard")
        if binary is None:
            raise HelperError("usbguard is not installed")
        if self.dry_run:
            return 0, "dry-run", ""
        try:
            result = subprocess.run(
                [binary, *arguments],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise HelperError(f"usbguard failed: {exc}") from exc
        return result.returncode, result.stdout.strip(), result.stderr.strip()

    def usbguard_status(self) -> dict[str, Any]:
        code, out, err = self._usbguard(["list-devices"])
        return {"ok": code == 0, "message": "queried usbguard", "output": out[:4000], "error": err[:500]}

    def usbguard_apply(self, params: dict[str, Any]) -> dict[str, Any]:
        vendor = str(params.get("vendor_id", "")).lower()
        product = str(params.get("product_id", "")).lower()
        serial = params.get("serial")
        decision = str(params.get("decision", "block"))
        if not HEX_ID_RE.match(vendor) or not HEX_ID_RE.match(product):
            raise HelperError("vendor_id and product_id must be 4 hexadecimal digits")
        if decision not in ("block", "allow"):
            raise HelperError("decision must be 'block' or 'allow'")
        rule = f"{decision} id {vendor}:{product}"
        if serial:
            if not isinstance(serial, str) or len(serial) > SERIAL_MAX or any(ord(c) < 32 for c in serial):
                raise HelperError("serial is not acceptable")
            escaped = serial.replace("\\", "\\\\").replace('"', '\\"')
            rule += f' serial "{escaped}"'
        code, out, err = self._usbguard(["append-rule", rule])
        return {
            "ok": code == 0,
            "verified": code == 0,
            "message": f"applied rule: {rule}" if code == 0 else f"usbguard rejected the rule: {err[:200]}",
            "rule": rule,
        }

    # ------------------------------------------------------------------
    def handle(self, request: dict[str, Any]) -> dict[str, Any]:
        try:
            action = request.get("action")
            params = request.get("params") or {}
            if action not in ALLOWED_ACTIONS:
                return {"ok": False, "message": "unsupported action"}
            if not isinstance(params, dict):
                return {"ok": False, "message": "params must be an object"}
            if action == "status":
                return self.status()
            if action == "recover_all":
                return self.recover_all()
            if action == "usbguard_status":
                return self.usbguard_status()
            if action == "usbguard_apply":
                return self.usbguard_apply(params)
            port = params.get("port")
            if not isinstance(port, str):
                raise HelperError("port is required")
            if action == "authorize":
                return self.authorize(port)
            return self.deauthorize(port)
        except HelperError as exc:
            return {"ok": False, "message": str(exc)}
        except Exception as exc:  # noqa: BLE001 - never leak a traceback over the socket
            return {"ok": False, "message": f"helper error: {type(exc).__name__}"}


class Handler(socketserver.BaseRequestHandler):
    helper: Helper

    def handle(self) -> None:
        self.request.settimeout(10.0)
        buffer = b""
        while b"\n" not in buffer and len(buffer) < MAX_REQUEST_BYTES:
            chunk = self.request.recv(4096)
            if not chunk:
                break
            buffer += chunk
        if len(buffer) >= MAX_REQUEST_BYTES:
            response = {"ok": False, "message": "request too large"}
        else:
            try:
                request = json.loads(buffer.decode("utf-8").strip() or "{}")
                if not isinstance(request, dict):
                    raise ValueError
            except ValueError:
                response = {"ok": False, "message": "malformed request"}
            else:
                response = self.helper.handle(request)
        self.request.sendall((json.dumps(response) + "\n").encode("utf-8"))


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    allow_reuse_address = False


def serve(socket_path: str, group: str, *, dry_run: bool, sysfs_usb: str | None = None) -> int:
    helper = Helper(socket_path=socket_path, dry_run=dry_run, sysfs_usb=sysfs_usb or SYSFS_USB)
    path = Path(socket_path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    if path.exists() or path.is_socket():
        if stat.S_ISSOCK(path.lstat().st_mode):
            print(f"refusing to start: {path} already exists (is the helper already running?)", file=sys.stderr)
            return 1
        print(f"refusing to start: {path} exists and is not a socket", file=sys.stderr)
        return 1

    class BoundHandler(Handler):
        pass

    BoundHandler.helper = helper
    old_umask = os.umask(0o007)
    server = Server(str(path), BoundHandler)
    os.umask(old_umask)
    try:
        try:
            import grp

            gid = grp.getgrnam(group).gr_gid
            os.chown(path, 0, gid)
        except (KeyError, ImportError, PermissionError):
            if os.geteuid() == 0:
                print(
                    f"warning: group '{group}' does not exist; the socket is root-only. "
                    f"Create it with: sudo groupadd -r {group}",
                    file=sys.stderr,
                )
            gid = None
        os.chmod(path, 0o660)
        print(f"USB Guardian helper listening on {path} ({'dry-run' if dry_run else 'live'})")
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        try:
            path.unlink()
        except OSError:
            pass
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="USB Guardian privileged helper")
    parser.add_argument("--socket", default=DEFAULT_SOCKET)
    parser.add_argument("--group", default=DEFAULT_GROUP)
    parser.add_argument("--dry-run", action="store_true", help="never write to sysfs or run usbguard")
    parser.add_argument(
        "--sysfs-usb",
        default=None,
        help="USB sysfs directory (default /sys/bus/usb/devices); tests point this at a fixture tree",
    )
    parser.add_argument("--request", help="one-shot: send a JSON request to stdout instead of serving")
    args = parser.parse_args(argv)
    if args.request:
        try:
            payload = json.loads(args.request)
        except ValueError:
            print("invalid JSON for --request", file=sys.stderr)
            return 2
        helper = Helper(dry_run=args.dry_run, socket_path=args.socket, sysfs_usb=args.sysfs_usb or SYSFS_USB)
        print(json.dumps(helper.handle(payload)))
        return 0
    # A custom --sysfs-usb tree is the documented escape hatch for proving the
    # enforcement path as an ordinary user (fixture trees, CI, demos). It is NOT
    # a privilege bypass: the helper still only ever writes <dir>/<port>/authorized
    # for a port that validates and resolves inside that directory.
    fixture_tree = bool(args.sysfs_usb and os.path.realpath(args.sysfs_usb) != os.path.realpath(SYSFS_USB))
    if os.geteuid() != 0 and not args.dry_run and not fixture_tree:
        print(
            "The helper must run as root for the real /sys/bus/usb tree.\n"
            "  For a fixture tree (testing/demo, no root needed): pass --sysfs-usb <dir>.",
            file=sys.stderr,
        )
        return 1
    return serve(args.socket, args.group, dry_run=args.dry_run, sysfs_usb=args.sysfs_usb)


if __name__ == "__main__":
    sys.exit(main())

"""OS-level USB enforcement backends.

USB Guardian is explicit about the difference between:

* **database policy** — the dashboard decided a device is not allowed. Nothing
  in the kernel changes. The block device node still exists and can be mounted
  by anyone with permission. This is the default on an unprivileged system.
* **USBGuard** — the ``usbguard`` daemon holds USB authorization. A deny rule
  present *before* insertion stops the device being authorized, so the kernel
  never binds a driver and no block-device node is created. Blocking an
  already-inserted device through USBGuard deauthorizes it and the driver is
  unbound, which removes the node, but that happens after insertion, not
  "at zero milliseconds".
* **sysfs** — an explicitly configured, root-only mechanism that writes ``0``
  to ``/sys/bus/usb/devices/<port>/authorized`` for devices not on an allow
  list. This is always after-the-fact relative to insertion.

No backend here claims a guaranteed race-free window. The honest statement is:
pre-insertion enforcement is only possible with a rule already loaded into
USBGuard (or a kernel-level authorization default); everything else is
reactive.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Any, Protocol

from usbguardian.core.config import EnforcementConfig
from usbguardian.core.models import EnforcementLevel, USBDevice

log = logging.getLogger(__name__)


@dataclass
class BackendStatus:
    level: EnforcementLevel
    available: bool
    reason: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level.value,
            "available": self.available,
            "reason": self.reason,
            "details": self.details,
        }


@dataclass
class EnforcementResult:
    applied: bool
    backend: EnforcementLevel
    message: str
    verified: bool = False
    via_helper: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "applied": self.applied,
            "backend": self.backend.value,
            "message": self.message,
            "verified": self.verified,
            "via_helper": self.via_helper,
            "details": self.details,
        }


_USBGUARD_LINE = re.compile(
    r"^\s*(?P<id>\d+):\s+(?P<target>allow|block|reject)\s+id\s+"
    r"(?P<vendor>[0-9a-fA-F]{4}):(?P<product>[0-9a-fA-F]{4})"
)


@dataclass
class USBGuardDevice:
    """One parsed line of ``usbguard list-devices`` (the daemon's rule syntax)."""

    device_id: str
    target: str
    vendor_id: str
    product_id: str
    serial: str | None = None
    rule_text: str = ""


def parse_list_devices(output: str) -> list[USBGuardDevice]:
    """Parse ``usbguard list-devices`` output.

    Format (stable across USBGuard releases)::

        3: allow id 1d6b:0002 serial "0000:00:14.0" name "xHCI Host Controller"
        14: block id 0781:5583 serial "ABC" with-interface { 08:06:50 } via-port "1-3"
    """

    devices: list[USBGuardDevice] = []
    for line in output.splitlines():
        match = _USBGUARD_LINE.match(line)
        if not match:
            continue
        serial_match = re.search(r'\bserial\s+"((?:[^"\\]|\\.)*)"', line)
        devices.append(
            USBGuardDevice(
                device_id=match.group("id"),
                target=match.group("target"),
                vendor_id=match.group("vendor").lower(),
                product_id=match.group("product").lower(),
                serial=serial_match.group(1) if serial_match else None,
                rule_text=line.strip(),
            )
        )
    return devices


class EnforcementBackend(Protocol):
    level: EnforcementLevel

    def status(self) -> BackendStatus: ...

    def deny(self, device: USBDevice) -> EnforcementResult: ...

    def allow(self, device: USBDevice) -> EnforcementResult: ...


class NullBackend:
    """Database-only policy: honest about doing nothing to the OS."""

    level = EnforcementLevel.NONE

    def status(self) -> BackendStatus:
        return BackendStatus(
            level=EnforcementLevel.NONE,
            available=True,
            reason=(
                "No OS-level enforcement backend is active. Policy decisions are recorded in the database only; "
                "the operating system still exposes the device."
            ),
        )

    def deny(self, device: USBDevice) -> EnforcementResult:
        return EnforcementResult(
            applied=False,
            backend=EnforcementLevel.NONE,
            message="Recorded as denied in the database only; the OS still allows this device.",
        )

    def allow(self, device: USBDevice) -> EnforcementResult:
        return EnforcementResult(
            applied=False,
            backend=EnforcementLevel.NONE,
            message="Recorded as allowed in the database only; no OS change was needed.",
        )


def _run(command: list[str], *, timeout: float) -> tuple[int, str, str]:
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            # Never inherit a hostile environment; no shell involved.
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        )
        return completed.returncode, completed.stdout.strip(), completed.stderr.strip()
    except FileNotFoundError:
        return 127, "", f"{command[0]} not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"{command[0]} timed out after {timeout}s"
    except OSError as exc:
        return 126, "", str(exc)


class USBGuardBackend:
    """USBGuard CLI backend.

    Permanent deny rules are appended to the daemon policy
    (``usbguard append-rule``) *and* applied to any live device
    (``usbguard block-device``). Temporary authorization uses
    ``usbguard allow-device`` for the current device id only; USBGuard has no
    expiry concept, so temporary authorisation is undone by USB Guardian when
    it expires (and on restart, since USBGuard rules are authoritative).
    """

    level = EnforcementLevel.USBGUARD

    def __init__(self, config: EnforcementConfig, runner=None):
        self.config = config
        # ``None`` means "use the built-in subprocess runner". Callers such as
        # ``build_state()`` always pass this argument, so a bare default value
        # is not enough: an explicit None must not shadow it.
        self.runner = runner if runner is not None else _run

    def _binary(self) -> str | None:
        return shutil.which(self.config.usbguard_bin)

    def status(self) -> BackendStatus:
        try:
            return self._probe_status()
        except Exception as exc:  # noqa: BLE001 - a probe must never crash the app
            return BackendStatus(
                level=self.level,
                available=False,
                reason=f"USBGuard capability probe failed: {type(exc).__name__}: {exc}"[:300],
            )

    def _list_devices(self) -> tuple[int, list[USBGuardDevice], str]:
        """Run ``usbguard list-devices`` and parse the result.

        No format-specific flags: USBGuard releases differ in their option set
        and the bare command is the form every version accepts. ``--brief``
        never existed in any release, so passing it made a working daemon look
        unreachable because the daemon rejected the option.
        """

        binary = self._binary()
        if binary is None:
            return 127, [], "usbguard binary not found"
        try:
            code, out, err = self.runner(
                [binary, "list-devices"], timeout=self.config.command_timeout_seconds
            )
        except Exception as exc:  # noqa: BLE001 - a probe must never crash the app
            return 1, [], f"{type(exc).__name__}: {exc}"
        return code, parse_list_devices(out), (err or out or "")

    def _probe_status(self) -> BackendStatus:
        binary = self._binary()
        details: dict[str, Any] = {
            "binary": binary,
            "socket": self.config.usbguard_socket,
            "socket_present": os.path.exists(self.config.usbguard_socket),
        }
        if binary is None:
            return BackendStatus(
                level=self.level,
                available=False,
                reason="USBGuard is not installed (usbguard binary not found in PATH).",
                details=details,
            )
        code, devices, message = self._list_devices()
        details["daemon_reachable"] = code == 0
        if code != 0:
            lower = message.lower()
            permission = any(
                marker in lower
                for marker in ("permission", "not authorized", "access denied", "polkit", "root")
            )
            details["permission_denied"] = permission
            if permission:
                reason = (
                    "USBGuard is installed and its daemon appears to be running, but this unprivileged user may "
                    "not query it, so USB Guardian cannot read or change USBGuard state. Devices are still denied "
                    "by USBGuard's own rules; only dashboard-driven changes are unavailable. Grant access with: "
                    "sudo usbguard add-user <your-user> --devices=list,modify --policy=list"
                )
            else:
                reason = (
                    "USBGuard is installed but its daemon could not be queried "
                    f"({message[:200]}). Check that it is running: sudo systemctl status usbguard"
                )
            return BackendStatus(level=self.level, available=False, reason=reason, details=details)
        details["device_count"] = len(devices)
        details["blocked_count"] = len([entry for entry in devices if entry.target != "allow"])
        return BackendStatus(
            level=self.level,
            available=True,
            reason=(
                "USBGuard daemon is reachable. Rules already loaded in the daemon can deny a device before its "
                "block-device node is created. Changes made here are applied to live devices and appended as "
                "rules, so they also survive a replug."
            ),
            details=details,
        )

    def _find_device_id(self, device: USBDevice) -> str | None:
        """Runtime id USBGuard assigned to this device, if it is present."""
        if self._binary() is None:
            return None
        code, devices, _ = self._list_devices()
        if code != 0:
            return None
        best: tuple[int, str] | None = None
        for entry in devices:
            if entry.vendor_id != device.vendor_id or entry.product_id != device.product_id:
                continue
            score = 1
            if device.serial and entry.serial == device.serial:
                score = 3
            elif not device.serial:
                score = 2
            if best is None or score > best[0]:
                best = (score, entry.device_id)
        return best[1] if best else None

    def deny(self, device: USBDevice) -> EnforcementResult:
        binary = self._binary()
        if binary is None:
            return EnforcementResult(False, self.level, "USBGuard is not installed.")
        timeout = self.config.command_timeout_seconds
        device_id = self._find_device_id(device)
        # Permanent rule first so the device stays denied after replug when the
        # daemon applies it at insertion time.
        rule = f'block id {device.vendor_id}:{device.product_id}'
        if device.serial:
            rule += f' serial "{device.serial}"'
        code, out, err = self.runner([binary, "append-rule", rule], timeout=timeout)
        rule_applied = code == 0
        live_applied = False
        if device_id is not None:
            code2, out2, err2 = self.runner([binary, "block-device", device_id], timeout=timeout)
            live_applied = code2 == 0
            if not live_applied:
                err = err2 or err
        applied = rule_applied or live_applied
        message = (
            f"USBGuard rule '{rule}' appended and live device blocked."
            if rule_applied and live_applied
            else f"USBGuard rule appended; live device block {'succeeded' if live_applied else 'not applied'}."
            if rule_applied
            else f"USBGuard could not apply the rule: {(err or out or 'unknown error')[:200]}"
        )
        return EnforcementResult(
            applied=applied,
            backend=self.level,
            message=message,
            verified=live_applied,
            details={"rule": rule, "device_id": device_id, "stderr": err[:300]},
        )

    def allow(self, device: USBDevice) -> EnforcementResult:
        binary = self._binary()
        if binary is None:
            return EnforcementResult(False, self.level, "USBGuard is not installed.")
        timeout = self.config.command_timeout_seconds
        device_id = self._find_device_id(device)
        if device_id is None:
            return EnforcementResult(
                False,
                self.level,
                "Device is not currently present in USBGuard's device list; nothing to allow live.",
            )
        code, out, err = self.runner([binary, "allow-device", device_id], timeout=timeout)
        return EnforcementResult(
            applied=code == 0,
            backend=self.level,
            message=(
                "USBGuard authorized the live device."
                if code == 0
                else f"USBGuard could not authorize the device: {(err or out or 'unknown error')[:200]}"
            ),
            verified=code == 0,
            details={"device_id": device_id},
        )


class SysfsBackend:
    """Explicit, root-only sysfs authorization backend.

    Only active when the operator sets ``enforcement.backend = "sysfs"`` (or
    ``auto`` with the helper running) *and* the helper is available. The web
    process never writes to sysfs itself: the helper performs the write after
    validating the port path, and the path must match
    ``/sys/bus/usb/devices/<bus-port...>`` with no traversal.
    """

    level = EnforcementLevel.SYSFS

    def __init__(self, config: EnforcementConfig, *, helper=None):
        self.config = config
        self.helper = helper

    def status(self) -> BackendStatus:
        try:
            return self._probe_status()
        except Exception as exc:  # noqa: BLE001 - a probe must never crash the app
            return BackendStatus(
                self.level,
                False,
                f"sysfs capability probe failed: {type(exc).__name__}: {exc}"[:300],
            )

    def _probe_status(self) -> BackendStatus:
        sysfs_root = os.path.realpath(self.config.sysfs_path)
        present = os.path.isdir(sysfs_root)
        helper_ok = bool(self.helper and self.helper.available())
        details = {
            "sysfs_path": sysfs_root,
            "sysfs_present": present,
            "helper_available": helper_ok,
            "helper_socket": self.config.helper_socket,
        }
        if not present:
            return BackendStatus(self.level, False, "USB sysfs tree not found on this host.", details)
        if not helper_ok:
            return BackendStatus(
                self.level,
                False,
                "sysfs enforcement requires the privileged helper (run scripts/install_helper.sh); "
                "it is not reachable, so nothing is enforced.",
                details,
            )
        return BackendStatus(
            self.level,
            True,
            "sysfs authorization is enforced by the privileged helper for devices not on the allow list. "
            "This is reactive: it deauthorizes devices after insertion.",
            details,
        )

    def deny(self, device: USBDevice) -> EnforcementResult:
        if not self.helper or not self.helper.available():
            return EnforcementResult(False, self.level, "Privileged helper is not available.")
        if not device.port_path:
            return EnforcementResult(False, self.level, "Device has no sysfs port path; cannot deauthorize.")
        response = self.helper.call("deauthorize", {"port": device.port_path})
        return EnforcementResult(
            applied=bool(response.get("ok")),
            backend=self.level,
            message=str(response.get("message", "helper call finished")),
            verified=bool(response.get("verified")),
            via_helper=True,
            details=response,
        )

    def allow(self, device: USBDevice) -> EnforcementResult:
        if not self.helper or not self.helper.available():
            return EnforcementResult(False, self.level, "Privileged helper is not available.")
        if not device.port_path:
            return EnforcementResult(False, self.level, "Device has no sysfs port path; cannot authorize.")
        response = self.helper.call("authorize", {"port": device.port_path})
        return EnforcementResult(
            applied=bool(response.get("ok")),
            backend=self.level,
            message=str(response.get("message", "helper call finished")),
            verified=bool(response.get("verified")),
            via_helper=True,
            details=response,
        )


@dataclass
class Capabilities:
    is_root: bool
    usbguard: BackendStatus
    sysfs: BackendStatus
    helper_available: bool
    clamav: bool
    clamav_engine: str | None
    udev_available: bool
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_root": self.is_root,
            "usbguard": self.usbguard.to_dict(),
            "sysfs": self.sysfs.to_dict(),
            "helper_available": self.helper_available,
            "clamav": self.clamav,
            "clamav_engine": self.clamav_engine,
            "udev_available": self.udev_available,
            "notes": self.notes,
        }


class EnforcementManager:
    """Chooses and exposes the active backend."""

    def __init__(self, config: EnforcementConfig, *, helper=None, runner=None):
        self.config = config
        self.helper = helper
        self.usbguard = USBGuardBackend(config, runner=runner)
        self.sysfs = SysfsBackend(config, helper=helper)
        self.null = NullBackend()

    def capabilities(self) -> Capabilities:
        usbguard_status = self.usbguard.status()
        sysfs_status = self.sysfs.status()
        try:
            clamav_engine = self._clamav_engine()
        except Exception:  # noqa: BLE001 - optional tooling must not break startup
            clamav_engine = None
        notes = [
            "USB Guardian never claims to stop a device in zero milliseconds. Pre-insertion denial requires a "
            "USBGuard rule already loaded in the daemon.",
            "Without USBGuard or the privileged helper, policy decisions are database-only: the OS still allows the device.",
        ]
        return Capabilities(
            is_root=os.geteuid() == 0,
            usbguard=usbguard_status,
            sysfs=sysfs_status,
            helper_available=self._helper_available(),
            clamav=clamav_engine is not None,
            clamav_engine=clamav_engine,
            udev_available=_udev_available(),
            notes=notes,
        )

    def _helper_available(self) -> bool:
        """Never let a broken helper client abort capability reporting."""

        try:
            return bool(self.helper and self.helper.available())
        except Exception:  # noqa: BLE001 - optional privilege path
            return False

    def _clamav_engine(self) -> str | None:
        if shutil.which("clamdscan"):
            code, _, _ = _run(["clamdscan", "--version"], timeout=3)
            if code == 0:
                return "clamdscan"
        if shutil.which("clamscan"):
            code, _, _ = _run(["clamscan", "--version"], timeout=5)
            if code == 0:
                return "clamscan"
        return None

    def active_backend(self) -> tuple[EnforcementBackend, str]:
        """Return (backend, explanation)."""

        choice = self.config.backend
        usbguard_status = self.usbguard.status()
        if choice in ("auto", "usbguard") and usbguard_status.available:
            return self.usbguard, "USBGuard daemon detected; using USBGuard for enforcement."
        if choice == "usbguard":
            return self.null, f"USBGuard was requested but is unavailable: {usbguard_status.reason}"
        sysfs_status = self.sysfs.status()
        if choice in ("auto", "sysfs") and sysfs_status.available:
            return self.sysfs, "Privileged helper detected; using explicit sysfs authorization."
        if choice == "sysfs":
            return self.null, f"sysfs enforcement was requested but is unavailable: {sysfs_status.reason}"
        if choice == "none":
            return self.null, "Enforcement is disabled by configuration."
        return self.null, "No enforcement backend is available; policy is database-only."

    def backend_for_status(self, level: EnforcementLevel) -> EnforcementBackend:
        if level == EnforcementLevel.USBGUARD:
            return self.usbguard
        if level == EnforcementLevel.SYSFS:
            return self.sysfs
        return self.null


def _udev_available() -> bool:
    try:
        import pyudev  # noqa: F401

        return True
    except Exception:  # noqa: BLE001
        return False

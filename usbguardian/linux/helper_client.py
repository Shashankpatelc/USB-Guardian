"""Client for the small privileged helper.

The web dashboard runs unprivileged. Anything that needs root is done by
``scripts/usbguardian_helper.py``, a deliberately small daemon reachable over a
Unix socket that only members of the ``usbguardian`` group can open. This module
only *calls* that helper; it never performs privileged work itself.

Security properties of the client:

* fixed socket path from configuration (no user input reaches it)
* short timeout, no retries on destructive operations
* strict response validation (must be a JSON object with ``ok``)
* clear, typed failures the UI can display honestly
"""

from __future__ import annotations

import json
import logging
import socket
from dataclasses import dataclass
from typing import Any

log = logging.getLogger(__name__)

_ALLOWED_ACTIONS = frozenset(
    {
        "status",
        "authorize",
        "deauthorize",
        "usbguard_apply",
        "usbguard_status",
        "recover_all",
    }
)


@dataclass
class HelperError(Exception):
    message: str

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.message


class HelperClient:
    def __init__(self, socket_path: str, *, timeout: float = 5.0):
        self.socket_path = socket_path
        self.timeout = timeout

    def available(self) -> bool:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.5)
                sock.connect(self.socket_path)
                sock.sendall(b'{"action":"status"}\n')
                data = sock.recv(65536)
            payload = json.loads(data.decode("utf-8") or "{}")
            return bool(payload.get("ok"))
        except (OSError, ValueError):
            return False

    def call(self, action: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if action not in _ALLOWED_ACTIONS:
            raise HelperError(f"action '{action}' is not permitted by the helper protocol")
        if not self.socket_path:
            raise HelperError("helper socket path is not configured")
        request = json.dumps({"action": action, "params": params or {}}).encode("utf-8") + b"\n"
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect(self.socket_path)
                sock.sendall(request)
                chunks: list[bytes] = []
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    if len(b"".join(chunks)) > 1024 * 1024:
                        raise HelperError("helper response too large")
        except (OSError, socket.timeout) as exc:
            raise HelperError(f"could not reach the privileged helper: {exc}") from exc
        raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
        if not raw:
            raise HelperError("privileged helper returned an empty response")
        try:
            payload = json.loads(raw)
        except ValueError as exc:
            raise HelperError("privileged helper returned malformed JSON") from exc
        if not isinstance(payload, dict) or "ok" not in payload:
            raise HelperError("privileged helper response missing 'ok'")
        return payload

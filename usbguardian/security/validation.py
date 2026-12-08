"""Input validation for everything the dashboard accepts.

Rules of thumb used throughout:

* reject rather than repair, except for whitespace trimming
* bound every string length and every numeric range
* never interpolate user input into a shell command or a path without checks
* return structured problems so the UI can show all errors at once
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

FINGERPRINT_RE = re.compile(r"^fp1:[0-9a-f]{64}$")
HEX_ID_RE = re.compile(r"^[0-9a-f]{4}$")
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{2,31}$")
PORT_PATH_RE = re.compile(r"^[0-9]{1,3}-[0-9]{1,3}(\.[0-9]{1,3}){0,3}$")
BLOCK_DEVICE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,63}$")

ALLOWED_SCAN_STATUS = {"not_scanned", "pending", "running", "clean", "threats_found", "error", "unavailable"}


@dataclass
class ValidationResult:
    valid: bool
    value: Any = None
    problems: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"valid": self.valid, "problems": self.problems}


def validate_display_name(value: Any, *, maximum: int = 80) -> ValidationResult:
    """Accept human-readable names for simulated devices (descriptive only).

    Only used by the simulation endpoint, where the operator is inventing a
    device rather than describing real hardware. HTML escaping in templates
    still applies.
    """

    if value is None or value == "":
        return ValidationResult(True, None)
    if not isinstance(value, str):
        return ValidationResult(False, problems=["name must be text"])
    text = " ".join(value.split())
    if len(text) > maximum:
        return ValidationResult(False, problems=[f"name must be at most {maximum} characters"])
    if any(ord(ch) < 32 for ch in text):
        return ValidationResult(False, problems=["name must not contain control characters"])
    return ValidationResult(True, text or None)


def validate_fingerprint(value: Any) -> ValidationResult:
    if not isinstance(value, str) or not FINGERPRINT_RE.match(value):
        return ValidationResult(False, problems=["fingerprint must look like 'fp1:<64 lowercase hex characters>'"])
    return ValidationResult(True, value)


def validate_hex_id(value: Any, field_name: str = "id") -> ValidationResult:
    if not isinstance(value, str):
        return ValidationResult(False, problems=[f"{field_name} must be text"])
    text = value.strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if not re.fullmatch(r"[0-9a-f]{1,4}", text):
        return ValidationResult(False, problems=[f"{field_name} must be 1-4 hexadecimal digits"])
    return ValidationResult(True, text.zfill(4))


def validate_username(value: Any) -> ValidationResult:
    if not isinstance(value, str):
        return ValidationResult(False, problems=["username must be text"])
    text = value.strip().lower()
    if not USERNAME_RE.match(text):
        return ValidationResult(
            False,
            problems=["username must be 3-32 characters, start with a letter or digit, and use only a-z, 0-9, _.-"],
        )
    return ValidationResult(True, text)


def validate_serial(value: Any, *, maximum: int = 128) -> ValidationResult:
    if value is None or value == "":
        return ValidationResult(True, None)
    if not isinstance(value, str):
        return ValidationResult(False, problems=["serial must be text"])
    text = value.strip()
    if len(text) > maximum:
        return ValidationResult(False, problems=[f"serial must be at most {maximum} characters"])
    if any(ord(ch) < 32 for ch in text):
        return ValidationResult(False, problems=["serial must not contain control characters"])
    return ValidationResult(True, text or None)


def validate_label(value: Any, *, maximum: int = 64) -> ValidationResult:
    if value is None or value == "":
        return ValidationResult(True, None)
    if not isinstance(value, str):
        return ValidationResult(False, problems=["label must be text"])
    text = " ".join(value.split())
    if len(text) > maximum:
        return ValidationResult(False, problems=[f"label must be at most {maximum} characters"])
    if any(ord(ch) < 32 for ch in text):
        return ValidationResult(False, problems=["label must not contain control characters"])
    return ValidationResult(True, text or None)


def validate_notes(value: Any, *, maximum: int = 512) -> ValidationResult:
    if value is None or value == "":
        return ValidationResult(True, None)
    if not isinstance(value, str):
        return ValidationResult(False, problems=["notes must be text"])
    if len(value) > maximum:
        return ValidationResult(False, problems=[f"notes must be at most {maximum} characters"])
    if any(ord(ch) < 32 and ch not in "\n\t" for ch in value):
        return ValidationResult(False, problems=["notes must not contain control characters"])
    return ValidationResult(True, value.strip() or None)


def validate_minutes(value: Any, *, minimum: int, maximum: int) -> ValidationResult:
    if isinstance(value, bool):
        return ValidationResult(False, problems=["duration must be a whole number of minutes"])
    if isinstance(value, float) and not value.is_integer():
        return ValidationResult(False, problems=["duration must be a whole number of minutes"])
    if isinstance(value, str) and value.strip() and not value.strip().lstrip("+").isdigit():
        return ValidationResult(False, problems=["duration must be a whole number of minutes"])
    try:
        minutes = int(value)
    except (TypeError, ValueError):
        return ValidationResult(False, problems=["duration must be a whole number of minutes"])
    if not minimum <= minutes <= maximum:
        return ValidationResult(False, problems=[f"duration must be between {minimum} and {maximum} minutes"])
    return ValidationResult(True, minutes)


def validate_int_id(value: Any, field_name: str = "id") -> ValidationResult:
    if isinstance(value, bool):
        return ValidationResult(False, problems=[f"{field_name} must be a positive integer"])
    try:
        number = int(value)
    except (TypeError, ValueError):
        return ValidationResult(False, problems=[f"{field_name} must be a positive integer"])
    if number <= 0:
        return ValidationResult(False, problems=[f"{field_name} must be a positive integer"])
    return ValidationResult(True, number)


def validate_port_path(value: Any) -> ValidationResult:
    if not isinstance(value, str) or not PORT_PATH_RE.match(value):
        return ValidationResult(False, problems=["port path must be a kernel USB port name such as 1-2.3"])
    if value in (".", "..") or ".." in value or "/" in value:
        return ValidationResult(False, problems=["port path must not contain directory separators"])
    return ValidationResult(True, value)


def validate_block_device(value: Any) -> ValidationResult:
    if not isinstance(value, str) or not BLOCK_DEVICE_RE.match(value):
        return ValidationResult(False, problems=["block device name is invalid"])
    if "/" in value or ".." in value:
        return ValidationResult(False, problems=["block device name must not contain a path"])
    return ValidationResult(True, value)


def validate_mount_point(value: Any, *, allowed_prefix: str) -> ValidationResult:
    import os
    from pathlib import Path

    if not isinstance(value, str) or not value.startswith("/"):
        return ValidationResult(False, problems=["mount point must be an absolute path"])
    if ".." in Path(value).parts:
        return ValidationResult(False, problems=["mount point must not contain '..'"])
    normalised = os.path.normpath(value)
    prefix = os.path.normpath(allowed_prefix)
    if not (normalised == prefix or normalised.startswith(prefix.rstrip("/") + "/")):
        return ValidationResult(False, problems=[f"mount point must be below {allowed_prefix}"])
    return ValidationResult(True, normalised)


def validate_bool(value: Any, field_name: str) -> ValidationResult:
    if isinstance(value, bool):
        return ValidationResult(True, value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes", "on"}:
            return ValidationResult(True, True)
        if lowered in {"false", "0", "no", "off"}:
            return ValidationResult(True, False)
    return ValidationResult(False, problems=[f"{field_name} must be true or false"])


def validate_choice(value: Any, choices: Iterable[str], field_name: str) -> ValidationResult:
    allowed = list(choices)
    if not isinstance(value, str) or value not in allowed:
        return ValidationResult(False, problems=[f"{field_name} must be one of: {', '.join(allowed)}"])
    return ValidationResult(True, value)


def collect(*results: ValidationResult) -> tuple[bool, list[str]]:
    problems: list[str] = []
    for result in results:
        problems.extend(result.problems)
    return not problems, problems

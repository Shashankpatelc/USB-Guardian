"""Input validation and hardware identifier normalization routines."""

from __future__ import annotations

import re
from usb_guardian.utils.constants import GENERIC_OR_BOGUS_SERIALS

HEX_4_RE = re.compile(r"^[0-9a-f]{4}$")
FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_SERIAL_RE = re.compile(r"^[A-Za-z0-9._:\-/]{3,128}$")


def normalize_hex_id(value: str | None) -> str:
    """Normalize a 4-digit USB Vendor ID or Product ID (e.g., '0x0781' -> '0781')."""
    if not value:
        return ""
    cleaned = str(value).strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) < 4 and cleaned.isalnum() and all(c in "0123456789abcdef" for c in cleaned):
        cleaned = cleaned.zfill(4)
    return cleaned if HEX_4_RE.match(cleaned) else ""


def is_valid_hex_id(value: str | None) -> bool:
    """Return True if *value* normalizes to a valid 4-hex-digit USB ID (non-0000)."""
    norm = normalize_hex_id(value)
    return bool(norm and norm != "0000")


def normalize_serial(serial: str | None) -> str:
    """Clean whitespace and non-printable characters from a USB serial number."""
    if not serial:
        return ""
    cleaned = "".join(ch for ch in str(serial).strip() if ch.isprintable())
    return cleaned


def is_valid_serial(serial: str | None) -> bool:
    """Return True if *serial* is present, non-generic, and structurally plausible."""
    cleaned = normalize_serial(serial)
    if not cleaned:
        return False
    if cleaned.lower() in GENERIC_OR_BOGUS_SERIALS:
        return False
    # Reject all-identical-character serials like '0000000000000000' or 'FFFFFFFF'
    if len(set(cleaned.lower())) <= 1:
        return False
    return bool(SAFE_SERIAL_RE.match(cleaned))


def is_valid_fingerprint(fingerprint: str | None) -> bool:
    """Return True if *fingerprint* is a lowercase 64-char SHA-256 hex digest."""
    if not fingerprint:
        return False
    return bool(FINGERPRINT_RE.match(str(fingerprint).strip().lower()))


def normalize_interface_classes(classes: list[str] | tuple[str, ...] | str | None) -> list[str]:
    """Normalize USB interface class codes into sorted unique 2-digit lowercase hex codes."""
    if not classes:
        return []
    if isinstance(classes, str):
        raw_items = [item.strip() for item in re.split(r"[,;\s]+", classes) if item.strip()]
    else:
        raw_items = [str(item).strip() for item in classes if str(item).strip()]

    normalized: set[str] = set()
    for item in raw_items:
        code = item.lower()
        if code.startswith("0x"):
            code = code[2:]
        if len(code) == 1 and code in "0123456789abcdef":
            code = f"0{code}"
        if len(code) >= 2 and all(c in "0123456789abcdef" for c in code[:2]):
            normalized.add(code[:2])
    return sorted(normalized)

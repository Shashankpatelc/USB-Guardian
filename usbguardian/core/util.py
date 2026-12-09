"""Small, dependency-free helpers shared across layers."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

_WS_RE = re.compile(r"\s+")
_UNSAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def utcnow() -> datetime:
    """Timezone-aware UTC now (never use naive datetimes in this codebase)."""

    return datetime.now(timezone.utc)


def isoformat_z(value: datetime | None) -> str | None:
    """Serialize a datetime as ``YYYY-MM-DDTHH:MM:SSZ`` (UTC, second precision)."""

    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_iso8601(value: str | None) -> datetime | None:
    """Parse the subset of ISO 8601 timestamps this application writes."""

    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def in_future(value: str | datetime | None, *, now: datetime | None = None) -> bool:
    moment = value if isinstance(value, datetime) else parse_iso8601(value)
    if moment is None:
        return False
    reference = now or utcnow()
    return moment > reference


def normalize_text(value: str | None, *, max_length: int = 256) -> str | None:
    """Collapse whitespace and strip control characters from device metadata.

    Device strings come from firmware and must never be trusted: they are
    truncated, whitespace-normalised and stripped of control characters before
    being stored or rendered (templates still auto-escape them).
    """

    if value is None:
        return None
    # Any run of whitespace or control characters becomes a single space, so a
    # newline inside a device string cannot join two words and a stray carriage
    # return cannot leave a double space. Non-printable characters that are not
    # whitespace are dropped.
    chars: list[str] = []
    for ch in str(value):
        if ch.isspace():
            chars.append(" ")
        elif ch.isprintable():
            chars.append(ch)
    cleaned = _WS_RE.sub(" ", "".join(chars)).strip()
    if not cleaned:
        return None
    return cleaned[:max_length]


def normalize_hex_id(value: str | None) -> str | None:
    """Normalise a USB vendor/product ID to 4 lowercase hex digits."""

    if value is None:
        return None
    text = str(value).strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if not text:
        return None
    if not re.fullmatch(r"[0-9a-f]{1,4}", text):
        return None
    return text.zfill(4)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: str | os.PathLike[str], *, chunk_size: int = 1024 * 1024) -> str:
    """Hash a regular file without following symlinks or opening devices."""

    digest = hashlib.sha256()
    st = os.lstat(path)
    if not os.path.isfile(path) or os.path.islink(path):
        raise ValueError("refusing to hash a non-regular file")
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    del st
    return digest.hexdigest()


def safe_filename(name: str, *, fallback: str = "export") -> str:
    cleaned = _UNSAFE_FILENAME_RE.sub("-", str(name)).strip(".-")
    cleaned = cleaned[:120]
    return cleaned or fallback


def ensure_dir(path: str | os.PathLike[str], mode: int = 0o700) -> Path:
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True, mode=mode)
    try:
        current = p.stat().st_mode & 0o777
        if current & 0o077:
            os.chmod(p, mode)
    except OSError:
        pass
    return p


def atomic_write_text(path: str | os.PathLike[str], text: str, *, mode: int = 0o600) -> None:
    target = Path(path)
    ensure_dir(target.parent, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=".tmp-", suffix=target.suffix)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def json_dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def json_loads(text: str | None, default: Any = None) -> Any:
    if not text:
        return default
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return default


def human_bytes(size: int | float | None) -> str:
    if size is None:
        return "unknown"
    value = float(size)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(value) < 1024.0 or unit == "TiB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{value:.1f} TiB"


def human_duration(seconds: float | None) -> str:
    if seconds is None:
        return "unknown"
    total = int(round(seconds))
    if total < 60:
        return f"{total}s"
    minutes, secs = divmod(total, 60)
    if minutes < 60:
        return f"{minutes}m {secs}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes}m"


def clamp_int(value: Any, *, minimum: int, maximum: int, field: str) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be an integer") from exc
    if number < minimum or number > maximum:
        raise ValueError(f"{field} must be between {minimum} and {maximum}")
    return number


def clamp_float(value: Any, *, minimum: float, maximum: float, field: str) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be a number") from exc
    if not (minimum <= number <= maximum):
        raise ValueError(f"{field} must be between {minimum} and {maximum}")
    return number


def redact(value: str | None, *, keep: int = 2) -> str:
    """Redact a serial/path for public log lines while keeping a hint."""

    if not value:
        return ""
    text = str(value)
    if len(text) <= keep * 2:
        return "*" * len(text)
    return f"{text[:keep]}{'*' * max(3, len(text) - keep * 2)}{text[-keep:]}"


def expiry_from_now(minutes: int, *, now: datetime | None = None) -> datetime:
    return (now or utcnow()) + timedelta(minutes=minutes)

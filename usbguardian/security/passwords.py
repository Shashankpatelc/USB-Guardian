"""Password hashing and validation.

Uses PBKDF2-HMAC-SHA256 from the standard library (no extra dependency). The
stored format is::

    pbkdf2_sha256$<iterations>$<salt_b64>$<hash_b64>

``verify_password`` uses :func:`hmac.compare_digest` and parses defensively, so
a corrupted hash row never authenticates anyone.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets

ALGORITHM = "pbkdf2_sha256"
DEFAULT_ITERATIONS = 260_000
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256

_COMMON_PASSWORDS = frozenset(
    {
        "password",
        "password1",
        "password123",
        "admin",
        "admin123",
        "administrator",
        "letmein",
        "welcome",
        "welcome1",
        "qwerty",
        "qwerty123",
        "123456",
        "12345678",
        "123456789",
        "1234567890",
        "iloveyou",
        "changeme",
        "usbguardian",
        "usbguard",
        "monkey",
        "dragon",
        "football",
        "abc123",
        "trustno1",
        "root",
        "toor",
        "secret",
        "default",
    }
)


def _b64encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64decode(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def hash_password(password: str, *, iterations: int = DEFAULT_ITERATIONS, salt: bytes | None = None) -> str:
    if not isinstance(password, str) or not password:
        raise ValueError("password must be a non-empty string")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"password must be at most {MAX_PASSWORD_LENGTH} characters")
    if iterations < 100_000:
        raise ValueError("iteration count is too low")
    used_salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), used_salt, iterations)
    return f"{ALGORITHM}${iterations}${_b64encode(used_salt)}${_b64encode(digest)}"


def verify_password(password: str, stored: str | None) -> bool:
    if not password or not stored:
        return False
    try:
        algorithm, iterations_text, salt_text, hash_text = stored.split("$")
        if algorithm != ALGORITHM:
            return False
        iterations = int(iterations_text)
        if iterations < 100_000 or iterations > 5_000_000:
            return False
        salt = _b64decode(salt_text)
        expected = _b64decode(hash_text)
    except (ValueError, TypeError):
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(candidate, expected)


def password_problems(password: str, *, username: str | None = None) -> list[str]:
    """Return human-readable reasons a password is unacceptable (empty = fine)."""

    problems: list[str] = []
    if not isinstance(password, str):
        return ["password must be text"]
    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append(f"must be at least {MIN_PASSWORD_LENGTH} characters")
    if len(password) > MAX_PASSWORD_LENGTH:
        problems.append(f"must be at most {MAX_PASSWORD_LENGTH} characters")
    if password.strip() != password:
        problems.append("must not start or end with whitespace")
    if password.lower() in _COMMON_PASSWORDS:
        problems.append("is a commonly used password")
    if username and username.lower() in password.lower():
        problems.append("must not contain the administrator name")
    classes = sum(
        [
            bool(re.search(r"[a-z]", password)),
            bool(re.search(r"[A-Z]", password)),
            bool(re.search(r"[0-9]", password)),
            bool(re.search(r"[^A-Za-z0-9]", password)),
        ]
    )
    if classes < 3:
        problems.append("must combine at least three of: lowercase, uppercase, digits, symbols")
    if re.search(r"(.)\1{3,}", password):
        problems.append("must not repeat the same character four or more times")
    return problems


def needs_rehash(stored: str, *, target_iterations: int = DEFAULT_ITERATIONS) -> bool:
    try:
        algorithm, iterations_text, _, _ = stored.split("$")
        return algorithm != ALGORITHM or int(iterations_text) < target_iterations
    except (ValueError, TypeError):
        return True

"""Administrator authentication.

There is no default account and no password in the source tree. On first start
the launcher runs ``usbguardian create-admin`` (or the dashboard shows a
first-run setup screen, which is only reachable while zero administrators
exist). Passwords are stored as PBKDF2-SHA256 hashes.

Login throttling is two-layered: an in-memory per-IP limiter (fast, resets on
restart) and a persistent failed-attempt counter with lockout in the database.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from usbguardian.core.errors import (
    AuthenticationRequired,
    ConflictError,
    RateLimited,
    ValidationError,
)
from usbguardian.core.models import EventType
from usbguardian.core.util import isoformat_z, parse_iso8601, utcnow
from usbguardian.database.repositories import (
    AdminRepository,
    AuditRepository,
    EventRepository,
)
from usbguardian.security.passwords import (
    hash_password,
    needs_rehash,
    password_problems,
    verify_password,
)
from usbguardian.security.ratelimit import RateLimiter
from usbguardian.security.validation import validate_username

log = logging.getLogger(__name__)


@dataclass
class AuthResult:
    username: str
    must_change_password: bool


class AuthService:
    def __init__(
        self,
        admins: AdminRepository,
        events: EventRepository,
        audit: AuditRepository,
        *,
        max_failed_logins: int = 5,
        lockout_seconds: int = 300,
    ):
        self.admins = admins
        self.events = events
        self.audit = audit
        self.max_failed_logins = max_failed_logins
        self.lockout_seconds = lockout_seconds
        self.limiter = RateLimiter(
            max_attempts=max_failed_logins,
            window_seconds=max(60, lockout_seconds),
            lockout_seconds=lockout_seconds,
        )

    # ------------------------------------------------------------------
    def has_admin(self) -> bool:
        return self.admins.count() > 0

    def create_admin(self, username: str, password: str, *, actor: str = "launcher") -> None:
        if self.has_admin():
            raise ConflictError("an administrator already exists; use the password change action instead")
        validated = validate_username(username)
        if not validated.valid:
            raise ValidationError("invalid administrator name", details={"problems": validated.problems})
        problems = password_problems(password, username=validated.value)
        if problems:
            raise ValidationError("password does not meet requirements", details={"problems": problems})
        self.admins.create(validated.value, hash_password(password), must_change=False)
        self.audit.record(actor=actor, action="admin_created", target=validated.value)
        self.events.add(
            EventType.POLICY_CHANGED.value,
            f"Administrator account '{validated.value}' created.",
            actor=actor,
        )

    def authenticate(self, username: str, password: str, *, source_ip: str = "unknown") -> AuthResult:
        key = f"{source_ip}:{username[:64]}"
        allowed, retry_after = self.limiter.check(key)
        if not allowed:
            self.audit.record(
                actor=username or "unknown",
                action="login_throttled",
                outcome="blocked",
                detail={"retry_after": retry_after},
                source_ip=source_ip,
            )
            raise RateLimited(f"too many failed attempts; try again in {int(retry_after) + 1} seconds")

        record = self.admins.get_by_username((username or "").strip().lower())
        locked_until = parse_iso8601(record.get("locked_until")) if record else None
        if record and locked_until and locked_until > utcnow():
            raise RateLimited("this account is temporarily locked; try again later")

        valid = bool(record) and verify_password(password or "", record.get("password_hash") if record else None)
        if not valid:
            self.limiter.record_failure(key)
            if record:
                attempts = int(record.get("failed_attempts") or 0) + 1
                lock_until = None
                if attempts >= self.max_failed_logins:
                    from datetime import timedelta

                    lock_until = isoformat_z(utcnow() + timedelta(seconds=self.lockout_seconds))
                self.admins.record_login(record["username"], success=False, locked_until=lock_until)
            self.events.add(
                EventType.ADMIN_LOGIN_FAILED.value,
                f"Failed administrator login for '{username[:64]}'.",
                severity="medium",
                actor=username[:64],
                metadata={"source_ip": source_ip},
            )
            self.audit.record(actor=username or "unknown", action="login_failed", outcome="failure", source_ip=source_ip)
            # Same message for unknown user and wrong password: no account enumeration.
            raise AuthenticationRequired("invalid administrator name or password")

        assert record is not None
        self.limiter.reset(key)
        if needs_rehash(record["password_hash"]):
            self.admins.update_password(record["username"], hash_password(password))
        self.admins.record_login(record["username"], success=True)
        self.events.add(
            EventType.ADMIN_LOGIN.value,
            f"Administrator '{record['username']}' signed in.",
            actor=record["username"],
            metadata={"source_ip": source_ip},
        )
        self.audit.record(actor=record["username"], action="login", source_ip=source_ip)
        return AuthResult(username=record["username"], must_change_password=bool(record["must_change_password"]))

    def change_password(self, username: str, current: str, new: str) -> None:
        record = self.admins.get_by_username(username)
        if not record or not verify_password(current, record.get("password_hash")):
            self.audit.record(actor=username, action="password_change", outcome="failure")
            raise AuthenticationRequired("current password is incorrect")
        problems = password_problems(new, username=username)
        if problems:
            raise ValidationError("new password does not meet requirements", details={"problems": problems})
        if verify_password(new, record.get("password_hash")):
            raise ValidationError("new password must differ from the current password")
        self.admins.update_password(username, hash_password(new))
        self.audit.record(actor=username, action="password_change")
        self.events.add(EventType.POLICY_CHANGED.value, "Administrator password changed.", actor=username)

    def logout(self, username: str) -> None:
        self.events.add(EventType.ADMIN_LOGOUT.value, f"Administrator '{username}' signed out.", actor=username)
        self.audit.record(actor=username, action="logout")

    def password_policy(self) -> dict[str, Any]:
        from usbguardian.security.passwords import MIN_PASSWORD_LENGTH

        return {
            "min_length": MIN_PASSWORD_LENGTH,
            "requirements": [
                "at least 12 characters",
                "three of: lowercase, uppercase, digits, symbols",
                "not a common password",
                "must not contain the administrator name",
            ],
            "storage": "PBKDF2-HMAC-SHA256, 260000 iterations, per-user random salt",
        }

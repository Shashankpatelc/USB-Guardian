"""Application error hierarchy.

Every error carries a stable machine-readable ``code`` so the HTTP layer can map
it to a consistent JSON error body without leaking tracebacks to clients.
"""

from __future__ import annotations

from typing import Any


class UsbGuardianError(Exception):
    """Base class for all expected application errors."""

    code = "internal_error"
    http_status = 500

    def __init__(self, message: str, *, details: dict[str, Any] | None = None):
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.details:
            body["details"] = self.details
        return body


class ValidationError(UsbGuardianError):
    code = "validation_error"
    http_status = 400


class AuthenticationRequired(UsbGuardianError):
    code = "authentication_required"
    http_status = 401


class PermissionDenied(UsbGuardianError):
    code = "permission_denied"
    http_status = 403


class NotFound(UsbGuardianError):
    code = "not_found"
    http_status = 404


class ConflictError(UsbGuardianError):
    code = "conflict"
    http_status = 409


class RateLimited(UsbGuardianError):
    code = "rate_limited"
    http_status = 429


class CapabilityUnavailable(UsbGuardianError):
    """A feature needs root, USBGuard, ClamAV or a helper that is not present."""

    code = "capability_unavailable"
    http_status = 409


class EnforcementError(UsbGuardianError):
    code = "enforcement_error"
    http_status = 409


class ScanError(UsbGuardianError):
    code = "scan_error"
    http_status = 409


class QuarantineError(UsbGuardianError):
    code = "quarantine_error"
    http_status = 409


class ConfigError(UsbGuardianError):
    code = "config_error"
    http_status = 500

    def __init__(self, message: str, problems: list[str] | None = None):
        super().__init__(message, details={"problems": problems or []})
        self.problems = problems or []

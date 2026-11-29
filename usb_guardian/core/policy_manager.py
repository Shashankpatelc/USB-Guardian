"""Security policy management and typed policy evaluation helpers."""

from __future__ import annotations

from typing import Any

from usb_guardian.database.models import AuditLogRecord, PolicyRecord
from usb_guardian.database.repository import Repository
from usb_guardian.utils.validators import normalize_interface_classes


class PolicyManager:
    """Manages runtime Zero-Trust security policies backed by SQLite."""

    VALID_KEYS = frozenset(
        {
            "default_deny",
            "block_missing_serial",
            "block_composite_hid_storage",
            "require_full_identity_for_permanent_trust",
            "allow_temporary_authorization",
            "default_temporary_duration_minutes",
            "auto_scan_authorized_storage",
            "auto_quarantine_detected_threats",
            "restrict_trusted_device_on_malware",
            "allowed_usb_classes",
            "fail_safe_lockdown",
        }
    )

    def __init__(self, repository: Repository):
        self.repository = repository

    def list_policies(self) -> list[PolicyRecord]:
        return self.repository.list_policies()

    def get_all_as_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for item in self.repository.list_policies():
            result[item.key] = self._cast_value(item.value, item.value_type)
        return result

    @staticmethod
    def _cast_value(raw_value: str, value_type: str) -> Any:
        if value_type == "bool":
            return str(raw_value).strip().lower() in ("true", "1", "yes", "on")
        if value_type == "int":
            try:
                return int(raw_value)
            except (TypeError, ValueError):
                return 0
        if value_type == "list":
            return normalize_interface_classes(raw_value)
        return raw_value

    def get_bool(self, key: str, default: bool = True) -> bool:
        record = self.repository.get_policy(key)
        if not record:
            return default
        return bool(self._cast_value(record.value, "bool"))

    def get_int(self, key: str, default: int = 60) -> int:
        record = self.repository.get_policy(key)
        if not record:
            return default
        try:
            return int(record.value)
        except (TypeError, ValueError):
            return default

    def get_allowed_classes(self) -> list[str]:
        record = self.repository.get_policy("allowed_usb_classes")
        if not record:
            return ["03", "08", "09"]
        return normalize_interface_classes(record.value)

    def update_policy(
        self,
        key: str,
        value: Any,
        actor: str = "admin",
        ip_address: str = "",
    ) -> PolicyRecord:
        existing = self.repository.get_policy(key)
        if not existing:
            raise KeyError(f"Unknown security policy key: {key}")

        normalized_str = self._validate_and_serialize(existing.value_type, key, value)
        old_value = existing.value
        updated = self.repository.update_policy(key, normalized_str, updated_by=actor)
        if not updated:
            raise RuntimeError(f"Failed to update policy '{key}'")

        self.repository.add_audit_log(
            AuditLogRecord(
                actor=actor,
                action="policy_updated",
                details=f"Policy '{key}' changed from '{old_value}' to '{normalized_str}'",
                ip_address=ip_address,
            )
        )
        return updated

    @staticmethod
    def _validate_and_serialize(value_type: str, key: str, value: Any) -> str:
        if value_type == "bool":
            if isinstance(value, bool):
                return "true" if value else "false"
            lowered = str(value).strip().lower()
            if lowered in ("true", "1", "yes", "on"):
                return "true"
            if lowered in ("false", "0", "no", "off"):
                return "false"
            raise ValueError(f"Policy '{key}' expects a boolean value.")

        if value_type == "int":
            try:
                parsed = int(value)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Policy '{key}' expects an integer value.") from exc
            if parsed < 1 or parsed > 10080:
                raise ValueError(
                    f"Policy '{key}' must be between 1 and 10080 minutes."
                )
            return str(parsed)

        if value_type == "list":
            classes = normalize_interface_classes(value)
            if not classes:
                raise ValueError(
                    f"Policy '{key}' requires at least one valid 2-digit hex USB class code."
                )
            return ",".join(classes)

        return str(value).strip()

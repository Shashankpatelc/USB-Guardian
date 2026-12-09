"""Runtime policy settings: defaults from config, operator overrides in SQLite.

Overrides are validated against the same rules as the configuration file and
persisted, so a restart keeps them. The file remains the source of *structure*
(e.g. enforcement backend paths); only the tunable policy switches can be changed
from the dashboard.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from usbguardian.core.config import Config, PolicyConfig, policy_to_dict
from usbguardian.core.errors import ValidationError
from usbguardian.core.models import EventType
from usbguardian.database.repositories import (
    AuditRepository,
    EventRepository,
    SettingsRepository,
)


class PolicyService:
    BOOL_FIELDS = {
        "default_deny",
        "protect_input_devices",
        "protect_hubs",
        "require_complete_identity_for_permanent_trust",
        "block_composite_hid_storage",
        "auto_authorize_trusted_devices",
        "auto_enforce_denials",
        "scan_authorized_devices",
        "revoke_trust_on_threat",
        "block_device_on_threat",
    }
    INT_FIELDS = {
        "temporary_auth_default_minutes": (1, 43200),
        "temporary_auth_max_minutes": (1, 43200),
        "max_risk_score_for_auto_trust": (0, 100),
    }

    def __init__(
        self,
        config: Config,
        *,
        settings: SettingsRepository,
        events: EventRepository,
        audit: AuditRepository,
    ):
        self.base_config = config
        self.settings = settings
        self.events = events
        self.audit = audit
        self._current = self._apply_overrides(config.policy, settings.get_all())
        self._listeners: list[Any] = []

    # ------------------------------------------------------------------
    def _apply_overrides(self, policy: PolicyConfig, stored: dict[str, str]) -> PolicyConfig:
        changes: dict[str, Any] = {}
        for key, raw in stored.items():
            if key not in self.BOOL_FIELDS and key not in self.INT_FIELDS:
                continue
            try:
                if key in self.BOOL_FIELDS:
                    if raw not in ("True", "False", "true", "false", "1", "0"):
                        continue
                    changes[key] = raw in ("True", "true", "1")
                else:
                    changes[key] = int(raw)
            except (TypeError, ValueError):
                continue
        try:
            return replace(policy, **changes)
        except TypeError:
            return policy

    def subscribe(self, callback: Any) -> None:
        """Register a callback invoked with the new PolicyConfig on every change.

        Services hold a reference to the *effective* policy this way, instead of
        a copy that silently goes stale after the operator edits a setting.
        """

        self._listeners.append(callback)
        callback(self._current)

    def _publish(self) -> None:
        for callback in self._listeners:
            callback(self._current)

    @property
    def policy(self) -> PolicyConfig:
        return self._current

    def current_policy(self) -> PolicyConfig:
        return self._current

    def current(self) -> dict[str, Any]:
        return policy_to_dict(self._current)

    def defaults(self) -> dict[str, Any]:
        return policy_to_dict(self.base_config.policy)

    def update(self, changes: dict[str, Any], *, actor: str, source_ip: str | None = None) -> dict[str, Any]:
        problems: list[str] = []
        normalised: dict[str, Any] = {}
        for key, value in changes.items():
            if key in self.BOOL_FIELDS:
                if isinstance(value, bool):
                    normalised[key] = value
                elif isinstance(value, str) and value.lower() in {"true", "false"}:
                    normalised[key] = value.lower() == "true"
                else:
                    problems.append(f"{key} must be true or false")
            elif key in self.INT_FIELDS:
                minimum, maximum = self.INT_FIELDS[key]
                if isinstance(value, bool):
                    problems.append(f"{key} must be a whole number")
                    continue
                try:
                    number = int(value)
                except (TypeError, ValueError):
                    problems.append(f"{key} must be a whole number")
                    continue
                if not minimum <= number <= maximum:
                    problems.append(f"{key} must be between {minimum} and {maximum}")
                    continue
                normalised[key] = number
            else:
                problems.append(f"{key} is not a configurable policy setting")
        if problems:
            raise ValidationError("policy settings are invalid", details={"problems": problems})

        candidate_values = dict(self.settings.get_all())
        candidate_values.update({key: str(value) for key, value in normalised.items()})
        candidate = self._apply_overrides(self.base_config.policy, candidate_values)
        if candidate.temporary_auth_default_minutes > candidate.temporary_auth_max_minutes:
            raise ValidationError(
                "temporary authorization default cannot exceed the maximum",
                details={"problems": ["temporary_auth_default_minutes must be <= temporary_auth_max_minutes"]},
            )
        if not candidate.default_deny and candidate.require_complete_identity_for_permanent_trust is False:
            # Allowed, but noisy configurations deserve an audit note rather than silently accepting.
            pass
        before = policy_to_dict(self._current)
        self.settings.set_many(normalised, actor=actor)
        self._current = candidate
        self._publish()
        after = policy_to_dict(self._current)
        diff = {k: {"from": before.get(k), "to": v} for k, v in after.items() if before.get(k) != v}
        self.audit.record(actor=actor, action="policy_changed", detail=diff, source_ip=source_ip)
        self.events.add(
            EventType.POLICY_CHANGED.value,
            "Security policy updated: " + ", ".join(f"{k}={v['to']}" for k, v in diff.items()) if diff else "Security policy unchanged.",
            severity="medium",
            actor=actor,
            metadata={"changes": diff},
        )
        return {"policy": after, "changed": diff}

    def reset(self, *, actor: str, source_ip: str | None = None) -> dict[str, Any]:
        before = policy_to_dict(self._current)
        # Empty the override table directly: set_many({}) would be a no-op and
        # the defaults must win again after a reset.
        with self.settings.db.session() as conn:
            conn.execute("DELETE FROM settings")
        self._current = self.base_config.policy
        self._publish()
        after = policy_to_dict(self._current)
        self.audit.record(actor=actor, action="policy_reset", detail={"before": before, "after": after}, source_ip=source_ip)
        self.events.add(EventType.POLICY_CHANGED.value, "Security policy reset to configuration defaults.", actor=actor)
        return {"policy": after}

    def options(self) -> dict[str, Any]:
        """Metadata for rendering the settings form with help text."""

        return {
            "default_deny": {
                "label": "Default deny",
                "type": "bool",
                "help": "Deny every device that is not explicitly trusted. Disabling this weakens the zero-trust stance.",
            },
            "protect_input_devices": {
                "label": "Protect keyboards and mice",
                "type": "bool",
                "help": "Never deny a keyboard or mouse, so you cannot lock yourself out of your own machine.",
            },
            "protect_hubs": {
                "label": "Protect USB hubs",
                "type": "bool",
                "help": "Never deny hubs; denying a hub can disconnect everything behind it, including your keyboard.",
            },
            "require_complete_identity_for_permanent_trust": {
                "label": "Require complete identity for permanent trust",
                "type": "bool",
                "help": "Permanent trust needs VID, PID, interfaces and a real serial. Otherwise only temporary authorization is offered.",
            },
            "block_composite_hid_storage": {
                "label": "Block composite HID + storage devices",
                "type": "bool",
                "help": "Deny devices that present themselves as keyboard/mouse and storage at the same time.",
            },
            "temporary_auth_default_minutes": {
                "label": "Default temporary authorization (minutes)",
                "type": "int",
                "help": "Pre-filled duration when authorizing a device temporarily.",
            },
            "temporary_auth_max_minutes": {
                "label": "Maximum temporary authorization (minutes)",
                "type": "int",
                "help": "Upper bound for any temporary authorization (1 to 43200).",
            },
            "auto_authorize_trusted_devices": {
                "label": "Auto-authorize known trusted devices",
                "type": "bool",
                "help": "Treat an existing trust record as authorization when the device is reinserted.",
            },
            "auto_enforce_denials": {
                "label": "Block denied devices on this host",
                "type": "bool",
                "help": (
                    "Apply a policy denial to the OS immediately (USBGuard or the privileged helper). "
                    "With no backend installed this only records the decision; the dashboard says so on every event."
                ),
            },
            "scan_authorized_devices": {
                "label": "Scan authorized storage automatically",
                "type": "bool",
                "help": "Run a malware scan when an authorized storage device becomes mounted.",
            },
            "revoke_trust_on_threat": {
                "label": "Restrict device when malware is found",
                "type": "bool",
                "help": "Revoke trust after a positive detection. Hardware trust and file safety are separate decisions.",
            },
            "block_device_on_threat": {
                "label": "Blocklist device when malware is found",
                "type": "bool",
                "help": "Also add the device to the blocklist after a positive detection.",
            },
            "max_risk_score_for_auto_trust": {
                "label": "Risk score ceiling",
                "type": "int",
                "help": "Unknown devices scoring above this are denied with a high-risk reason.",
            },
        }

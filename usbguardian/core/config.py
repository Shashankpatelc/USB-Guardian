"""Configuration loading and validation.

Precedence (highest first):

1. environment variables (``USBG_*``) — useful for containers and tests
2. the configuration file (``config.toml``, TOML syntax, no extra dependency)
3. built-in defaults below

The configuration file is optional. A missing file is normal on first run: the
launcher copies ``config.example.toml`` to ``config.toml`` only if the user
agrees. There is no production credential anywhere in the defaults — the
administrator password hash and the Flask secret key are generated locally on
first start (see :mod:`usbguardian.services.auth_service`).
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import tomllib

from usbguardian.core.errors import ConfigError

TRUE_VALUES = {"1", "true", "yes", "on"}
FALSE_VALUES = {"0", "false", "no", "off"}

DEFAULT_IGNORED_VENDOR_IDS = ("1d6b",)  # Linux Foundation root hubs/controllers.


@dataclass(frozen=True)
class Paths:
    base_dir: Path
    data_dir: Path
    db_path: Path
    quarantine_dir: Path
    logs_dir: Path
    reports_dir: Path
    secret_key_path: Path
    config_path: Path

    @classmethod
    def build(cls, base_dir: str | os.PathLike[str], data_dir: str | os.PathLike[str] | None = None) -> "Paths":
        base = Path(base_dir).resolve()
        data = Path(data_dir).resolve() if data_dir else base / "data"
        return cls(
            base_dir=base,
            data_dir=data,
            db_path=data / "usbguardian.db",
            quarantine_dir=data / "quarantine",
            logs_dir=data / "logs",
            reports_dir=data / "reports",
            secret_key_path=data / "secret_key",
            config_path=Path(os.environ.get("USBG_CONFIG", base / "config.toml")),
        )


@dataclass(frozen=True)
class AppConfig:
    host: str = "127.0.0.1"
    port: int = 8770
    debug: bool = False
    #: Allow the dashboard to be framed by a parent page (preview/debug only).
    #: Disables ``X-Frame-Options`` and ``frame-ancestors``, and switches the
    #: session cookie to ``SameSite=Lax`` so it survives third-party framing.
    #: Never enable in production; see docs/SECURITY.md.
    allow_embedding: bool = False

    @property
    def base_url(self) -> str:
        host = self.host if self.host not in ("0.0.0.0", "::") else "127.0.0.1"
        return f"http://{host}:{self.port}"


@dataclass(frozen=True)
class SessionConfig:
    lifetime_minutes: int = 30
    idle_minutes: int = 10
    cookie_secure: bool = False  # True only behind TLS; default is localhost HTTP.
    cookie_name: str = "usbg_session"
    max_failed_logins: int = 5
    lockout_seconds: int = 300


@dataclass(frozen=True)
class DetectorConfig:
    poll_interval_seconds: float = 3.0
    use_udev: bool = True
    #: Simulated devices are for demos and tests only. They are labelled
    #: everywhere and never reported as real hardware.
    allow_simulation: bool = False
    simulation_script: str | None = None
    ignore_vendor_ids: tuple[str, ...] = DEFAULT_IGNORED_VENDOR_IDS


@dataclass(frozen=True)
class PolicyConfig:
    default_deny: bool = True
    protect_input_devices: bool = True
    protect_hubs: bool = True
    require_complete_identity_for_permanent_trust: bool = True
    block_composite_hid_storage: bool = True
    temporary_auth_default_minutes: int = 60
    temporary_auth_max_minutes: int = 1440
    #: When a device with an existing trust record is inserted, allow it
    #: without a database write (the record is the authorisation).
    auto_authorize_trusted_devices: bool = True
    #: Apply a denial to the OS as soon as the policy denies a newly connected
    #: device (USBGuard / privileged helper). Off means database-only decisions.
    auto_enforce_denials: bool = True
    scan_authorized_devices: bool = True
    revoke_trust_on_threat: bool = True
    block_device_on_threat: bool = True
    max_risk_score_for_auto_trust: int = 20


@dataclass(frozen=True)
class EnforcementConfig:
    #: ``auto`` picks USBGuard when its daemon is reachable, else sysfs when
    #: explicitly configured, else nothing (database-only policy).
    backend: str = "auto"
    usbguard_bin: str = "usbguard"
    usbguard_socket: str = "/run/usbguard/usbguard.socket"
    #: USBGuard rule file used when the daemon is not running and the helper
    #: is asked to apply rules for permanent blocks.
    usbguard_rule_file: str = "/etc/usbguard/rules.conf"
    sysfs_path: str = "/sys/bus/usb/drivers/usb"
    helper_socket: str = "/run/usbguardian/helper.sock"
    helper_group: str = "usbguardian"
    command_timeout_seconds: float = 10.0
    #: Refuse to apply a policy that would deny the local keyboard, mouse or
    #: USB hub unless the operator explicitly overrides it.
    input_lockout_guard: bool = True


@dataclass(frozen=True)
class ScannerConfig:
    enabled: bool = True
    prefer_clamav: bool = True
    clamdscan_bin: str = "clamdscan"
    clamscan_bin: str = "clamscan"
    timeout_seconds: int = 1800
    max_file_size_bytes: int = 512 * 1024 * 1024
    max_files_per_scan: int = 50000
    scan_hidden: bool = True
    #: Scan only mounted filesystems that live below this prefix.
    mount_allow_prefix: str = "/media/"
    #: Heuristic checks run even when ClamAV is present.
    run_builtin_checks_with_clamav: bool = True


@dataclass(frozen=True)
class QuarantineConfig:
    dir: str = "data/quarantine"
    max_bytes: int = 512 * 1024 * 1024
    #: Files bigger than this are not moved into quarantine (they are reported
    #: as a manual action instead, so we never fill the disk).
    max_file_bytes: int = 64 * 1024 * 1024
    #: Keep the original bytes? ``move`` isolates the file. Deleting instead is
    #: never automatic: destructive actions are always administrator-initiated.
    mode: str = "move"


@dataclass(frozen=True)
class Config:
    paths: Paths = field(default_factory=lambda: Paths.build(Path.cwd()))
    app: AppConfig = field(default_factory=AppConfig)
    session: SessionConfig = field(default_factory=SessionConfig)
    detector: DetectorConfig = field(default_factory=DetectorConfig)
    policy: PolicyConfig = field(default_factory=PolicyConfig)
    enforcement: EnforcementConfig = field(default_factory=EnforcementConfig)
    scanner: ScannerConfig = field(default_factory=ScannerConfig)
    quarantine: QuarantineConfig = field(default_factory=QuarantineConfig)
    raw: dict[str, Any] = field(default_factory=dict)
    warnings: tuple[str, ...] = ()

    def with_paths(self, paths: Paths) -> "Config":
        return replace(self, paths=paths)


# --------------------------------------------------------------------------
# parsing helpers
# --------------------------------------------------------------------------
def _as_bool(value: Any, field_name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    text = str(value).strip().lower()
    if text in TRUE_VALUES:
        return True
    if text in FALSE_VALUES:
        return False
    raise ConfigError(f"invalid boolean for {field_name}: {value!r}")


def _as_int(value: Any, field_name: str, *, minimum: int, maximum: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{field_name} must be an integer, got {value!r}") from exc
    if not minimum <= number <= maximum:
        raise ConfigError(f"{field_name} must be between {minimum} and {maximum}, got {number}")
    return number


def _as_float(value: Any, field_name: str, *, minimum: float, maximum: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{field_name} must be a number, got {value!r}") from exc
    if not minimum <= number <= maximum:
        raise ConfigError(f"{field_name} must be between {minimum} and {maximum}, got {number}")
    return number


def _as_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{field_name} must be a non-empty string")
    return value.strip()


def _as_str_list(value: Any, field_name: str) -> tuple[str, ...]:
    if isinstance(value, str):
        items = [part.strip() for part in value.split(",")]
    elif isinstance(value, (list, tuple)):
        items = [str(part).strip() for part in value]
    else:
        raise ConfigError(f"{field_name} must be a list of strings")
    return tuple(item for item in items if item)


def _section(raw: dict[str, Any], name: str) -> dict[str, Any]:
    section = raw.get(name, {})
    if section is None:
        return {}
    if not isinstance(section, dict):
        raise ConfigError(f"config section [{name}] must be a table")
    return section


def _app_from(raw: dict[str, Any]) -> AppConfig:
    sec = _section(raw, "app")
    defaults = AppConfig()
    host = _as_str(sec.get("host", os.environ.get("USBG_HOST", defaults.host)), "app.host")
    port = _as_int(sec.get("port", os.environ.get("USBG_PORT", defaults.port)), "app.port", minimum=1, maximum=65535)
    debug = _as_bool(sec.get("debug", os.environ.get("USBG_DEBUG", defaults.debug)), "app.debug")
    allow_embedding = _env_bool(
        "USBG_ALLOW_EMBED",
        _as_bool(sec.get("allow_embedding", defaults.allow_embedding), "app.allow_embedding"),
    )
    return AppConfig(host=host, port=port, debug=debug, allow_embedding=allow_embedding)


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return _as_bool(raw, name)


def load_config(
    path: str | os.PathLike[str] | None = None,
    *,
    base_dir: str | os.PathLike[str] | None = None,
    data_dir: str | os.PathLike[str] | None = None,
    overrides: dict[str, Any] | None = None,
    use_default_file: bool = True,
) -> Config:
    """Load and validate configuration. Raises :class:`ConfigError` on problems."""

    root = Path(base_dir or Path(__file__).resolve().parents[2])
    supplied = path or os.environ.get("USBG_CONFIG")
    config_path = Path(supplied).resolve() if supplied else root / "config.toml"
    if not supplied and not use_default_file:
        # Used by the test suite: never pick up a developer's local config.toml,
        # so results depend only on documented defaults plus explicit overrides.
        config_path = None
    raw: dict[str, Any] = {}
    warnings: list[str] = []

    if config_path is not None and config_path.is_file():
        try:
            with open(config_path, "rb") as handle:
                raw = tomllib.load(handle)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ConfigError(f"cannot read configuration {config_path}: {exc}") from exc
    elif supplied:
        # An explicitly requested file that does not exist is an error; the
        # default path simply means "first run".
        raise ConfigError(f"configuration file not found: {config_path}")

    if overrides:
        for key, value in overrides.items():
            raw[key] = value

    paths = Paths.build(root, data_dir or os.environ.get("USBG_DATA_DIR"))
    if supplied:
        paths = replace(paths, config_path=config_path)

    app = _app_from(raw)

    sess_raw = _section(raw, "session")
    session_defaults = SessionConfig()
    session = SessionConfig(
        lifetime_minutes=_as_int(
            sess_raw.get("lifetime_minutes", session_defaults.lifetime_minutes),
            "session.lifetime_minutes",
            minimum=5,
            maximum=1440,
        ),
        idle_minutes=_as_int(
            sess_raw.get("idle_minutes", session_defaults.idle_minutes),
            "session.idle_minutes",
            minimum=1,
            maximum=1440,
        ),
        cookie_secure=_env_bool(
            "USBG_COOKIE_SECURE",
            _as_bool(sess_raw.get("cookie_secure", session_defaults.cookie_secure), "session.cookie_secure"),
        ),
        cookie_name=_as_str(sess_raw.get("cookie_name", session_defaults.cookie_name), "session.cookie_name")
        if _is_cookie_name_safe(sess_raw.get("cookie_name", session_defaults.cookie_name))
        else "usbg_session",
        max_failed_logins=_as_int(
            sess_raw.get("max_failed_logins", session_defaults.max_failed_logins),
            "session.max_failed_logins",
            minimum=1,
            maximum=100,
        ),
        lockout_seconds=_as_int(
            sess_raw.get("lockout_seconds", session_defaults.lockout_seconds),
            "session.lockout_seconds",
            minimum=0,
            maximum=86400,
        ),
    )
    if session.cookie_secure:
        warnings.append(
            "session.cookie_secure is enabled: the dashboard must be served over HTTPS or cookies will be rejected."
        )

    det_raw = _section(raw, "detector")
    det_defaults = DetectorConfig()
    detector = DetectorConfig(
        poll_interval_seconds=_as_float(
            det_raw.get("poll_interval_seconds", det_defaults.poll_interval_seconds),
            "detector.poll_interval_seconds",
            minimum=0.5,
            maximum=300.0,
        ),
        use_udev=_as_bool(det_raw.get("use_udev", det_defaults.use_udev), "detector.use_udev"),
        allow_simulation=_env_bool(
            "USBG_ALLOW_SIMULATION",
            _as_bool(det_raw.get("allow_simulation", det_defaults.allow_simulation), "detector.allow_simulation"),
        ),
        simulation_script=det_raw.get("simulation_script") and _as_str(det_raw["simulation_script"], "detector.simulation_script"),
        ignore_vendor_ids=tuple(
            item.lower()
            for item in _as_str_list(
                det_raw.get("ignore_vendor_ids", list(det_defaults.ignore_vendor_ids)),
                "detector.ignore_vendor_ids",
            )
        ),
    )

    pol_raw = _section(raw, "policy")
    pol_defaults = PolicyConfig()
    policy = PolicyConfig(
        default_deny=_as_bool(pol_raw.get("default_deny", pol_defaults.default_deny), "policy.default_deny"),
        protect_input_devices=_as_bool(
            pol_raw.get("protect_input_devices", pol_defaults.protect_input_devices), "policy.protect_input_devices"
        ),
        protect_hubs=_as_bool(pol_raw.get("protect_hubs", pol_defaults.protect_hubs), "policy.protect_hubs"),
        require_complete_identity_for_permanent_trust=_as_bool(
            pol_raw.get(
                "require_complete_identity_for_permanent_trust",
                pol_defaults.require_complete_identity_for_permanent_trust,
            ),
            "policy.require_complete_identity_for_permanent_trust",
        ),
        block_composite_hid_storage=_as_bool(
            pol_raw.get("block_composite_hid_storage", pol_defaults.block_composite_hid_storage),
            "policy.block_composite_hid_storage",
        ),
        temporary_auth_default_minutes=_as_int(
            pol_raw.get("temporary_auth_default_minutes", pol_defaults.temporary_auth_default_minutes),
            "policy.temporary_auth_default_minutes",
            minimum=1,
            maximum=43200,
        ),
        temporary_auth_max_minutes=_as_int(
            pol_raw.get("temporary_auth_max_minutes", pol_defaults.temporary_auth_max_minutes),
            "policy.temporary_auth_max_minutes",
            minimum=1,
            maximum=43200,
        ),
        auto_authorize_trusted_devices=_as_bool(
            pol_raw.get("auto_authorize_trusted_devices", pol_defaults.auto_authorize_trusted_devices),
            "policy.auto_authorize_trusted_devices",
        ),
        auto_enforce_denials=_as_bool(
            pol_raw.get("auto_enforce_denials", pol_defaults.auto_enforce_denials),
            "policy.auto_enforce_denials",
        ),
        scan_authorized_devices=_as_bool(
            pol_raw.get("scan_authorized_devices", pol_defaults.scan_authorized_devices),
            "policy.scan_authorized_devices",
        ),
        revoke_trust_on_threat=_as_bool(
            pol_raw.get("revoke_trust_on_threat", pol_defaults.revoke_trust_on_threat),
            "policy.revoke_trust_on_threat",
        ),
        block_device_on_threat=_as_bool(
            pol_raw.get("block_device_on_threat", pol_defaults.block_device_on_threat),
            "policy.block_device_on_threat",
        ),
        max_risk_score_for_auto_trust=_as_int(
            pol_raw.get("max_risk_score_for_auto_trust", pol_defaults.max_risk_score_for_auto_trust),
            "policy.max_risk_score_for_auto_trust",
            minimum=0,
            maximum=100,
        ),
    )
    if policy.temporary_auth_default_minutes > policy.temporary_auth_max_minutes:
        raise ConfigError("policy.temporary_auth_default_minutes must not exceed policy.temporary_auth_max_minutes")

    enf_raw = _section(raw, "enforcement")
    enf_defaults = EnforcementConfig()
    backend = str(enf_raw.get("backend", os.environ.get("USBG_ENFORCEMENT_BACKEND", enf_defaults.backend))).strip().lower()
    if backend not in {"auto", "usbguard", "sysfs", "none"}:
        raise ConfigError("enforcement.backend must be one of: auto, usbguard, sysfs, none")
    enforcement = EnforcementConfig(
        backend=backend,
        usbguard_bin=_as_str(enf_raw.get("usbguard_bin", enf_defaults.usbguard_bin), "enforcement.usbguard_bin"),
        usbguard_socket=_as_str(
            os.environ.get("USBG_USBGUARD_SOCKET", enf_raw.get("usbguard_socket", enf_defaults.usbguard_socket)),
            "enforcement.usbguard_socket",
        ),
        usbguard_rule_file=_as_str(
            enf_raw.get("usbguard_rule_file", enf_defaults.usbguard_rule_file), "enforcement.usbguard_rule_file"
        ),
        sysfs_path=_as_str(enf_raw.get("sysfs_path", enf_defaults.sysfs_path), "enforcement.sysfs_path"),
        helper_socket=_as_str(
            os.environ.get("USBG_HELPER_SOCKET", enf_raw.get("helper_socket", enf_defaults.helper_socket)),
            "enforcement.helper_socket",
        ),
        helper_group=_as_str(enf_raw.get("helper_group", enf_defaults.helper_group), "enforcement.helper_group"),
        command_timeout_seconds=_as_float(
            enf_raw.get("command_timeout_seconds", enf_defaults.command_timeout_seconds),
            "enforcement.command_timeout_seconds",
            minimum=1.0,
            maximum=60.0,
        ),
        input_lockout_guard=_as_bool(
            enf_raw.get("input_lockout_guard", enf_defaults.input_lockout_guard), "enforcement.input_lockout_guard"
        ),
    )

    scan_raw = _section(raw, "scanner")
    scan_defaults = ScannerConfig()
    scanner = ScannerConfig(
        enabled=_env_bool(
            "USBG_SCANNER_ENABLED", _as_bool(scan_raw.get("enabled", scan_defaults.enabled), "scanner.enabled")
        ),
        prefer_clamav=_as_bool(scan_raw.get("prefer_clamav", scan_defaults.prefer_clamav), "scanner.prefer_clamav"),
        clamdscan_bin=_as_str(scan_raw.get("clamdscan_bin", scan_defaults.clamdscan_bin), "scanner.clamdscan_bin"),
        clamscan_bin=_as_str(scan_raw.get("clamscan_bin", scan_defaults.clamscan_bin), "scanner.clamscan_bin"),
        timeout_seconds=_as_int(
            scan_raw.get("timeout_seconds", scan_defaults.timeout_seconds),
            "scanner.timeout_seconds",
            minimum=10,
            maximum=86400,
        ),
        max_file_size_bytes=_as_int(
            scan_raw.get("max_file_size_bytes", scan_defaults.max_file_size_bytes),
            "scanner.max_file_size_bytes",
            minimum=1024,
            maximum=10 * 1024 * 1024 * 1024,
        ),
        max_files_per_scan=_as_int(
            scan_raw.get("max_files_per_scan", scan_defaults.max_files_per_scan),
            "scanner.max_files_per_scan",
            minimum=1,
            maximum=10_000_000,
        ),
        scan_hidden=_as_bool(scan_raw.get("scan_hidden", scan_defaults.scan_hidden), "scanner.scan_hidden"),
        mount_allow_prefix=_as_str(
            scan_raw.get("mount_allow_prefix", scan_defaults.mount_allow_prefix), "scanner.mount_allow_prefix"
        ),
        run_builtin_checks_with_clamav=_as_bool(
            scan_raw.get("run_builtin_checks_with_clamav", scan_defaults.run_builtin_checks_with_clamav),
            "scanner.run_builtin_checks_with_clamav",
        ),
    )

    quar_raw = _section(raw, "quarantine")
    quar_defaults = QuarantineConfig()
    mode = str(quar_raw.get("mode", quar_defaults.mode)).strip().lower()
    if mode not in {"move", "copy"}:
        raise ConfigError("quarantine.mode must be 'move' or 'copy'")
    quarantine = QuarantineConfig(
        dir=str(paths.quarantine_dir),
        max_bytes=_as_int(
            quar_raw.get("max_bytes", quar_defaults.max_bytes), "quarantine.max_bytes", minimum=1024, maximum=10**12
        ),
        max_file_bytes=_as_int(
            quar_raw.get("max_file_bytes", quar_defaults.max_file_bytes),
            "quarantine.max_file_bytes",
            minimum=1024,
            maximum=10**12,
        ),
        mode=mode,
    )

    return Config(
        paths=paths,
        app=app,
        session=session,
        detector=detector,
        policy=policy,
        enforcement=enforcement,
        scanner=scanner,
        quarantine=quarantine,
        raw=raw,
        warnings=tuple(warnings),
    )


def _is_cookie_name_safe(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    return all(ch.isalnum() or ch in "-_" for ch in value)


def generate_secret_key(path: Path) -> str:
    """Read (or create) a 256-bit secret key stored with 0600 permissions."""

    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        key = path.read_text(encoding="utf-8").strip()
        if len(key) >= 32:
            return key
    key = secrets.token_urlsafe(48)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, key.encode("utf-8"))
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


def policy_to_dict(policy: PolicyConfig) -> dict[str, Any]:
    return {
        "default_deny": policy.default_deny,
        "protect_input_devices": policy.protect_input_devices,
        "protect_hubs": policy.protect_hubs,
        "require_complete_identity_for_permanent_trust": policy.require_complete_identity_for_permanent_trust,
        "block_composite_hid_storage": policy.block_composite_hid_storage,
        "temporary_auth_default_minutes": policy.temporary_auth_default_minutes,
        "temporary_auth_max_minutes": policy.temporary_auth_max_minutes,
        "auto_authorize_trusted_devices": policy.auto_authorize_trusted_devices,
        "auto_enforce_denials": policy.auto_enforce_denials,
        "scan_authorized_devices": policy.scan_authorized_devices,
        "revoke_trust_on_threat": policy.revoke_trust_on_threat,
        "block_device_on_threat": policy.block_device_on_threat,
        "max_risk_score_for_auto_trust": policy.max_risk_score_for_auto_trust,
    }

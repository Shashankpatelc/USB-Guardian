"""System-wide constants for USB Guardian."""

from __future__ import annotations

# Device trust / authorization states (strictly separated from file scan status)
TRUST_UNKNOWN = "unknown"
TRUST_TRUSTED = "trusted"
TRUST_TEMPORARY = "temporarily_authorized"
TRUST_BLOCKED = "blocked"
TRUST_SUSPICIOUS = "suspicious"
TRUST_RESTRICTED = "restricted"

DEVICE_TRUST_STATES = (
    TRUST_UNKNOWN,
    TRUST_TRUSTED,
    TRUST_TEMPORARY,
    TRUST_BLOCKED,
    TRUST_SUSPICIOUS,
    TRUST_RESTRICTED,
)

# Security engine decision actions
ACTION_ALLOW = "allow"
ACTION_ALLOW_TEMPORARY = "allow_temporary"
ACTION_BLOCK = "block"
ACTION_BLOCK_ALERT = "block_and_alert"
ACTION_RESTRICT_INVESTIGATE = "restrict_and_investigate"

DECISION_ACTIONS = (
    ACTION_ALLOW,
    ACTION_ALLOW_TEMPORARY,
    ACTION_BLOCK,
    ACTION_BLOCK_ALERT,
    ACTION_RESTRICT_INVESTIGATE,
)

# Risk levels
RISK_LOW = "low"
RISK_MEDIUM = "medium"
RISK_HIGH = "high"
RISK_CRITICAL = "critical"

RISK_LEVELS = (RISK_LOW, RISK_MEDIUM, RISK_HIGH, RISK_CRITICAL)

# Alert severities
SEVERITY_INFO = "info"
SEVERITY_LOW = "low"
SEVERITY_MEDIUM = "medium"
SEVERITY_HIGH = "high"
SEVERITY_CRITICAL = "critical"

ALERT_SEVERITIES = (
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_HIGH,
    SEVERITY_CRITICAL,
)

# OS Enforcement modes - explicitly distinguishes real OS blocking vs policy-only / simulated
ENFORCEMENT_OS_USBGUARD = "os_usbguard"
ENFORCEMENT_OS_SYSFS = "os_linux_sysfs"
ENFORCEMENT_OS_WINDOWS_PNP = "os_windows_pnp"
ENFORCEMENT_OS_WINDOWS_REGISTRY = "os_windows_registry"
ENFORCEMENT_PRIVILEGED_HELPER = "os_privileged_helper"
ENFORCEMENT_UNPRIVILEGED_POLICY_ONLY = "policy_only_unprivileged"
ENFORCEMENT_SIMULATED = "simulated_testbench"

ENFORCEMENT_MODES = (
    ENFORCEMENT_OS_USBGUARD,
    ENFORCEMENT_OS_SYSFS,
    ENFORCEMENT_OS_WINDOWS_PNP,
    ENFORCEMENT_OS_WINDOWS_REGISTRY,
    ENFORCEMENT_PRIVILEGED_HELPER,
    ENFORCEMENT_UNPRIVILEGED_POLICY_ONLY,
    ENFORCEMENT_SIMULATED,
)

# File scan statuses
SCAN_NOT_SCANNED = "not_scanned"
SCAN_IN_PROGRESS = "scanning"
SCAN_CLEAN = "clean"
SCAN_INFECTED = "infected"
SCAN_SUSPICIOUS = "suspicious"
SCAN_ERROR = "error"

# Standard USB interface class codes (hex string -> description)
USB_CLASS_MASS_STORAGE = "08"
USB_CLASS_HID = "03"
USB_CLASS_HUB = "09"
USB_CLASS_CDC = "02"
USB_CLASS_VIDEO = "0e"
USB_CLASS_AUDIO = "01"
USB_CLASS_WIRELESS = "e0"
USB_CLASS_VENDOR_SPECIFIC = "ff"

USB_CLASS_CODES: dict[str, str] = {
    "00": "Device Defined at Interface Level",
    "01": "Audio",
    "02": "Communications / CDC",
    "03": "Human Interface Device (HID)",
    "06": "Still Imaging",
    "07": "Printer",
    "08": "Mass Storage",
    "09": "USB Hub",
    "0a": "CDC-Data",
    "0b": "Smart Card",
    "0e": "Video",
    "e0": "Wireless Controller",
    "ef": "Miscellaneous",
    "fe": "Application Specific",
    "ff": "Vendor Specific",
}

# Placeholder / generic serial numbers commonly seen in cheap or spoofed USB controllers
GENERIC_OR_BOGUS_SERIALS = frozenset(
    {
        "",
        "0",
        "0000",
        "00000000",
        "000000000000",
        "1234",
        "12345678",
        "123456789",
        "1234567890",
        "abcdefgh",
        "none",
        "null",
        "unknown",
        "n/a",
        "ffffffff",
        "deadbeef",
    }
)

# Suspicious executable / autorun extensions on removable media
SUSPICIOUS_AUTORUN_FILENAMES = frozenset(
    {
        "autorun.inf",
        "desktop.ini",
        "launch.bat",
        "start.vbs",
    }
)

HIGH_RISK_EXECUTABLE_EXTENSIONS = frozenset(
    {
        ".exe",
        ".scr",
        ".pif",
        ".bat",
        ".cmd",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".wsf",
        ".wsh",
        ".ps1",
        ".hta",
        ".cpl",
        ".msi",
        ".lnk",
        ".dll",
        ".elf",
        ".sh",
    }
)


def get_eicar_test_bytes() -> bytes:
    """Construct the standard 68-byte EICAR anti-malware test string in memory."""
    part_a = "X5O!P%@AP[4\\PZX54(P^)7CC)7}"
    part_b = "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    return (part_a + part_b).encode("ascii")


def get_controlled_malware_test_bytes() -> bytes:
    """Return a harmless USB Guardian test signature safe from OS AV file locking.

    On Windows 11, writing raw EICAR bytes to NTFS triggers ``WdFilter.sys``
    (``ERROR_VIRUS_INFECTED`` / ``Errno 22``) before tests or the simulation
    testbench can exercise quarantine movement. ``MalwareScanner`` detects both
    standard EICAR and this controlled test payload.
    """
    return b"$USB-GUARDIAN-CONTROLLED-MALWARE-SIMULATION-TEST-FILE!$H+H*"

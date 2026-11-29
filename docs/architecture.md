# System Architecture

## 1. Layered Modular Design

USB Guardian separates operating-system hardware adapters from its platform-agnostic Zero-Trust security engine, persistence layer, and web presentation layer:

1. **Platform Layer (`usb_guardian/platforms/linux` & `windows`)**
   - **Linux:** Uses `pyudev` (`MonitorObserver` netlink events + block disk enumeration), `/sys/bus/usb/devices` interface descriptor inspection, `/proc/mounts` correlation, and `USBGuard` CLI / sysfs `authorized` port gating.
   - **Windows 11:** Uses PowerShell CIM (`Win32_DiskDrive`, `Win32_PnPEntity`, `Get-PnpDevice`, `DEVPKEY_Device_ContainerId` composite sibling correlation) and per-instance `Enable-PnpDevice` / `Disable-PnpDevice` + `USBSTOR` registry status checks.
2. **Core Security Engine (`usb_guardian/core`)**
   - `DeviceIdentifier`: Normalizes VID, PID, manufacturer, product, serial, and USB interface class codes (`08` Mass Storage, `03` HID, `09` Hub, `ff` Vendor Specific).
   - `FingerprintGenerator`: Produces deterministic SHA-256 fingerprints (`usbg-fp-v1`). Complete devices (`VID+PID+Serial+Classes`) keep stable cross-platform fingerprints; serial-less devices are bound to `bus_port` so identical cheap drives on different ports are never conflated.
   - `RiskAnalyzer`: Scores hardware anomalies (0–100), flagging composite `HID + Mass Storage` BadUSB devices, missing/generic serials, and serial collisions across mismatched VID/PIDs.
   - `PolicyManager`, `TrustManager`, `AuthorizationManager`, `SecurityEngine`: Enforce Default Deny, time-bounded temporary access expiration, and automatic fail-safe lockdown on internal errors.
3. **Malware & Threat Defense (`usb_guardian/security`)**
   - `MalwareScanner`: Integrates `clamscan`/`clamdscan` alongside non-executing static EICAR verification and `ThreatDetector` heuristics (`autorun.inf`, double-extension masquerades, root script droppers).
   - `QuarantineManager`: Moves malicious files into `quarantine/` with `0400` read-only permissions, SHA-256 manifests, and SQLite tracking.
4. **Service & API Layer (`usb_guardian/services`, `usb_guardian/api`)**
   - Coordinates real-time monitoring, enforcement telemetry, desktop/web notifications, downloadable JSON/CSV/Markdown compliance reports, and session-authenticated administrator endpoints.

## 2. Privilege Separation Model

The Flask web application runs without `root` or `Administrator` privileges. Kernel-level USB blocking is performed through:
- Linux `usbguard-daemon` IPC policy rules, or
- `scripts/privileged_enforcer.py` invoked via a narrowly scoped `sudoers` rule (`NOPASSWD: /path/to/scripts/privileged_enforcer.py`).

When neither privileged channel is configured, USB Guardian explicitly reports `enforcement_mode = "policy_only_unprivileged"` and `enforced_at_os_level = False`.

## 3. Cross-Platform Enforcement Differences

- **Linux (`USBGuard`):** Pre-enumeration / kernel USB authorization prevents unauthorized mass-storage drivers from binding before filesystems can mount.
- **Windows (`PnP` & `USBSTOR`):** Per-instance `Disable-PnpDevice` disables enumerated PnP nodes at the driver layer, while `USBSTOR` registry `Start=4` blocks future mass-storage driver starts globally. Both mechanisms are tracked as `os_windows_pnp` and validated independently from Linux `USBGuard`.

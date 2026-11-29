# System Architecture

## 1. Layered Modular Design

USB Guardian separates operating-system hardware adapters from its platform-agnostic Zero-Trust security engine, persistence layer, and web presentation layer:

1. **Platform Layer (`usb_guardian/platforms/linux` & `windows`)**
   - **Linux (Pre-`/dev/sdb` 0 ms USB Bus Gate):**
     - Uses a **3-stage `USBDetector`** combining authorized `block` disks (`pyudev`), pre-`/dev/sdb` locked `usb_device` ports (`authorized=0`), and active `USBGuard` device entries.
     - Parses raw binary USB TLV descriptors (`/sys/bus/usb/devices/<port>/descriptors`) via `parse_usb_binary_descriptors()` so Mass Storage (`08h`) and composite BadUSB (`03h + 08h`) pendrives are identified at `0 ms` **before `/dev/sdb` or child `sysfs` interface folders exist**.
     - `LinuxUSBMonitor` watches **both `usb` and `block` netlink subsystems** plus `/proc/mounts`, surfacing pre-`/dev/sdb` blocked arrivals immediately and triggering automatic malware scanning once an administrator authorizes the port and `/dev/sdX` mounts.
   - **Windows 11:** Uses PowerShell CIM (`Win32_DiskDrive`, `Win32_PnPEntity`, `Get-PnpDevice`, `DEVPKEY_Device_ContainerId` composite sibling correlation) and per-instance `Enable-PnpDevice` / `Disable-PnpDevice` + `USBSTOR` registry status checks.
2. **Core Security Engine (`usb_guardian/core`)**
   - `DeviceIdentifier`: Normalizes VID, PID, manufacturer, product, serial, and USB interface class codes (`08` Mass Storage, `03` HID, `09` Hub, `ff` Vendor Specific).
   - `FingerprintGenerator`: Produces deterministic SHA-256 fingerprints (`usbg-fp-v1`). Complete devices (`VID+PID+Serial+Classes`) keep stable cross-platform fingerprints; serial-less devices are bound to `bus_port` so identical cheap drives on different ports are never conflated.
   - `RiskAnalyzer`: Scores hardware anomalies (0–100), flagging composite `HID + Mass Storage` BadUSB devices, missing/generic serials, and serial collisions across mismatched VID/PIDs.
   - `PolicyManager`, `TrustManager`, `AuthorizationManager`, `SecurityEngine`: Enforce Default Deny, time-bounded temporary access expiration, and automatic fail-safe lockdown on internal errors.
3. **Malware & Threat Defense (`usb_guardian/security`)**
   - `MalwareScanner`: Integrates `clamscan`/`clamdscan` alongside non-executing static EICAR verification, Windows Defender `WinError 225` detection, and `ThreatDetector` heuristics (`autorun.inf`, double-extension masquerades, root script droppers).
   - `QuarantineManager`: Moves malicious files into `quarantine/` with `0400` read-only permissions, SHA-256 manifests, and SQLite tracking.
4. **Service, API & One-Click Launch Layer (`usb_guardian/services`, `usb_guardian/api`, `start_linux.sh`)**
   - Coordinates real-time monitoring, enforcement telemetry, `/api/health` readiness probes, desktop/web notifications, downloadable JSON/CSV/Markdown compliance reports, session-authenticated administrator endpoints, and one-click Linux setup/launch (`start_linux.sh`).

## 2. Privilege Separation Model

The Flask web application **never** runs with `root` or `Administrator` privileges. Kernel-level USB blocking on Linux is configured automatically by `start_linux.sh` / `scripts/setup_linux_usbguard.sh` and enforced through:
- Linux `usbguard-daemon` IPC policy rules (`IPCAllowedUsers` for the unprivileged service user),
- Native Linux `sysfs` `authorized_default=0` udev gating (`/etc/udev/rules.d/99-usb-guardian-preblock.rules`), and
- `scripts/privileged_enforcer.py` invoked via a narrowly scoped `sudoers` rule (`/etc/sudoers.d/usb-guardian`, auto-detected by `config.py`).

When no privileged channel is configured, USB Guardian explicitly reports `enforcement_mode = "policy_only_unprivileged"` and `enforced_at_os_level = False`.

## 3. Cross-Platform Enforcement Differences

- **Linux (`USBGuard` & `sysfs` `authorized=0`):** True **pre-`/dev/sdb` kernel USB bus authorization** stops `usb-storage`/`uas` driver binding before `/dev/sdX` is created or any filesystem can be read by desktop automounters.
- **Windows (`PnP` & `USBSTOR`):** Per-instance `Disable-PnpDevice` disables enumerated PnP nodes at the driver layer, while `USBSTOR` registry `Start=4` blocks future mass-storage driver starts globally. Both mechanisms are tracked as `os_windows_pnp` and validated independently from Linux `USBGuard`.

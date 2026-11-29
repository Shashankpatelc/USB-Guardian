# USB Guardian — Master Project Report & Complete Documentation Index

**Project Title:** USB Guardian: A Cross-Platform USB Threat Prevention and Access Control System for Windows and Linux  
**Academic Level:** Master of Computer Applications (MCA) Major Project  
**Domains:** Cybersecurity, Endpoint Security, Operating Systems, Systems Programming  
**Target Platforms:** Linux (Kali Linux / Ubuntu) and Microsoft Windows 11  
**Security Paradigm:** Strict Zero-Trust / Default-Deny Architecture

---

## 1. Abstract

Removable USB storage media remain a persistent vector for endpoint compromise, data exfiltration, autorun trojans, air-gap bridging malware, and composite human-interface keystroke-injection hardware ("BadUSB"). Conventional antivirus tools scan filesystem contents *after* the operating system has already enumerated the USB controller, bound storage/HID drivers, and mounted partitions—leaving hosts exposed to pre-scan execution and hardware-level spoofing.

**USB Guardian** addresses this gap through a unified, cross-platform Zero-Trust endpoint security system implemented in Python. By default, no unknown USB mass-storage device is trusted. On Linux, USB Guardian enforces **0-millisecond pre-`/dev/sdb` USB bus gating** (`authorized = 0` via `USBGuard` or `sysfs` `authorized_default = 0`) and parses raw binary USB TLV descriptors (`/sys/bus/usb/devices/<port>/descriptors`) so unknown pendrives and composite BadUSB devices are stopped *before* `usb-storage` binds or `/dev/sdX` is created. Across both Linux and Windows 11, USB Guardian extracts normalized hardware descriptors (`Vendor ID`, `Product ID`, `Manufacturer`, `Product`, `Serial Number`, and `USB Interface Classes`), computes a deterministic SHA-256 hardware fingerprint (`usbg-fp-v1`), evaluates hardware anomaly indicators (composite HID+Storage interfaces, missing/generic serials, and VID/PID serial collisions), and enforces access decisions via OS-specific adapters (`USBGuard`/`sysfs` on Linux; PowerShell CIM/PnP and `USBSTOR` controls on Windows 11). Hardware trust is strictly separated from filesystem safety: even permanently trusted USB drives undergo automated, non-executing malware and heuristic scanning (ClamAV + static EICAR/signature checks + autorun/masquerade heuristics), with infected files immediately isolated in a read-only (`0400`) quarantine vault and the compromised device automatically downgraded to `restricted`.

---

## 2. Problem Statement & Motivation

1. **Implicit OS Trust in USB Peripherals:** Desktop operating systems automatically enumerate, bind drivers to, and mount newly inserted USB flash drives without verifying device identity.
2. **Inadequacy of VID/PID Whitelisting:** Cheap microcontrollers allow attackers to clone `idVendor` and `idProduct` values trivially, and many generic flash drives omit serial numbers (`00000000`), causing naive whitelists to over-permit untrusted hardware.
3. **Composite BadUSB Hardware:** Malicious USB devices can present both a Mass Storage (`08h`) interface and a Human Interface Device (`03h`) keyboard interface simultaneously to inject keystrokes.
4. **Trusted Hardware Carrying Untrusted Files:** An employee's authorized corporate flash drive can become infected on an external machine and re-introduce malware when reconnected.
5. **Misleading "Simulated" Security Claims:** Many academic prototypes mark a device as "blocked" in a SQL database while the operating system continues to mount the drive freely. USB Guardian explicitly tracks and reports whether each block was enforced at the OS kernel/driver level (`enforced_at_os_level = True`) or recorded only in policy (`policy_only_unprivileged` / `simulated_testbench`).

---

## 3. Existing System vs. Proposed System

| Dimension | Traditional Endpoint / Basic USB Blockers | USB Guardian (Proposed System) |
|---|---|---|
| **Default Posture** | Allow all USB drives unless blacklisted | **Strict Default Deny** — block all unknown storage until approved |
| **Device Identification** | Drive letter or `VID:PID` only | **SHA-256 Fingerprint** (`VID + PID + Verified Serial + USB Classes`), with port-binding for serial-less drives |
| **Composite BadUSB Defense** | Rarely inspects sibling interface classes | Detects & hard-blocks composite `HID (03h) + Mass Storage (08h)` devices on both Linux and Windows |
| **Hardware vs. File Trust** | Trusted USB drives bypass security checks | **Strict Separation** — trusted drives are still scanned; malware triggers quarantine + automatic `restricted` downgrade |
| **Privilege Architecture** | Runs entire GUI/web app as `root`/Admin | **Privilege Separation** — unprivileged Flask app + isolated `USBGuard`/PnP/`privileged_enforcer.py` |
| **Enforcement Transparency** | Claims "Blocked" based only on DB flag | Explicitly reports `os_usbguard`, `os_linux_sysfs`, `os_windows_pnp`, `policy_only_unprivileged`, or `simulated_testbench` |
| **Input Lockout Safety** | Risk of disabling USB keyboards/mice | Safe baseline policy generator + one-click **Emergency Input Recovery** |
| **Cross-Platform Support** | Single-OS only | Unified Core Engine + SQLite + SOC Web Dashboard across **Linux & Windows 11** |

---

## 4. Hardware & Software Requirements

### Software Requirements
- **Operating Systems:** Kali Linux / Ubuntu 22.04+ or Windows 11 (64-bit)
- **Programming Language:** Python 3.10+ (tested on Python 3.11, 3.12, and 3.14)
- **Web Framework:** Flask 3.1+ (`Werkzeug`, `Jinja2`)
- **Database:** SQLite 3 (Write-Ahead Logging `WAL` mode, 9 normalized relational tables)
- **Linux OS Integration:** `pyudev` (`usb` + `block` netlink monitors), Linux `sysfs` (`/sys/bus/usb/devices/<port>/descriptors` binary TLV parser + `authorized_default`), `procfs` (`/proc/mounts`), `USBGuard`, one-click launcher (`start_linux.sh`) & `scripts/setup_linux_usbguard.sh`
- **Windows OS Integration:** PowerShell 5.1+/7+, WMI/CIM (`Win32_DiskDrive`, `Win32_PnPEntity`, `PnpDevice` module), Registry `USBSTOR`
- **Malware Scanning:** ClamAV (`clamscan` / `clamdscan`) + built-in non-executing static signature & heuristic engine
- **Testing Framework:** `pytest` (29 automated unit and end-to-end integration tests)

### Minimum Hardware Requirements
- **Processor:** Dual-core x86_64 / ARM64 CPU (1.6 GHz+)
- **Memory:** 2 GB RAM minimum (4 GB+ recommended when running ClamAV signature daemon)
- **Disk Space:** 200 MB for application, logs, SQLite database, and quarantine vault
- **Peripherals:** 1+ USB 2.0/3.x ports for physical USB flash drive testing (optional when using the built-in Simulation Testbench)

---

## 5. Complete Index of Reports & Code Explanations (`project_reports/`)

Every subsystem and source file in the repository is documented in detail across the following reports in this folder:

| Report File | Contents Covered |
|---|---|
| **`00_MASTER_PROJECT_REPORT.md`** *(this file)* | Executive overview, abstract, problem statement, existing vs. proposed comparison, requirements, and master index |
| **`01_SYSTEM_ARCHITECTURE_AND_WORKFLOW.md`** | Layered architecture, Data Flow Diagrams (Level 0/1/2), 12-step Zero-Trust workflow, root entry-point & launcher code explanations (`start_linux.sh`, `app.py`, `config.py`, `scripts/privileged_enforcer.py`, `scripts/setup_linux_usbguard.sh`) |
| **`02_CORE_SECURITY_ENGINE_CODE_EXPLANATION.md`** | Complete code walkthrough of all 9 modules in `usb_guardian/core/` (identification, SHA-256 fingerprinting, risk scoring, policies, trust, authorization, device/event managers, security engine) |
| **`03_LINUX_PLATFORM_CODE_EXPLANATION.md`** | Complete code walkthrough of `usb_guardian/platforms/linux/` (pre-`/dev/sdb` binary USB descriptor parser, 3-stage `USBDetector`, dual-subsystem `LinuxUSBMonitor`, `USBGuard` CLI parser, `LinuxUSBController`, `setup_linux_usbguard.sh`) |
| **`04_WINDOWS_PLATFORM_CODE_EXPLANATION.md`** | Complete code walkthrough of `usb_guardian/platforms/windows/` (PnP ID parser, PowerShell CIM script, composite container ID detection, `Disable-PnpDevice`, Linux vs. Windows enforcement comparison) |
| **`05_MALWARE_QUARANTINE_AND_ALERTS_EXPLANATION.md`** | Complete code walkthrough of `usb_guardian/security/` & `usb_guardian/utils/` (ClamAV + EICAR + Windows Defender `WinError 225` detection, autorun/masquerade heuristics, `0400` quarantine vault, alerts, rotating JSON audit logger) |
| **`06_DATABASE_AND_SERVICES_CODE_EXPLANATION.md`** | Complete SQLite 9-table schema, `models.py`, `repository.py`, and all 4 orchestration services in `usb_guardian/services/` (`USBService`, `ScanningService`, `NotificationService`, `ReportingService`) |
| **`07_API_AND_FRONTEND_DASHBOARD_EXPLANATION.md`** | Complete REST API reference (including `/api/health`), constant-time session authentication, all 9 Jinja2 HTML templates (`templates/`), and all CSS/JS modules (`static/`, including offline SVG charts) |
| **`08_TESTING_EVALUATION_AND_VIVA_GUIDE.md`** | Detailed walkthrough of all 29 `pytest` tests (`tests/`), performance & latency metrics, demo runbook, and 13 MCA Viva-Voce Q&A |
| **`09_DASHBOARD_TERMS_AND_OPTIONS_GUIDE.md`** | Complete user & evaluator reference explaining every menu item, badge, hardware term (`VID:PID`, classes, SHA-256 fingerprint, pre-`/dev/sdX`), button, modal option, and all 11 policy settings in the web UI |

---

## 6. Conclusion & Future Enhancements

USB Guardian demonstrates a realistic, defense-in-depth endpoint USB protection architecture that combines hardware identity verification, BadUSB interface inspection, OS-level enforcement adapters, and automated post-authorization malware quarantine without running its web interface with administrative privileges.

### Future Scope
1. **Cryptographic Challenge-Response Authentication:** Support FIDO2 / smart-card / hardware PKI tokens on specialized enterprise USB drives to defeat hardware serial cloning completely.
2. **Centralized Fleet Management Server:** Aggregate telemetry, alerts, and trust policies across hundreds of Linux and Windows endpoints into a central SOC console via mTLS agents.
3. **Kernel eBPF / Windows Minifilter Driver:** Add fine-grained per-process file-type write/read policies (Data Loss Prevention / DLP) on mounted authorized USB drives.

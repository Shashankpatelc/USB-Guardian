# USB Guardian
## Complete Project Blueprint, Architecture and Development Guide

**Project Title:** USB Guardian: A Cross-Platform USB Threat Prevention and Access Control System for Windows and Linux

**Project Type:** MCA Academic Project  
**Project Domain:** Cybersecurity, Endpoint Security, Operating Systems  
**Target Platforms:** Windows 11 and Linux (Kali Linux / Ubuntu)  
**Development Approach:** Modular, cross-platform application  
**Primary Security Model:** Zero Trust / Default Deny

---

# 1. Project Overview

USB Guardian is a cross-platform USB security application designed to protect computers against unauthorized and potentially malicious USB storage devices.

The application monitors USB connections, identifies connected devices, verifies their trust status and controls access according to security policies.

The central security principle is:

**No unknown USB storage device should receive access until it has been explicitly authorized.**

The application will support Windows and Linux through separate operating-system-specific modules while sharing the same core security engine, database and management dashboard.

USB Guardian will also include malware scanning, security alerts, device history, quarantine management and security reports.

## 2. Main Project Objectives

1. Detect USB storage device connections and disconnections.
2. Identify devices using hardware information.
3. Implement a trusted-device and blocked-device management system.
4. Enforce strict default-deny security policies.
5. Prevent unauthorized USB storage devices from accessing the host system.
6. Provide manual device authorization.
7. Integrate malware scanning.
8. Detect and report suspicious USB activity.
9. Maintain detailed security and connection logs.
10. Provide a unified management dashboard for Windows and Linux.

---

# 3. Project Security Policy

## Strict Zero-Trust Mode

The default security policy is Default Deny.

| Device status | System action |
|---|---|
| Trusted device | Allow according to security policy |
| Unknown device | Block |
| Blocked device | Keep blocked |
| Suspicious device | Block and generate alert |
| Authorized temporarily | Allow for the approved period |
| Trusted device with suspicious files | Restrict file access and investigate |

Device authorization requires explicit administrator approval.

A device's presence in the trusted list does not automatically make its files safe.

Hardware identity and file security must be evaluated separately.

---

# 4. Technology Stack

| Component | Technology |
|---|---|
| Main programming language | Python |
| Backend | Flask |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| Linux USB detection | pyudev / udev |
| Linux USB enforcement | USBGuard |
| Windows USB detection | Windows Device APIs / WMI |
| Windows access control | Windows device-control and device-installation mechanisms |
| Malware scanning | ClamAV |
| Testing | pytest |
| Version control | Git |

The Windows enforcement implementation must be validated independently. Windows device-installation policies and removable-storage controls have different enforcement capabilities and must not be assumed to provide identical behaviour to USBGuard.

---

# 5. Complete Project Folder Structure

The following is the proposed complete project structure.

Some files are created during initial development. The remaining files will be introduced progressively.

USB-Guardian/

├── app.py

├── config.py

├── requirements.txt

├── README.md

├── .gitignore

│

├── usb_guardian/

│   ├── __init__.py

│   │

│   ├── core/

│   │   ├── __init__.py

│   │   ├── device_manager.py

│   │   ├── device_identifier.py

│   │   ├── fingerprint.py

│   │   ├── trust_manager.py

│   │   ├── security_engine.py

│   │   ├── policy_manager.py

│   │   ├── risk_analyzer.py

│   │   ├── authorization_manager.py

│   │   └── event_manager.py

│   │

│   ├── platforms/

│   │   ├── __init__.py

│   │   │

│   │   ├── linux/

│   │   │   ├── __init__.py

│   │   │   ├── usb_detector.py

│   │   │   ├── usb_monitor.py

│   │   │   ├── usb_controller.py

│   │   │   ├── usbguard_manager.py

│   │   │   └── linux_device_info.py

│   │   │

│   │   └── windows/

│   │       ├── __init__.py

│   │       ├── usb_detector.py

│   │       ├── usb_monitor.py

│   │       ├── usb_controller.py

│   │       ├── device_policy_manager.py

│   │       └── windows_device_info.py

│   │

│   ├── security/

│   │   ├── __init__.py

│   │   ├── malware_scanner.py

│   │   ├── quarantine_manager.py

│   │   ├── threat_detector.py

│   │   ├── security_logger.py

│   │   └── alert_manager.py

│   │

│   ├── database/

│   │   ├── __init__.py

│   │   ├── database.py

│   │   ├── models.py

│   │   └── repository.py

│   │

│   ├── services/

│   │   ├── __init__.py

│   │   ├── usb_service.py

│   │   ├── scanning_service.py

│   │   ├── notification_service.py

│   │   └── reporting_service.py

│   │

│   ├── api/

│   │   ├── __init__.py

│   │   ├── dashboard_routes.py

│   │   ├── device_routes.py

│   │   ├── security_routes.py

│   │   ├── policy_routes.py

│   │   └── report_routes.py

│   │

│   └── utils/

│       ├── __init__.py

│       ├── helpers.py

│       ├── validators.py

│       └── constants.py

│

├── templates/

│   ├── base.html

│   ├── dashboard.html

│   ├── devices.html

│   ├── trusted_devices.html

│   ├── blocked_devices.html

│   ├── security_alerts.html

│   ├── scan_results.html

│   ├── policies.html

│   └── reports.html

│

├── static/

│   ├── css/

│   │   ├── style.css

│   │   ├── dashboard.css

│   │   └── responsive.css

│   │

│   ├── js/

│   │   ├── dashboard.js

│   │   ├── devices.js

│   │   ├── alerts.js

│   │   └── charts.js

│   │

│   └── images/

│

├── data/

│   └── usb_guardian.db

│

├── logs/

│   └── usb_guardian.log

│

├── quarantine/

│

├── reports/

│

├── tests/

│   ├── test_device_identifier.py

│   ├── test_fingerprint.py

│   ├── test_trust_manager.py

│   ├── test_security_engine.py

│   ├── test_policy_manager.py

│   ├── test_linux_detector.py

│   ├── test_windows_detector.py

│   └── test_authorization.py

│

└── docs/

    ├── architecture.md

    ├── database_design.md

    ├── security_policy.md

    └── testing_plan.md

---

# 6. Explanation of Every Major Module

## A. Core Security Engine

This is the central decision-making component of USB Guardian.

**device_manager.py**
- Manages connected USB device records.
- Coordinates device registration and removal.
- Maintains device status.

**device_identifier.py**
- Extracts and normalizes device identifiers.
- Handles VID, PID, manufacturer, model and serial number.

**fingerprint.py**
- Generates a device fingerprint from available hardware attributes.
- Helps distinguish registered devices.
- Handles missing or duplicate identifiers.

**trust_manager.py**
- Manages trusted and blocked devices.
- Checks whether a device is authorized.
- Handles trust status changes.

**security_engine.py**
- Main security decision engine.
- Coordinates device identification, trust verification and security decisions.
- Applies the Default Deny principle.

**policy_manager.py**
- Maintains security policies.
- Controls default-deny behaviour.
- Handles device-class restrictions and temporary authorization rules.

**risk_analyzer.py**
- Evaluates suspicious device characteristics.
- Assigns risk levels.
- Identifies missing or inconsistent hardware information.

**authorization_manager.py**
- Handles administrator approval.
- Manages temporary and permanent authorization.
- Records authorization decisions.

**event_manager.py**
- Coordinates device connection and disconnection events.
- Sends events to other modules.

## B. Linux Platform Module

Responsible for USB detection and enforcement on Kali Linux and Ubuntu.

**usb_detector.py**
- Detects currently connected USB storage devices.
- Extracts device information through pyudev.

**usb_monitor.py**
- Monitors real-time USB connection and disconnection events.

**usb_controller.py**
- Provides a controlled interface for allowing or denying USB access.

**usbguard_manager.py**
- Communicates with USBGuard.
- Manages USB authorization and blocking rules.

**linux_device_info.py**
- Collects Linux-specific device information.

## C. Windows Platform Module

Responsible for USB monitoring and protection on Windows 11.

**usb_detector.py**
- Detects connected USB storage devices.

**usb_monitor.py**
- Monitors device arrival and removal events.

**usb_controller.py**
- Provides controlled device access-management operations.

**device_policy_manager.py**
- Manages Windows device-control policies.
- Applies supported restrictions using appropriate Windows mechanisms.

**windows_device_info.py**
- Collects Windows-specific hardware information.

## D. Security Module

**malware_scanner.py**
- Integrates ClamAV.
- Scans permitted USB storage contents.
- Records scan results.

**quarantine_manager.py**
- Manages suspicious-file isolation.
- Prevents quarantined files from being accessed through normal application workflows.

**threat_detector.py**
- Identifies suspicious device behaviour.
- Evaluates security events and risk indicators.

**security_logger.py**
- Records security events and decisions.
- Maintains an audit trail.

**alert_manager.py**
- Generates alerts for unknown devices, blocked connections and detected threats.

## E. Database Module

**database.py**
- Manages SQLite connections and initialization.

**models.py**
- Defines the application's data entities.

**repository.py**
- Provides database operations for devices, policies, alerts and scan results.

## F. Service Module

**usb_service.py**
- Coordinates device monitoring and security decisions.

**scanning_service.py**
- Coordinates malware scanning.

**notification_service.py**
- Sends desktop and dashboard notifications.

**reporting_service.py**
- Generates security reports.

## G. API Module

**dashboard_routes.py**
- Provides dashboard information.

**device_routes.py**
- Handles device listing, registration and authorization requests.

**security_routes.py**
- Provides security alerts and scan information.

**policy_routes.py**
- Handles security policy management.

**report_routes.py**
- Provides security reports.

## H. Frontend

**base.html**
- Common dashboard layout.

**dashboard.html**
- Main security overview.

**devices.html**
- Displays detected USB devices.

**trusted_devices.html**
- Displays authorized devices.

**blocked_devices.html**
- Displays blocked devices.

**security_alerts.html**
- Displays security incidents.

**scan_results.html**
- Displays malware scan results.

**policies.html**
- Provides security policy settings.

**reports.html**
- Displays security reports.

The CSS files control application appearance and responsiveness. JavaScript files handle dashboard interactions, device updates and charts.

---

# 7. Database Design

The initial database will contain the following tables:

| Table | Purpose |
|---|---|
| devices | Registered USB device information |
| trusted_devices | Authorized devices |
| blocked_devices | Denied devices |
| device_events | Connection and disconnection history |
| security_alerts | Security incidents |
| scan_results | Malware scan information |
| policies | Security configuration |
| audit_logs | Administrative actions and decisions |
| quarantined_files | Quarantine records |

Device identity, authorization status and file scan status must remain separate.

A trusted device can contain malicious files, and a device with missing identifiers must not automatically become trusted.

---

# 8. Application Workflow

1. USB storage device is connected.
2. Operating-system-specific adapter detects the device.
3. Device information is collected.
4. Core engine generates or retrieves its fingerprint.
5. Trust manager checks the device database.
6. Security engine evaluates the security policy.
7. Unknown devices are denied.
8. An alert is generated.
9. Administrator can manually authorize the device.
10. Authorized storage devices undergo malware scanning.
11. Security events are stored in SQLite.
12. Dashboard displays device status and security history.

**Important:** The detection and enforcement process must be coordinated so that unknown devices cannot access storage before authorization. A post-connection alert alone is insufficient.

---

# 9. Development Phases

## Phase 1: Environment and USB Detection
- Set up project structure.
- Configure Python environment.
- Implement Linux USB detection.
- Implement Windows USB detection.
- Collect hardware identifiers.

## Phase 2: Device Identification
- Normalize device information.
- Generate fingerprints.
- Store device information.
- Handle duplicate and missing identifiers.

## Phase 3: Trust Management
- Trusted-device database.
- Blocked-device database.
- Default-deny policy.
- Manual authorization.
- Temporary authorization.

## Phase 4: Operating-System Enforcement
- Integrate USBGuard on Linux.
- Implement Windows device-control integration.
- Validate actual access blocking.
- Build recovery mechanisms.

## Phase 5: Malware Protection
- Integrate ClamAV.
- Scan USB storage contents.
- Identify suspicious files.
- Implement quarantine.
- Store scan results.

## Phase 6: Dashboard
- Flask backend.
- Device management.
- Security alerts.
- Trusted and blocked device pages.
- Reports and charts.

## Phase 7: Testing and Evaluation
- Linux testing.
- Windows testing.
- Unknown device blocking tests.
- Trusted device authorization tests.
- Malware detection tests.
- Performance evaluation.
- Cross-platform comparison.

---

# 10. Security and Safety Requirements

- The system must not run its entire web application with administrator privileges.
- Privileged device-control operations must be isolated in a restricted system service.
- Only authenticated administrator actions may authorize devices.
- Security policy changes must be logged.
- Existing essential input devices must be handled during initial setup.
- Recovery mechanisms must be available.
- USB composite devices and devices with multiple interfaces must be considered.
- VID/PID alone must never be considered sufficient proof of authenticity.
- Scanning must not automatically execute files.
- Device blocking must be tested at the operating-system level.
- The system must fail safely when the security service is unavailable.

---

# 11. Testing and Evaluation

The project will be evaluated using measurable parameters:

| Parameter | Evaluation |
|---|---|
| USB detection accuracy | Correctly detected devices |
| Blocking effectiveness | Unauthorized devices denied access |
| Authorization accuracy | Trusted devices permitted correctly |
| Detection latency | Time between connection and detection |
| Enforcement latency | Time between detection and blocking |
| Malware scanning | Detection of controlled test files |
| System performance | CPU and memory usage |
| Cross-platform compatibility | Windows/Linux comparison |

Testing will use authorized USB devices, controlled test environments and harmless malware test files such as EICAR.

---

# 12. Current Development Status

**Development operating system:** Kali Linux

**Project directory:** ~/USB-Guardian

**Python version:** 3.14.10

**Virtual environment:** Created and activated

**Installed packages:**
- Flask 3.1.3
- pyudev 0.24.5

**Initial project directories created:**
- usb_guardian/core
- usb_guardian/platforms/linux
- usb_guardian/platforms/windows
- usb_guardian/database
- tests

**Initial Python files created:**
- usb_guardian/__init__.py
- usb_guardian/core/__init__.py
- usb_guardian/platforms/__init__.py
- usb_guardian/platforms/linux/__init__.py
- usb_guardian/platforms/windows/__init__.py
- usb_guardian/platforms/linux/usb_detector.py

The initial USB detector implementation has been written but its output has not yet been verified against a physical USB storage device.

**Current milestone:** Phase 1, Linux USB storage detection.

---

# 13. Instructions for Continuing Development in ChatGPT

Act as my senior cybersecurity software architect, Python developer, Linux developer, Windows developer and MCA project mentor.

Help me develop USB Guardian from the beginning, step by step.

Follow these rules:

1. Follow this project blueprint as the source of truth.
2. Do not change the project scope or security philosophy without discussing it first.
3. Work on one development task at a time.
4. Explain the purpose of each module before implementing it.
5. Provide complete code for the relevant files.
6. Explain where each file belongs.
7. Provide terminal commands that work on Kali Linux or Windows as appropriate.
8. Never assume a module works until it has been tested.
9. Do not skip testing between development phases.
10. Avoid unnecessarily long theoretical explanations.
11. Prioritize real USB protection over dashboard appearance.
12. Never claim a device is blocked merely because it was detected or marked as blocked in the database.
13. Clearly distinguish simulated functionality from actual operating-system enforcement.
14. Maintain cross-platform compatibility.
15. Keep the application modular and suitable for academic documentation.

When a task is completed, explain the result and give me the next single task.

## Immediate next task

Continue from Phase 1.

1. Verify the existing Linux USB detector.
2. Connect a physical USB storage device and test detection.
3. Verify device identification fields.
4. Test USB removal detection.
5. Improve the detection module if necessary.
6. Only then proceed to the Linux real-time monitoring module.

Do not start Windows implementation or access-control enforcement until the Linux detection foundation is tested.

---

**Project vision:** Build a functional cross-platform USB endpoint protection system that can detect, identify, authenticate, restrict and monitor USB storage devices, with a strong focus on preventing unauthorized devices from accessing the host computer.

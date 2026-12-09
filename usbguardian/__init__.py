"""USB Guardian: zero-trust USB security and monitoring for Linux.

The package is intentionally split into small layers:

``core``       pure domain logic (models, fingerprinting, policy, config)
``linux``      everything that talks to Linux (udev, sysfs, mounts, USBGuard)
``security``   authentication, validation, scanning, quarantine, risk scoring
``database``   SQLite persistence (schema + repositories)
``services``   orchestration of the layers above
``api``        Flask application factory and HTTP blueprints
"""

__version__ = "1.0.0"
__app_name__ = "USB Guardian"

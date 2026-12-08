"""Linux platform layer.

Everything in this package touches kernel interfaces (udev, sysfs, /proc/mounts,
USBGuard). All of it is designed to degrade safely when a facility is missing:
discovery falls back to sysfs, enforcement reports "unavailable" instead of
pretending, and no function here requires root to *read* state.
"""

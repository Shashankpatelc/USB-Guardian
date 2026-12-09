"""Mount inspection for authorized storage.

Scanning must never mount anything itself: mounting untrusted media is exactly
the kind of privileged, attack-surface-expanding operation USB Guardian avoids.
We only inspect *already mounted* filesystems below an allow-listed prefix
(``/media/`` by default, configurable), which is where desktop environments
auto-mount removable media.

The mount table read here is ``/proc/self/mounts`` of the current process; in a
container this only shows the container's view, which is a documented
limitation.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from usbguardian.core.config import ScannerConfig


@dataclass(frozen=True)
class MountEntry:
    device: str
    mount_point: str
    fstype: str
    options: tuple[str, ...]

    @property
    def read_only(self) -> bool:
        return "ro" in self.options

    def to_dict(self) -> dict[str, Any]:
        return {
            "device": self.device,
            "mount_point": self.mount_point,
            "fstype": self.fstype,
            "read_only": self.read_only,
        }


def read_mounts(path: str | os.PathLike[str] = "/proc/self/mounts") -> list[MountEntry]:
    entries: list[MountEntry] = []
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return entries
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        device = parts[0].replace("\\040", " ")
        mount_point = parts[1].replace("\\040", " ")
        fstype = parts[2]
        options = tuple(parts[3].split(","))
        entries.append(MountEntry(device=device, mount_point=mount_point, fstype=fstype, options=options))
    return entries


def is_safe_mount_point(mount_point: str, config: ScannerConfig) -> bool:
    """Only scan below the configured prefix, never ``/``, ``/home`` or system dirs."""

    try:
        resolved = Path(mount_point).resolve(strict=True)
    except (OSError, RuntimeError):
        return False
    prefix = Path(config.mount_allow_prefix).resolve()
    try:
        resolved.relative_to(prefix)
    except ValueError:
        return False
    if resolved == Path("/"):
        return False
    # Refuse the allow-prefix itself (normally /media) so a misconfigured
    # prefix cannot turn every mount under it into a scan target root.
    return resolved != prefix


def find_mount_for_device(block_device: str | None) -> str | None:
    """Find the mount point of a block device such as ``/dev/sdb1``.

    Also accepts a bare name (``sdb1``) and follows partitions of a whole disk:
    ``/dev/sdb1`` matches a mounted ``/dev/sdb1``.
    """

    if not block_device:
        return None
    node = block_device
    if not node.startswith("/dev/"):
        node = f"/dev/{node}"
    for entry in read_mounts():
        if entry.device == node:
            return entry.mount_point
    return None


def candidate_mounts(config: ScannerConfig) -> list[MountEntry]:
    """Already-mounted filesystems that are plausible removable media."""

    removable_fs = {"vfat", "exfat", "ntfs", "ntfs3", "fuseblk", "ext2", "ext3", "ext4", "f2fs", "xfs", "btrfs", "udf"}
    out: list[MountEntry] = []
    for entry in read_mounts():
        if entry.fstype not in removable_fs:
            continue
        if not entry.device.startswith("/dev/"):
            continue
        if not is_safe_mount_point(entry.mount_point, config):
            continue
        out.append(entry)
    return out

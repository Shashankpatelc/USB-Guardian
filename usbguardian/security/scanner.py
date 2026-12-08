"""Malware scanning: ClamAV integration plus a built-in heuristic engine.

Design constraints, stated honestly in the UI and docs:

* A clean scan means "these checks found nothing", never "this device is safe".
  No scanner detects every threat, and firmware-level attacks are outside the
  scope of file scanning entirely.
* Scanner failures are reported as failures. We never convert an error into
  "clean".
* Scanning is read-only: files are opened for reading, nothing is executed, and
  symlinks are never followed. Special files (devices, FIFOs, sockets) are
  skipped.
* ClamAV is optional. When it is missing, the built-in engine runs and its
  result is labelled as a *limited* heuristic check.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import stat
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from usbguardian.core.config import ScannerConfig
from usbguardian.core.models import ScanEngine, ScanStatus

log = logging.getLogger(__name__)

#: Double extensions and executable-like names are classic delivery tricks.
SUSPICIOUS_EXTENSIONS = {
    ".exe", ".scr", ".pif", ".com", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".hta", ".msi", ".msp", ".cpl", ".jar", ".ps1", ".psm1",
    ".lnk", ".reg", ".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".apk", ".dll",
}
OFFICE_LURE_EXTENSIONS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".rtf", ".txt", ".jpg", ".png", ".zip"}
SCRIPT_SHEBANGS = (b"#!/bin/sh", b"#!/bin/bash", b"#!/usr/bin/env", b"#!/usr/bin/python", b"#!/bin/perl")


@dataclass
class FileFinding:
    path: str
    reason: str
    detail: str
    severity: str = "medium"
    engine: str = "builtin"

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "reason": self.reason,
            "detail": self.detail,
            "severity": self.severity,
            "engine": self.engine,
        }


@dataclass
class BuiltinResult:
    findings: list[FileFinding]
    files_scanned: int
    skipped: int
    errors: list[str] = field(default_factory=list)
    truncated: bool = False

    @property
    def threats(self) -> int:
        return len(self.findings)


class ScannerEngine:
    """Common interface. ``scan`` must never raise for a per-file problem."""

    name = ScanEngine.BUILTIN
    label = "Built-in heuristics"

    def available(self) -> bool:
        return True

    def scan(self, mount_point: Path, config: ScannerConfig) -> tuple[ScanStatus, int, int, list[dict[str, Any]], str | None]:
        raise NotImplementedError


class BuiltinScanner(ScannerEngine):
    """Signature heuristics that need no external database.

    Checks performed per file (bounded by configuration):

    * executable bit set on a removable filesystem
    * executable extension, or a document extension combined with a script
      extension (``invoice.pdf.exe``)
    * leading bytes of a native executable, ELF shared object or shell script
      in a document/archive-named file
    * hidden executable directly inside the mount root (autorun-like layout)
    * files larger than the configured cap are skipped and counted, not read
    """

    name = ScanEngine.BUILTIN
    label = "Built-in heuristics (limited)"

    def __init__(self, *, progress: Callable[[int], None] | None = None):
        self.progress = progress

    def available(self) -> bool:
        return True

    def _inspect(self, path: Path, config: ScannerConfig, root: Path) -> FileFinding | None:
        try:
            info = path.lstat()
        except OSError:
            return None
        if not stat.S_ISREG(info.st_mode):
            return None
        name = path.name
        lowered = name.lower()
        suffixes = Path(lowered).suffixes
        ext = suffixes[-1] if suffixes else ""
        reasons: list[FileFinding] = []

        if suffixes and len(suffixes) >= 2 and suffixes[-1] in SUSPICIOUS_EXTENSIONS and suffixes[-2] in OFFICE_LURE_EXTENSIONS:
            reasons.append(
                FileFinding(str(path), "double_extension", f"Document-looking name with an executable extension ({lowered}).")
            )
        if ext in SUSPICIOUS_EXTENSIONS and ext not in {".jar", ".apk", ".dll"}:
            reasons.append(
                FileFinding(str(path), "executable_extension", f"Executable file type on removable media ({ext}).", "low")
            )
        if info.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH) and not lowered.startswith("."):
            reasons.append(
                FileFinding(str(path), "executable_bit", "File is marked executable on removable media.", "low")
            )

        if info.st_size <= min(config.max_file_size_bytes, 4 * 1024 * 1024) and info.st_size > 0:
            try:
                with open(path, "rb") as handle:
                    head = handle.read(8)
            except OSError:
                head = b""
            if head[:4] == b"\x7fELF":
                reasons.append(FileFinding(str(path), "elf_binary", "ELF executable stored on removable media."))
            elif head[:2] == b"MZ" and ext not in {".exe", ".dll", ".sys", ".scr"}:
                reasons.append(FileFinding(str(path), "mz_binary", "Windows executable content in a non-executable file."))
            elif head.startswith(SCRIPT_SHEBANGS) and ext not in {".sh", ".bash", ""}:
                reasons.append(FileFinding(str(path), "script_payload", "Script content inside a document-named file."))

        if path.parent == root and lowered.startswith(".") and info.st_mode & stat.S_IXUSR:
            reasons.append(FileFinding(str(path), "hidden_autorun", "Hidden executable at the root of the filesystem."))

        if not reasons:
            return None
        return reasons[0]

    def scan(self, mount_point: Path, config: ScannerConfig) -> tuple[ScanStatus, int, int, list[dict[str, Any]], str | None]:
        findings: list[FileFinding] = []
        scanned = 0
        skipped = 0
        errors: list[str] = []
        truncated = False
        root = Path(mount_point)

        def on_error(exc: OSError) -> None:
            if len(errors) < 20:
                errors.append(f"{getattr(exc, 'filename', '')}: {exc.strerror or exc}")

        for dirpath, dirnames, filenames in os.walk(root, onerror=on_error, followlinks=False):
            if truncated:
                break
            if not config.scan_hidden:
                dirnames[:] = [d for d in dirnames if not d.startswith(".")]
                filenames = [f for f in filenames if not f.startswith(".")]
            # Never descend into mount points of other filesystems.
            dirnames[:] = [d for d in dirnames if not os.path.ismount(os.path.join(dirpath, d))]
            for filename in filenames:
                if scanned >= config.max_files_per_scan:
                    truncated = True
                    break
                path = Path(dirpath) / filename
                try:
                    info = path.lstat()
                except OSError:
                    skipped += 1
                    continue
                if not stat.S_ISREG(info.st_mode):
                    skipped += 1
                    continue
                if info.st_size > config.max_file_size_bytes:
                    skipped += 1
                    continue
                scanned += 1
                finding = self._inspect(path, config, root)
                if finding is not None:
                    findings.append(finding)
                if self.progress and scanned % 250 == 0:
                    self.progress(scanned)

        detail = [f.to_dict() for f in findings]
        status = ScanStatus.THREATS_FOUND if findings else ScanStatus.CLEAN
        note_parts = []
        if truncated:
            note_parts.append(f"stopped after {config.max_files_per_scan} files (limit reached)")
        if skipped:
            note_parts.append(f"{skipped} entries skipped (non-regular, too large or unreadable)")
        if errors:
            note_parts.append(f"{len(errors)} unreadable locations")
        error = "; ".join(note_parts).capitalize() if note_parts else None
        return status, scanned, len(findings), detail, error


class ClamAVScanner(ScannerEngine):
    """Wrapper around ``clamdscan`` (preferred) or ``clamscan``."""

    name = ScanEngine.CLAMAV

    def __init__(self, config: ScannerConfig, *, runner=None):
        self.config = config
        self.runner = runner or self._default_runner
        self._binary: str | None = None
        self._daemon = False
        self._label = "ClamAV"

    # ------------------------------------------------------------------
    def _default_runner(self, command: list[str], timeout: float) -> subprocess.CompletedProcess:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={"PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"},
        )

    def _detect(self) -> None:
        if self._binary is not None:
            return
        candidate = shutil.which(self.config.clamdscan_bin)
        if candidate:
            try:
                result = self.runner([candidate, "--version"], 5)
                if result.returncode == 0:
                    self._binary = candidate
                    self._daemon = True
                    self._label = f"ClamAV ({Path(candidate).name})"
                    return
            except (OSError, subprocess.SubprocessError):
                pass
        candidate = shutil.which(self.config.clamscan_bin)
        if candidate:
            try:
                result = self.runner([candidate, "--version"], 10)
                if result.returncode == 0:
                    self._binary = candidate
                    self._daemon = False
                    self._label = f"ClamAV ({Path(candidate).name})"
                    return
            except (OSError, subprocess.SubprocessError):
                pass
        self._binary = ""

    def available(self) -> bool:
        self._detect()
        return bool(self._binary)

    @property
    def label(self) -> str:
        """Human label including the detected binary name."""

        self._detect()
        return self._label

    @property
    def engine_name(self) -> str:
        self._detect()
        return "clamdscan" if self._daemon else "clamscan"

    def signature_age_days(self) -> float | None:
        """Age of the virus database, so the UI can warn about stale signatures."""

        self._detect()
        if not self._binary:
            return None
        for candidate in ("/var/lib/clamav/daily.cvd", "/var/lib/clamav/daily.cld", "/var/lib/clamav/main.cvd"):
            path = Path(candidate)
            try:
                if path.is_file():
                    return round((time.time() - path.stat().st_mtime) / 86400.0, 1)
            except OSError:
                continue
        return None

    _FOUND_RE = re.compile(r"^(?P<path>.+): (?P<signature>.+) FOUND$", re.MULTILINE)
    _ERROR_RE = re.compile(r"^(?P<path>.+): (?P<reason>.+)$", re.MULTILINE)

    def scan(self, mount_point: Path, config: ScannerConfig) -> tuple[ScanStatus, int, int, list[dict[str, Any]], str | None]:
        self._detect()
        if not self._binary:
            return ScanStatus.UNAVAILABLE, 0, 0, [], "ClamAV is not installed."
        command = [self._binary, "--no-summary", "--infected", "--stdout"]
        if not config.scan_hidden:
            command.append("--exclude=^.*/\\.[^/]*$")
        command.append(str(mount_point))
        try:
            result = self.runner(command, float(config.timeout_seconds))
        except subprocess.TimeoutExpired:
            return ScanStatus.ERROR, 0, 0, [], f"ClamAV scan timed out after {config.timeout_seconds}s."
        except (OSError, subprocess.SubprocessError) as exc:
            return ScanStatus.ERROR, 0, 0, [], f"ClamAV could not be executed: {exc}"

        output = f"{result.stdout or ''}\n{result.stderr or ''}"
        findings = [
            FileFinding(
                path=match.group("path"),
                reason="clamav_detection",
                detail=match.group("signature").strip(),
                severity="high",
                engine="clamav",
            ).to_dict()
            for match in self._FOUND_RE.finditer(output)
        ]
        scanned_match = re.search(r"Scanned files:\s*(\d+)", output)
        files_scanned = int(scanned_match.group(1)) if scanned_match else len(findings)
        # ClamAV exit codes: 0 clean, 1 detections, 2 error.
        if result.returncode == 2:
            first_error = next(
                (line for line in output.splitlines() if "ERROR" in line.upper() or "Can't" in line),
                "ClamAV reported an error",
            )
            return ScanStatus.ERROR, files_scanned, len(findings), findings, first_error[:300]
        status = ScanStatus.THREATS_FOUND if findings else ScanStatus.CLEAN
        error = None
        if result.returncode not in (0, 1):
            error = f"ClamAV exited with unexpected status {result.returncode}."
            status = ScanStatus.ERROR
        return status, files_scanned, len(findings), findings, error


def choose_engine(config: ScannerConfig, *, runner=None) -> tuple[ScannerEngine, ScannerEngine | None]:
    """Return (primary engine, additional builtin engine or None)."""

    if config.prefer_clamav:
        clam = ClamAVScanner(config, runner=runner)
        if clam.available():
            return clam, (BuiltinScanner() if config.run_builtin_checks_with_clamav else None)
    return BuiltinScanner(), None

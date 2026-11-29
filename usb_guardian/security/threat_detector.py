"""Removable-media threat heuristic detector (never executes scanned files)."""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from usb_guardian.utils.constants import (
    HIGH_RISK_EXECUTABLE_EXTENSIONS,
    SUSPICIOUS_AUTORUN_FILENAMES,
)

DOUBLE_EXTENSION_RE = re.compile(
    r"\.(pdf|doc|docx|xls|xlsx|ppt|pptx|jpg|jpeg|png|txt|mp4|zip)\."
    r"(exe|scr|bat|cmd|vbs|ps1|lnk|hta|js|pif)$",
    re.IGNORECASE,
)


@dataclass
class FileThreatFinding:
    """Suspicious or malicious file artifact identified on a USB volume."""

    file_path: str
    threat_name: str
    category: str  # 'malware' or 'suspicious'
    severity: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ThreatDetector:
    """Static, non-executing file & directory heuristic analyzer for USB media."""

    def inspect_directory(self, root_path: str | Path, max_files: int = 5000) -> list[FileThreatFinding]:
        root = Path(root_path)
        if not root.exists() or not root.is_dir():
            return []

        findings: list[FileThreatFinding] = []
        inspected = 0

        for current_dir, dirnames, filenames in os.walk(root, followlinks=False):
            # Skip internal quarantine folders if scanning test paths
            dirnames[:] = [d for d in dirnames if d != ".quarantine" and not d.startswith("$RECYCLE")]
            rel_depth = len(Path(current_dir).relative_to(root).parts)

            for fname in filenames:
                inspected += 1
                if inspected > max_files:
                    return findings

                fpath = Path(current_dir) / fname
                if fpath.is_symlink():
                    continue

                lower_name = fname.lower()
                suffix = fpath.suffix.lower()

                if rel_depth == 0 and lower_name in SUSPICIOUS_AUTORUN_FILENAMES:
                    findings.append(
                        FileThreatFinding(
                            file_path=str(fpath),
                            threat_name=f"Heuristic.USB.Autorun.{lower_name}",
                            category="suspicious",
                            severity="high",
                            reason=f"Auto-execution configuration file '{fname}' found in USB volume root.",
                        )
                    )
                    continue

                if DOUBLE_EXTENSION_RE.search(lower_name):
                    findings.append(
                        FileThreatFinding(
                            file_path=str(fpath),
                            threat_name="Heuristic.USB.DoubleExtensionMasquerade",
                            category="suspicious",
                            severity="high",
                            reason=f"Executable disguised with double document/media extension: '{fname}'.",
                        )
                    )
                    continue

                if fname.startswith(".") and suffix in HIGH_RISK_EXECUTABLE_EXTENSIONS:
                    findings.append(
                        FileThreatFinding(
                            file_path=str(fpath),
                            threat_name="Heuristic.USB.HiddenExecutable",
                            category="suspicious",
                            severity="medium",
                            reason=f"Hidden executable/script '{fname}' stored on removable drive.",
                        )
                    )
                    continue

                if rel_depth == 0 and suffix in (".scr", ".hta", ".pif", ".vbs"):
                    findings.append(
                        FileThreatFinding(
                            file_path=str(fpath),
                            threat_name=f"Heuristic.USB.RootDropper{suffix.upper()}",
                            category="suspicious",
                            severity="high",
                            reason=f"High-risk script/screensaver payload '{fname}' placed in USB root.",
                        )
                    )

        return findings

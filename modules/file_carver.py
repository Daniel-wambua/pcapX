"""File carving via **binwalk** with recursive inspection.

If binwalk is not installed the module gracefully degrades
(logs a warning and returns empty results).
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from .utils import check_tool, detect_flags, ensure_dir, run_subprocess

logger = logging.getLogger("pcapX.carver")


class FileCarver:
    """Extract embedded files from a PCAP and inspect them."""

    def __init__(self, output_dir: Path) -> None:
        self.output_dir = ensure_dir(output_dir)
        self.available = check_tool("binwalk")
        if not self.available:
            logger.warning("binwalk not found – file carving disabled")

    # ------------------------------------------------------------------
    # Public
    # ------------------------------------------------------------------
    def carve(self, pcap_path: Path) -> dict[str, Any]:
        """Run binwalk, inspect results, return structured findings."""
        result: dict[str, Any] = {"files": [], "flags": []}
        if not self.available:
            return result

        extract_root = self._run_binwalk(pcap_path)
        if extract_root is None:
            logger.info("binwalk produced no extracted files")
            return result

        inspection = self._inspect_tree(extract_root)
        result["files"] = inspection["files"]
        result["flags"] = inspection["flags"]

        logger.info(
            "File carving: %d files, %d flags",
            len(result["files"]),
            len(result["flags"]),
        )
        return result

    # ------------------------------------------------------------------
    # binwalk execution
    # ------------------------------------------------------------------
    def _run_binwalk(self, target: Path) -> Path | None:
        stdout, stderr, rc = run_subprocess(
            [
                "binwalk",
                "--extract",
                "--directory", str(self.output_dir),
                "--quiet",
                str(target),
            ],
            timeout=180,
        )
        if rc != 0:
            logger.warning("binwalk rc=%d: %s", rc, stderr[:300])
            return None

        # binwalk creates  <output_dir>/_<filename>.extracted/
        for child in sorted(self.output_dir.iterdir()):
            if child.is_dir():
                return child

        # Maybe files were dropped directly
        if any(self.output_dir.rglob("*")):
            return self.output_dir

        return None

    # ------------------------------------------------------------------
    # Recursive inspection
    # ------------------------------------------------------------------
    def _inspect_tree(self, root: Path) -> dict[str, Any]:
        files: list[dict[str, Any]] = []
        flags: list[str] = []

        for filepath in root.rglob("*"):
            if not filepath.is_file():
                continue
            size = filepath.stat().st_size
            if size == 0 or size > 50 * 1024 * 1024:
                continue

            info: dict[str, Any] = {
                "path": str(filepath.relative_to(root)),
                "size": size,
                "type": self._file_type(filepath),
                "strings_of_interest": [],
            }

            strings_result = self._interesting_strings(filepath)
            info["strings_of_interest"] = strings_result["strings"]
            flags.extend(strings_result["flags"])
            files.append(info)

        return {"files": files, "flags": flags}

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _file_type(filepath: Path) -> str:
        stdout, _, rc = run_subprocess(
            ["file", "--brief", str(filepath)], timeout=10,
        )
        return stdout.strip()[:120] if rc == 0 else "unknown"

    @staticmethod
    def _interesting_strings(filepath: Path) -> dict[str, Any]:
        result: dict[str, Any] = {"strings": [], "flags": []}
        stdout, _, rc = run_subprocess(
            ["strings", "-n", "6", str(filepath)], timeout=30,
        )
        if rc != 0:
            return result

        interesting_words = {
            "flag", "ctf", "password", "secret", "key", "token",
            "admin", "root", "login", "http", "user",
        }

        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            found = detect_flags(line)
            result["flags"].extend(found)
            if any(w in line.lower() for w in interesting_words):
                result["strings"].append(line[:250])

        return result

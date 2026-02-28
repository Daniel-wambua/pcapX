"""Shared utilities for pcapX — flag detection, subprocess wrappers, entropy, helpers."""

from __future__ import annotations

import logging
import math
import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path

logger = logging.getLogger("pcapX")

# ---------------------------------------------------------------------------
# Well-known file magic bytes (prefix → label)
# ---------------------------------------------------------------------------
FILE_MAGICS: dict[bytes, str] = {
    b"\x37\x7a\xbc\xaf\x27\x1c": "7z archive",
    b"\x50\x4b\x03\x04": "ZIP archive",
    b"\x50\x4b\x05\x06": "ZIP archive (empty)",
    b"\x1f\x8b": "gzip",
    b"\x42\x5a\x68": "bzip2",
    b"\xfd\x37\x7a\x58\x5a\x00": "xz",
    b"\x89\x50\x4e\x47\x0d\x0a\x1a\x0a": "PNG image",
    b"\xff\xd8\xff": "JPEG image",
    b"\x47\x49\x46\x38": "GIF image",
    b"\x25\x50\x44\x46": "PDF document",
    b"\x7f\x45\x4c\x46": "ELF binary",
    b"\x4d\x5a": "PE/MZ executable",
    b"\xd0\xcf\x11\xe0": "MS Office (OLE2)",
    b"\x52\x61\x72\x21\x1a\x07": "RAR archive",
}


def identify_magic(data: bytes) -> str | None:
    """Return a label if *data* starts with a recognised magic signature."""
    for magic, label in FILE_MAGICS.items():
        if data[:len(magic)] == magic:
            return label
    return None


# ---------------------------------------------------------------------------
# CTF flag patterns – ordered from specific to generic
# ---------------------------------------------------------------------------
FLAG_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"BITSCTF\{[^}]+\}"),
    re.compile(r"picoCTF\{[^}]+\}", re.IGNORECASE),
    re.compile(r"HTB\{[^}]+\}"),
    re.compile(r"THM\{[^}]+\}"),
    re.compile(r"CTF\{[^}]+\}", re.IGNORECASE),
    re.compile(r"flag\{[^}]+\}", re.IGNORECASE),
    # Generic:  PREFIX{…} — require ALL-UPPERCASE prefix (4+ chars), 3+ content
    re.compile(r"[A-Z][A-Z0-9_]{3,30}\{[A-Za-z0-9_!@#$%^&*()\-+=,./?]{3,200}\}"),
]


# ---------------------------------------------------------------------------
# External‑tool helpers
# ---------------------------------------------------------------------------
def check_tool(name: str) -> bool:
    """Return *True* if *name* is an executable on ``$PATH``."""
    return shutil.which(name) is not None


def run_subprocess(
    cmd: list[str],
    timeout: int = 120,
    stdin_data: bytes | None = None,
) -> tuple[str, str, int]:
    """Execute *cmd* and return ``(stdout, stderr, returncode)``.

    Returns ``("", "<reason>", -1)`` on timeout or missing binary.
    """
    logger.debug("Running: %s", " ".join(cmd))
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            stdin=subprocess.PIPE if stdin_data else subprocess.DEVNULL,
            input=stdin_data,
        )
        stdout = proc.stdout.decode("utf-8", errors="replace")
        stderr = proc.stderr.decode("utf-8", errors="replace")
        if proc.returncode != 0:
            logger.debug(
                "Command '%s' rc=%d: %s",
                " ".join(cmd[:3]),
                proc.returncode,
                stderr[:300],
            )
        return stdout, stderr, proc.returncode
    except subprocess.TimeoutExpired:
        logger.error("Timeout (%ds): %s", timeout, " ".join(cmd[:3]))
        return "", "timeout", -1
    except FileNotFoundError:
        logger.error("Not found: %s", cmd[0])
        return "", "not found", -1


# ---------------------------------------------------------------------------
# Text / data helpers
# ---------------------------------------------------------------------------
def safe_decode(data: bytes, encoding: str = "utf-8") -> str:
    """Decode bytes to str replacing errors."""
    return data.decode(encoding, errors="replace")


def detect_flags(text: str) -> list[str]:
    """Return unique CTF flag candidates found in *text*."""
    flags: list[str] = []
    for pattern in FLAG_PATTERNS:
        for match in pattern.finditer(text):
            candidate = match.group(0)
            if candidate not in flags:
                flags.append(candidate)
    return flags


def make_finding(
    *,
    timestamp: str = "",
    src_ip: str = "",
    dst_ip: str = "",
    protocol: str = "",
    finding_type: str = "",
    value: str = "",
    details: str = "",
) -> dict[str, str]:
    """Build a standardised finding dict."""
    return {
        "timestamp": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "finding_type": finding_type,
        "value": value,
        "details": details,
    }


# ---------------------------------------------------------------------------
# Entropy
# ---------------------------------------------------------------------------
def shannon_entropy(data: bytes | str) -> float:
    """Calculate Shannon entropy (bits per symbol) of *data*."""
    if isinstance(data, str):
        data = data.encode("utf-8", errors="replace")
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        freq = count / length
        entropy -= freq * math.log2(freq)
    return entropy


# ---------------------------------------------------------------------------
# Filesystem
# ---------------------------------------------------------------------------
def ensure_dir(path: Path) -> Path:
    """Create *path* (and parents) if it doesn't exist, return it."""
    path.mkdir(parents=True, exist_ok=True)
    return path

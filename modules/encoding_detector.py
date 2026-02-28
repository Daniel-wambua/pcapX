"""Encoding detection & recursive decoding — base64, base32, hex, URL, gzip, XOR."""

from __future__ import annotations

import base64
import binascii
import gzip
import logging
import re
from typing import Any
from urllib.parse import unquote

from .utils import detect_flags

logger = logging.getLogger("pcapX.encoding")

# Minimum candidate length to reduce false-positive noise
_MIN_LEN = 16

_BASE64_RE = re.compile(r"(?:[A-Za-z0-9+/]{4}){4,}(?:={0,2})")
_BASE32_RE = re.compile(r"(?:[A-Z2-7]{8}){2,}(?:={0,6})", re.IGNORECASE)
_HEX_RE = re.compile(r"(?:[0-9a-fA-F]{2}){8,}")
_URL_ENC_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){3,}")


class EncodingDetector:
    """Detect and recursively decode encoded data."""

    def __init__(self, max_depth: int = 3) -> None:
        self.max_depth = max_depth

    # ------------------------------------------------------------------
    # Public
    # ------------------------------------------------------------------
    def detect_and_decode(
        self,
        data: str | bytes,
        depth: int = 0,
    ) -> list[dict[str, Any]]:
        """Return a list of decoded-result dicts found in *data*.

        Recurses up to *max_depth* times to handle layered encoding.
        """
        results: list[dict[str, Any]] = []
        if depth >= self.max_depth:
            return results

        # --- binary-level checks (gzip) ---
        if isinstance(data, bytes):
            gz = self._try_gzip(data)
            if gz is not None:
                decoded_str = gz.decode("utf-8", errors="replace")
                results.append({
                    "encoding": "gzip",
                    "decoded": decoded_str[:2000],
                    "depth": depth,
                })
                results.extend(self.detect_and_decode(decoded_str, depth + 1))
            data = data.decode("utf-8", errors="replace")

        if not data or len(data) < _MIN_LEN:
            return results

        # --- URL decode ---
        url_decoded = self._try_url_decode(data)
        if url_decoded:
            results.append({
                "encoding": "url",
                "decoded": url_decoded[:2000],
                "depth": depth,
            })
            results.extend(self.detect_and_decode(url_decoded, depth + 1))

        # --- Base64 ---
        for m in _BASE64_RE.finditer(data):
            candidate = m.group(0)
            if len(candidate) < _MIN_LEN:
                continue
            decoded = self._try_base64(candidate)
            if decoded:
                results.append({
                    "encoding": "base64",
                    "decoded": decoded[:2000],
                    "original": candidate[:120],
                    "depth": depth,
                })
                results.extend(self.detect_and_decode(decoded, depth + 1))

        # --- Base32 ---
        for m in _BASE32_RE.finditer(data):
            candidate = m.group(0)
            if len(candidate) < _MIN_LEN:
                continue
            decoded = self._try_base32(candidate)
            if decoded:
                results.append({
                    "encoding": "base32",
                    "decoded": decoded[:2000],
                    "original": candidate[:120],
                    "depth": depth,
                })
                results.extend(self.detect_and_decode(decoded, depth + 1))

        # --- Hex ---
        for m in _HEX_RE.finditer(data):
            candidate = m.group(0)
            if len(candidate) < _MIN_LEN:
                continue
            decoded = self._try_hex(candidate)
            if decoded:
                results.append({
                    "encoding": "hex",
                    "decoded": decoded[:2000],
                    "original": candidate[:120],
                    "depth": depth,
                })
                results.extend(self.detect_and_decode(decoded, depth + 1))

        return results

    # ------------------------------------------------------------------
    # XOR brute (standalone — not part of recursive chain)
    # ------------------------------------------------------------------
    def xor_brute(
        self,
        data: bytes,
        max_key: int = 256,
    ) -> list[dict[str, Any]]:
        """Single-byte XOR brute-force; return only plausible results."""
        results: list[dict[str, Any]] = []
        if len(data) < 8:
            return results
        for key in range(1, max_key):
            xored = bytes(b ^ key for b in data)
            try:
                text = xored.decode("ascii")
            except UnicodeDecodeError:
                continue
            printable = sum(1 for c in text if c.isprintable() or c in "\n\r\t") / len(text)
            flags = detect_flags(text)
            if flags or printable > 0.92:
                results.append({
                    "encoding": f"xor_0x{key:02x}",
                    "decoded": text[:500],
                    "flags": flags,
                    "printable_ratio": round(printable, 3),
                })
        return results

    # ------------------------------------------------------------------
    # Individual decoders
    # ------------------------------------------------------------------
    @staticmethod
    def _try_base64(data: str) -> str | None:
        padded = data + "=" * ((4 - len(data) % 4) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
            text = raw.decode("utf-8", errors="strict")
            printable = sum(1 for c in text if c.isprintable() or c in "\n\r\t ") / max(len(text), 1)
            return text if printable > 0.7 else None
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return None

    @staticmethod
    def _try_base32(data: str) -> str | None:
        padded = data.upper() + "=" * ((8 - len(data) % 8) % 8)
        try:
            raw = base64.b32decode(padded)
            text = raw.decode("utf-8", errors="strict")
            printable = sum(1 for c in text if c.isprintable() or c in "\n\r\t ") / max(len(text), 1)
            return text if printable > 0.7 else None
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return None

    @staticmethod
    def _try_hex(data: str) -> str | None:
        if len(data) % 2 != 0:
            return None
        try:
            raw = binascii.unhexlify(data)
            text = raw.decode("utf-8", errors="strict")
            printable = sum(1 for c in text if c.isprintable() or c in "\n\r\t ") / max(len(text), 1)
            return text if printable > 0.7 else None
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return None

    @staticmethod
    def _try_url_decode(data: str) -> str | None:
        if "%" not in data or not _URL_ENC_RE.search(data):
            return None
        try:
            decoded = unquote(data)
            return decoded if decoded != data else None
        except Exception:
            return None

    @staticmethod
    def _try_gzip(data: bytes) -> bytes | None:
        if not data.startswith(b"\x1f\x8b"):
            return None
        try:
            return gzip.decompress(data)
        except (gzip.BadGzipFile, OSError, EOFError):
            return None

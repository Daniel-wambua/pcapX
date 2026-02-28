"""TCP stream extraction, saving, and preliminary scanning via tshark."""

from __future__ import annotations

import logging
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from .tshark_engine import TsharkEngine
from .utils import detect_flags, ensure_dir

logger = logging.getLogger("pcapX.streams")

_MAX_STREAMS = 200

# Lightweight patterns used to flag interesting stream content
_STREAM_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(?:username|user)[=:]\s*\S+"), "credential"),
    (re.compile(r"(?i)(?:password|pass|pwd)[=:]\s*\S+"), "credential"),
    (re.compile(r"(?i)authorization:\s*\S+\s+\S+"), "auth_header"),
    (re.compile(r"(?i)set-cookie:\s*.+"), "cookie"),
    (re.compile(r"(?i)(?:api[_-]?key|token|secret)[=:]\s*\S+"), "secret"),
    (re.compile(r"(?:GET|POST|PUT|DELETE|PATCH)\s+\S+\s+HTTP/"), "http_request"),
    (re.compile(r"HTTP/\d\.\d\s+\d{3}"), "http_response"),
]


class StreamExtractor:
    """Extract and scan TCP streams using tshark."""

    def __init__(
        self,
        tshark: TsharkEngine,
        output_dir: Path,
        max_workers: int = 4,
    ) -> None:
        self.tshark = tshark
        self.output_dir = ensure_dir(output_dir)
        self.max_workers = max(1, max_workers)

    # ------------------------------------------------------------------
    # Public
    # ------------------------------------------------------------------
    def extract_all(
        self, max_streams: int = _MAX_STREAMS,
    ) -> dict[str, Any]:
        """Extract every TCP stream, save to disk, scan for patterns.

        Returns::

            {
                "count": int,
                "streams": {stream_id: content, …},
                "findings": [finding_dict, …],
                "flags": [str, …],
            }
        """
        total = self.tshark.get_tcp_stream_count()
        if total == 0:
            logger.info("No TCP streams found")
            return {"count": 0, "streams": {}, "findings": [], "flags": []}

        total = min(total, max_streams)
        logger.info("Extracting %d TCP stream(s)…", total)

        streams: dict[int, str] = {}
        findings: list[dict[str, Any]] = []
        flags: list[str] = []

        # Worker function ------------------------------------------------
        def _process(sid: int) -> tuple[int, str, list[dict[str, Any]], list[str]]:
            content = self.tshark.follow_tcp_stream(sid)
            if not content:
                return sid, "", [], []
            # Persist
            path = self.output_dir / f"stream_{sid:04d}.txt"
            try:
                path.write_text(content, errors="replace")
            except OSError as exc:
                logger.warning("Cannot write stream %d: %s", sid, exc)
            sf = self._scan(sid, content)
            sf_flags = detect_flags(content)
            return sid, content, sf, sf_flags

        # Parallel extraction --------------------------------------------
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            futures = {pool.submit(_process, sid): sid for sid in range(total)}
            for future in as_completed(futures):
                sid = futures[future]
                try:
                    sid, content, sf, sf_flags = future.result()
                    if content:
                        streams[sid] = content
                        findings.extend(sf)
                        flags.extend(sf_flags)
                except Exception as exc:
                    logger.warning("Stream %d error: %s", sid, exc)

        logger.info(
            "Streams extracted: %d non-empty, %d findings, %d flags",
            len(streams), len(findings), len(flags),
        )
        return {
            "count": total,
            "streams": streams,
            "findings": findings,
            "flags": flags,
        }

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _scan(
        stream_id: int, content: str,
    ) -> list[dict[str, Any]]:
        hits: list[dict[str, Any]] = []
        for pattern, ftype in _STREAM_PATTERNS:
            for m in pattern.finditer(content):
                hits.append({
                    "stream_id": stream_id,
                    "finding_type": ftype,
                    "value": m.group(0)[:250],
                })
        return hits

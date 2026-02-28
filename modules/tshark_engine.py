"""Tshark-based structured packet field extraction engine.

All interaction with tshark happens through ``subprocess``; command-line
flags are the real tshark CLI – nothing is invented.
"""

from __future__ import annotations

import logging
from pathlib import Path

from .utils import check_tool, run_subprocess

logger = logging.getLogger("pcapX.tshark")


class TsharkEngine:
    """Wrapper around *tshark* for structured field extraction."""

    def __init__(self, pcap_path: Path) -> None:
        self.pcap_path = pcap_path
        self.available = check_tool("tshark")
        if not self.available:
            logger.warning("tshark not found on PATH – tshark analysis disabled")

    # ------------------------------------------------------------------
    # Low-level runner
    # ------------------------------------------------------------------
    def _run_fields(
        self,
        display_filter: str,
        fields: list[str],
        timeout: int = 120,
    ) -> list[dict[str, str]]:
        """Execute ``tshark -T fields`` and return rows as dicts."""
        if not self.available:
            return []
        cmd: list[str] = [
            "tshark", "-r", str(self.pcap_path), "-n",
            "-Y", display_filter,
            "-T", "fields",
        ]
        for fld in fields:
            cmd += ["-e", fld]
        # Default separator is TAB; default occurrence = all (comma-joined)
        stdout, _stderr, rc = run_subprocess(cmd, timeout=timeout)
        if rc != 0 or not stdout.strip():
            return []
        rows: list[dict[str, str]] = []
        for line in stdout.strip().splitlines():
            parts = line.split("\t")
            row = {
                fields[i]: (parts[i].strip() if i < len(parts) else "")
                for i in range(len(fields))
            }
            rows.append(row)
        return rows

    def _run_raw(
        self,
        extra_args: list[str],
        timeout: int = 120,
    ) -> str:
        """Run tshark with arbitrary extra args and return stdout."""
        if not self.available:
            return ""
        cmd = ["tshark", "-r", str(self.pcap_path), "-n"] + extra_args
        stdout, _stderr, rc = run_subprocess(cmd, timeout=timeout)
        return stdout if rc == 0 else ""

    # ------------------------------------------------------------------
    # HTTP
    # ------------------------------------------------------------------
    def extract_http_requests(self) -> list[dict[str, str]]:
        """Extract HTTP request metadata."""
        fields = [
            "frame.time",
            "ip.src",
            "ip.dst",
            "http.request.method",
            "http.host",
            "http.request.uri",
            "http.cookie",
            "http.authorization",
            "http.content_type",
            "http.file_data",
        ]
        return self._run_fields("http.request", fields)

    def extract_http_responses(self) -> list[dict[str, str]]:
        """Extract HTTP response metadata."""
        fields = [
            "frame.time",
            "ip.src",
            "ip.dst",
            "http.response.code",
            "http.content_type",
            "http.content_length",
            "http.set_cookie",
            "http.server",
        ]
        return self._run_fields("http.response", fields)

    def extract_http_post_data(self) -> list[dict[str, str]]:
        """Extract POST request bodies and form fields."""
        fields = [
            "frame.time",
            "ip.src",
            "ip.dst",
            "http.host",
            "http.request.uri",
            "http.file_data",
            "urlencoded-form.key",
            "urlencoded-form.value",
        ]
        return self._run_fields("http.request.method == POST", fields)

    # ------------------------------------------------------------------
    # DNS
    # ------------------------------------------------------------------
    def extract_dns_queries(self) -> list[dict[str, str]]:
        """Extract DNS query / response fields."""
        fields = [
            "frame.time",
            "ip.src",
            "ip.dst",
            "dns.qry.name",
            "dns.qry.type",
            "dns.resp.name",
            "dns.a",
            "dns.aaaa",
            "dns.txt",
            "dns.resp.type",
        ]
        return self._run_fields("dns", fields)

    # ------------------------------------------------------------------
    # Credential-related fields
    # ------------------------------------------------------------------
    def extract_credentials_fields(self) -> list[dict[str, str]]:
        """Extract fields commonly carrying credentials / auth data."""
        fields = [
            "frame.time",
            "ip.src",
            "ip.dst",
            "tcp.dstport",
            "http.authorization",
            "http.cookie",
            "ftp.request.command",
            "ftp.request.arg",
            "imap.request",
            "pop.request.command",
            "pop.request.parameter",
            "smtp.req.command",
            "smtp.req.parameter",
        ]
        # No display filter – we want every packet that has at least one
        # of these fields.  Tshark outputs a row per packet; empty fields
        # are just empty columns.
        return self._run_fields("", fields)

    # ------------------------------------------------------------------
    # TCP streams
    # ------------------------------------------------------------------
    def get_tcp_stream_count(self) -> int:
        """Return the number of distinct TCP streams in the capture."""
        raw = self._run_raw(["-T", "fields", "-e", "tcp.stream", "-Y", "tcp"])
        if not raw.strip():
            return 0
        ids: set[int] = set()
        for tok in raw.split():
            tok = tok.strip()
            if tok.isdigit():
                ids.add(int(tok))
        return (max(ids) + 1) if ids else 0

    def follow_tcp_stream(self, stream_id: int) -> str:
        """Follow a single TCP stream and return its ASCII content."""
        if not self.available:
            return ""
        stdout, _stderr, rc = run_subprocess(
            [
                "tshark", "-r", str(self.pcap_path), "-n", "-q",
                "-z", f"follow,tcp,ascii,{stream_id}",
            ],
            timeout=60,
        )
        if rc != 0:
            return ""
        # Content sits between two lines of '=' characters
        lines = stdout.splitlines()
        content_lines: list[str] = []
        inside = False
        for line in lines:
            if line.startswith("=" * 6):
                if inside:
                    break
                inside = True
                continue
            if inside:
                content_lines.append(line)
        return "\n".join(content_lines)

    def follow_udp_stream(self, stream_id: int) -> str:
        """Follow a single UDP stream."""
        if not self.available:
            return ""
        stdout, _stderr, rc = run_subprocess(
            [
                "tshark", "-r", str(self.pcap_path), "-n", "-q",
                "-z", f"follow,udp,ascii,{stream_id}",
            ],
            timeout=60,
        )
        if rc != 0:
            return ""
        lines = stdout.splitlines()
        content_lines: list[str] = []
        inside = False
        for line in lines:
            if line.startswith("=" * 6):
                if inside:
                    break
                inside = True
                continue
            if inside:
                content_lines.append(line)
        return "\n".join(content_lines)

    # ------------------------------------------------------------------
    # Generic field extraction
    # ------------------------------------------------------------------
    def extract_fields(
        self,
        display_filter: str,
        fields: list[str],
        timeout: int = 120,
    ) -> list[dict[str, str]]:
        """Public generic field extraction."""
        return self._run_fields(display_filter, fields, timeout=timeout)

    # ------------------------------------------------------------------
    # HTTP response bodies
    # ------------------------------------------------------------------
    def extract_http_response_bodies(self) -> list[dict[str, str]]:
        """Extract HTTP response bodies (file_data) with context."""
        fields = [
            "frame.time",
            "ip.src",
            "ip.dst",
            "http.response.code",
            "http.content_type",
            "http.file_data",
            "http.request.uri",
        ]
        return self._run_fields("http.response and http.file_data", fields)

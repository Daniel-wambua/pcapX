"""HTTP traffic analysis — tshark structured extraction + dpkt deep inspection."""

from __future__ import annotations

import base64
import logging
import re
from typing import Any
from urllib.parse import unquote_plus

from .packet_parser import PacketParser
from .tshark_engine import TsharkEngine
from .utils import detect_flags, make_finding

logger = logging.getLogger("pcapX.http")

_HTTP_PORTS = {80, 8080, 8000, 8443}

_SESSION_RE = re.compile(
    r"(?i)(session[_-]?id|PHPSESSID|JSESSIONID|sid|token|csrf)[=:]([^;\s]+)"
)


class HttpAnalyzer:
    """Combine tshark HTTP field extraction with dpkt raw payload inspection."""

    def __init__(self, tshark: TsharkEngine, parser: PacketParser) -> None:
        self.tshark = tshark
        self.parser = parser

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------
    def analyze(self) -> dict[str, Any]:
        """Run full HTTP analysis and return findings dict."""
        requests = self.tshark.extract_http_requests()
        responses = self.tshark.extract_http_responses()
        post_data = self.tshark.extract_http_post_data()

        findings: dict[str, Any] = {
            "requests": [],
            "responses": [],
            "credentials": [],
            "file_downloads": [],
            "flags": [],
        }

        # ----- requests -----
        for req in requests:
            entry = {
                "timestamp": req.get("frame.time", ""),
                "src_ip": req.get("ip.src", ""),
                "dst_ip": req.get("ip.dst", ""),
                "method": req.get("http.request.method", ""),
                "host": req.get("http.host", ""),
                "uri": req.get("http.request.uri", ""),
                "cookie": req.get("http.cookie", ""),
                "authorization": req.get("http.authorization", ""),
                "content_type": req.get("http.content_type", ""),
            }
            findings["requests"].append(entry)

            # Basic Auth decode
            auth = req.get("http.authorization", "")
            if auth:
                decoded = self._decode_basic_auth(auth)
                if decoded:
                    findings["credentials"].append(
                        make_finding(
                            timestamp=entry["timestamp"],
                            src_ip=entry["src_ip"],
                            dst_ip=entry["dst_ip"],
                            protocol="HTTP",
                            finding_type="basic_auth",
                            value=decoded,
                            details=f"Authorization: {auth}",
                        )
                    )

            # Session tokens in cookies
            cookie = req.get("http.cookie", "")
            if cookie:
                self._check_cookies(cookie, entry, findings)

            # Flag scanning in URI + auth + file_data
            for field in ("http.request.uri", "http.authorization", "http.file_data"):
                for flag in detect_flags(req.get(field, "")):
                    if flag not in findings["flags"]:
                        findings["flags"].append(flag)

        # ----- POST bodies -----
        for post in post_data:
            body = post.get("http.file_data", "")
            if body:
                for flag in detect_flags(body):
                    if flag not in findings["flags"]:
                        findings["flags"].append(flag)
                creds = self._extract_post_credentials(body, post)
                findings["credentials"].extend(creds)

        # ----- responses → file downloads -----
        for resp in responses:
            ct = resp.get("http.content_type", "").lower()
            if any(
                t in ct
                for t in (
                    "octet-stream", "zip", "pdf", "image/", "executable",
                    "x-tar", "gzip", "x-rar", "x-7z",
                )
            ):
                findings["file_downloads"].append({
                    "timestamp": resp.get("frame.time", ""),
                    "src_ip": resp.get("ip.src", ""),
                    "dst_ip": resp.get("ip.dst", ""),
                    "content_type": ct,
                    "size": resp.get("http.content_length", "unknown"),
                })

        # ----- response bodies (for hints, flags, embedded data) -----
        response_bodies = self.tshark.extract_http_response_bodies()
        for rb in response_bodies:
            body = rb.get("http.file_data", "")
            if not body:
                continue
            findings["response_bodies"] = findings.get("response_bodies", [])
            findings["response_bodies"].append({
                "timestamp": rb.get("frame.time", ""),
                "src_ip": rb.get("ip.src", ""),
                "dst_ip": rb.get("ip.dst", ""),
                "status": rb.get("http.response.code", ""),
                "content_type": rb.get("http.content_type", ""),
                "body": body[:5000],
            })
            for flag in detect_flags(body):
                if flag not in findings["flags"]:
                    findings["flags"].append(flag)

        # ----- dpkt deep scan -----
        self._dpkt_deep_scan(findings)

        logger.info(
            "HTTP analysis: %d requests, %d credentials, %d downloads, "
            "%d response bodies, %d flags",
            len(findings["requests"]),
            len(findings["credentials"]),
            len(findings["file_downloads"]),
            len(findings.get("response_bodies", [])),
            len(findings["flags"]),
        )
        return findings

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _decode_basic_auth(header: str) -> str | None:
        m = re.match(r"(?i)basic\s+([A-Za-z0-9+/=]+)", header)
        if not m:
            return None
        try:
            return base64.b64decode(m.group(1)).decode("utf-8", errors="replace")
        except Exception:
            return None

    @staticmethod
    def _check_cookies(
        cookie: str, entry: dict[str, str], findings: dict[str, Any],
    ) -> None:
        for m in _SESSION_RE.finditer(cookie):
            findings["credentials"].append(
                make_finding(
                    timestamp=entry["timestamp"],
                    src_ip=entry["src_ip"],
                    dst_ip=entry["dst_ip"],
                    protocol="HTTP",
                    finding_type="session_token",
                    value=f"{m.group(1)}={m.group(2)}",
                    details=f"Cookie header (truncated): {cookie[:200]}",
                )
            )

    @staticmethod
    def _extract_post_credentials(
        body: str, post_info: dict[str, str],
    ) -> list[dict[str, str]]:
        creds: list[dict[str, str]] = []
        patterns = [
            (r"(?i)(?:user(?:name)?|login|email)=([^&\s]+)", "username"),
            (r"(?i)(?:pass(?:word)?|pwd|passwd)=([^&\s]+)", "password"),
            (r"(?i)(?:token|auth|api[_-]?key)=([^&\s]+)", "token"),
        ]
        for pat, ctype in patterns:
            for m in re.finditer(pat, body):
                value = unquote_plus(m.group(1))
                creds.append(
                    make_finding(
                        timestamp=post_info.get("frame.time", ""),
                        src_ip=post_info.get("ip.src", ""),
                        dst_ip=post_info.get("ip.dst", ""),
                        protocol="HTTP",
                        finding_type=ctype,
                        value=value,
                        details=f"POST body: {m.group(0)[:100]}",
                    )
                )
        return creds

    def _dpkt_deep_scan(self, findings: dict[str, Any]) -> None:
        """Walk raw payloads on HTTP ports for additional flags / creds."""
        for pkt in self.parser.get_raw_payloads():
            if (
                pkt["dst_port"] not in _HTTP_PORTS
                and pkt["src_port"] not in _HTTP_PORTS
            ):
                continue
            payload = pkt["payload"]
            if len(payload) < 10:
                continue
            text = payload.decode("utf-8", errors="replace")
            for flag in detect_flags(text):
                if flag not in findings["flags"]:
                    findings["flags"].append(flag)

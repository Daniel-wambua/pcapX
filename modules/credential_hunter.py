"""Credential and secret hunter — multi-protocol, regex + protocol-aware inspection.

Uses **tshark** for structured fields (HTTP auth, FTP commands, SMTP/POP3/IMAP)
and **dpkt** for raw payload scanning with protocol-context awareness.
"""

from __future__ import annotations

import base64
import logging
import re
from typing import Any

from .packet_parser import PacketParser
from .tshark_engine import TsharkEngine
from .utils import make_finding

logger = logging.getLogger("pcapX.creds")

# ---------------------------------------------------------------------------
# Port → protocol mapping
# ---------------------------------------------------------------------------
FTP_PORTS = frozenset({21})
SMTP_PORTS = frozenset({25, 465, 587})
POP3_PORTS = frozenset({110, 995})
IMAP_PORTS = frozenset({143, 993})
TELNET_PORTS = frozenset({23})

# ---------------------------------------------------------------------------
# Compiled patterns
# ---------------------------------------------------------------------------
# Generic credential patterns (applied to any text payload)
_CRED_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(?:^|[&?\s])username[=:]\s*([^\s&]{1,100})"), "username"),
    (re.compile(r"(?i)(?:^|[&?\s])password[=:]\s*([^\s&]{1,100})"), "password"),
    (re.compile(r"(?i)(?:^|[&?\s])passwd[=:]\s*([^\s&]{1,100})"), "password"),
    (re.compile(r"(?i)(?:^|[&?\s])pass[=:]\s*([^\s&]{1,100})"), "password"),
    (re.compile(r"(?i)(?:^|[&?\s])pwd[=:]\s*([^\s&]{1,100})"), "password"),
    (re.compile(r"(?i)(?:^|[&?\s])user[=:]\s*([^\s&]{1,100})"), "username"),
    (re.compile(r"(?i)(?:^|[&?\s])login[=:]\s*([^\s&]{1,100})"), "login"),
    (re.compile(r"(?i)(?:^|[&?\s])email[=:]\s*([^\s&]{1,100})"), "email"),
]

# Token / key patterns
_TOKEN_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)authorization:\s*basic\s+([A-Za-z0-9+/=]+)"), "basic_auth"),
    (re.compile(r"(?i)authorization:\s*bearer\s+(\S+)"), "bearer_token"),
    (re.compile(r"(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_.\-]+)"), "jwt"),
    (re.compile(r"(AKIA[0-9A-Z]{16})"), "aws_access_key"),
    (re.compile(r"(?i)api[_-]?key[=:]\s*([A-Za-z0-9_\-]{16,})"), "api_key"),
    (re.compile(r"(?i)secret[_-]?key[=:]\s*([A-Za-z0-9_\-/+]{16,})"), "secret_key"),
    (re.compile(r"(?i)access[_-]?token[=:]\s*([A-Za-z0-9_\-]{16,})"), "access_token"),
]

# Protocol-specific regexes
_FTP_USER = re.compile(r"(?m)^USER\s+(.+?)\r?$")
_FTP_PASS = re.compile(r"(?m)^PASS\s+(.+?)\r?$")
_SMTP_AUTH = re.compile(r"(?mi)^AUTH\s+(LOGIN|PLAIN)\s*(.*?)\r?$")
_POP3_USER = re.compile(r"(?m)^USER\s+(.+?)\r?$")
_POP3_PASS = re.compile(r"(?m)^PASS\s+(.+?)\r?$")
_IMAP_LOGIN = re.compile(r'(?mi)\S+\s+LOGIN\s+"?([^"\s]+)"?\s+"?([^"\s]+)"?')
_EMAIL_PASS = re.compile(
    r"([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})[:/]([^\s]{3,50})"
)


class CredentialHunter:
    """Multi-engine credential and secret hunter."""

    def __init__(self, tshark: TsharkEngine, parser: PacketParser) -> None:
        self.tshark = tshark
        self.parser = parser

    # ------------------------------------------------------------------
    # Public
    # ------------------------------------------------------------------
    def hunt(self) -> list[dict[str, str]]:
        """Run all hunting methods and return unified findings list."""
        findings: list[dict[str, str]] = []
        findings.extend(self._hunt_via_tshark())
        findings.extend(self._hunt_via_dpkt())
        logger.info("Credential hunter: %d findings", len(findings))
        return findings

    # ------------------------------------------------------------------
    # Tshark-based hunting
    # ------------------------------------------------------------------
    def _hunt_via_tshark(self) -> list[dict[str, str]]:
        results: list[dict[str, str]] = []
        rows = self.tshark.extract_credentials_fields()

        for row in rows:
            ts = row.get("frame.time", "")
            src = row.get("ip.src", "")
            dst = row.get("ip.dst", "")

            # HTTP Authorization
            auth = row.get("http.authorization", "")
            if auth:
                results.append(
                    make_finding(
                        timestamp=ts, src_ip=src, dst_ip=dst,
                        protocol="HTTP",
                        finding_type="authorization_header",
                        value=auth,
                        details="tshark field",
                    )
                )
                if auth.lower().startswith("basic "):
                    decoded = _decode_basic(auth)
                    if decoded:
                        results.append(
                            make_finding(
                                timestamp=ts, src_ip=src, dst_ip=dst,
                                protocol="HTTP",
                                finding_type="basic_auth_decoded",
                                value=decoded,
                                details=f"Decoded from: {auth}",
                            )
                        )

            # FTP
            ftp_cmd = row.get("ftp.request.command", "").upper()
            ftp_arg = row.get("ftp.request.arg", "").strip()
            if ftp_cmd in ("USER", "PASS") and ftp_arg:
                results.append(
                    make_finding(
                        timestamp=ts, src_ip=src, dst_ip=dst,
                        protocol="FTP",
                        finding_type=f"ftp_{ftp_cmd.lower()}",
                        value=ftp_arg,
                        details="tshark field",
                    )
                )

            # POP3
            pop_cmd = row.get("pop.request.command", "").upper()
            pop_param = row.get("pop.request.parameter", "").strip()
            if pop_cmd in ("USER", "PASS") and pop_param:
                results.append(
                    make_finding(
                        timestamp=ts, src_ip=src, dst_ip=dst,
                        protocol="POP3",
                        finding_type=f"pop3_{pop_cmd.lower()}",
                        value=pop_param,
                        details="tshark field",
                    )
                )

            # SMTP
            smtp_cmd = row.get("smtp.req.command", "").upper()
            smtp_param = row.get("smtp.req.parameter", "").strip()
            if smtp_cmd == "AUTH" and smtp_param:
                results.append(
                    make_finding(
                        timestamp=ts, src_ip=src, dst_ip=dst,
                        protocol="SMTP",
                        finding_type="smtp_auth",
                        value=smtp_param,
                        details="tshark field",
                    )
                )

            # IMAP
            imap_req = row.get("imap.request", "").strip()
            if imap_req and "LOGIN" in imap_req.upper():
                results.append(
                    make_finding(
                        timestamp=ts, src_ip=src, dst_ip=dst,
                        protocol="IMAP",
                        finding_type="imap_login",
                        value=imap_req,
                        details="tshark field",
                    )
                )

        return results

    # ------------------------------------------------------------------
    # dpkt raw-payload hunting
    # ------------------------------------------------------------------
    def _hunt_via_dpkt(self) -> list[dict[str, str]]:
        results: list[dict[str, str]] = []
        seen: set[tuple[str, str]] = set()

        for pkt in self.parser.get_raw_payloads():
            payload = pkt["payload"]
            if len(payload) < 5:
                continue
            text = payload.decode("utf-8", errors="replace")

            src_ip: str = pkt["src_ip"]
            dst_ip: str = pkt["dst_ip"]
            sport: int = pkt["src_port"]
            dport: int = pkt["dst_port"]
            ts = str(pkt["timestamp"])

            proto = "TCP"
            # Protocol-specific scanning
            if dport in FTP_PORTS or sport in FTP_PORTS:
                proto = "FTP"
                self._scan_ftp(text, ts, src_ip, dst_ip, results, seen)
            elif dport in SMTP_PORTS or sport in SMTP_PORTS:
                proto = "SMTP"
                self._scan_smtp(text, ts, src_ip, dst_ip, results, seen)
            elif dport in POP3_PORTS or sport in POP3_PORTS:
                proto = "POP3"
                self._scan_pop3(text, ts, src_ip, dst_ip, results, seen)
            elif dport in IMAP_PORTS or sport in IMAP_PORTS:
                proto = "IMAP"
                self._scan_imap(text, ts, src_ip, dst_ip, results, seen)
            elif dport in TELNET_PORTS or sport in TELNET_PORTS:
                proto = "Telnet"

            # Generic cred patterns (all protocols)
            for pattern, ctype in _CRED_PATTERNS:
                for m in pattern.finditer(text):
                    val = m.group(1).strip()
                    key = (ctype, val)
                    if key not in seen and 1 < len(val) < 200:
                        seen.add(key)
                        results.append(
                            make_finding(
                                timestamp=ts, src_ip=src_ip, dst_ip=dst_ip,
                                protocol=proto,
                                finding_type=ctype,
                                value=val,
                                details=f"regex in payload ({sport}→{dport})",
                            )
                        )

            # Token / key patterns
            for pattern, ttype in _TOKEN_PATTERNS:
                for m in pattern.finditer(text):
                    val = m.group(1) if m.lastindex else m.group(0)
                    key = (ttype, val[:64])
                    if key not in seen:
                        seen.add(key)
                        results.append(
                            make_finding(
                                timestamp=ts, src_ip=src_ip, dst_ip=dst_ip,
                                protocol=proto,
                                finding_type=ttype,
                                value=val,
                                details=f"token in payload ({sport}→{dport})",
                            )
                        )

            # email:password combos
            for m in _EMAIL_PASS.finditer(text):
                combo = f"{m.group(1)}:{m.group(2)}"
                key = ("email_pass", combo)
                if key not in seen:
                    seen.add(key)
                    results.append(
                        make_finding(
                            timestamp=ts, src_ip=src_ip, dst_ip=dst_ip,
                            protocol=proto,
                            finding_type="email_password",
                            value=combo,
                            details="email:password pattern",
                        )
                    )

        return results

    # ------------------------------------------------------------------
    # Protocol-specific scanners (dpkt payloads)
    # ------------------------------------------------------------------
    @staticmethod
    def _scan_ftp(
        text: str, ts: str, src: str, dst: str,
        results: list[dict[str, str]], seen: set[tuple[str, str]],
    ) -> None:
        for m in _FTP_USER.finditer(text):
            val = m.group(1).strip()
            key = ("ftp_user", val)
            if key not in seen:
                seen.add(key)
                results.append(
                    make_finding(
                        timestamp=ts, src_ip=src, dst_ip=dst,
                        protocol="FTP", finding_type="ftp_user",
                        value=val, details="FTP USER command (dpkt)",
                    )
                )
        for m in _FTP_PASS.finditer(text):
            val = m.group(1).strip()
            key = ("ftp_pass", val)
            if key not in seen:
                seen.add(key)
                results.append(
                    make_finding(
                        timestamp=ts, src_ip=src, dst_ip=dst,
                        protocol="FTP", finding_type="ftp_pass",
                        value=val, details="FTP PASS command (dpkt)",
                    )
                )

    @staticmethod
    def _scan_smtp(
        text: str, ts: str, src: str, dst: str,
        results: list[dict[str, str]], seen: set[tuple[str, str]],
    ) -> None:
        for m in _SMTP_AUTH.finditer(text):
            auth_type = m.group(1).upper()
            auth_data = m.group(2).strip()
            if auth_type == "PLAIN" and auth_data:
                decoded = _decode_smtp_plain(auth_data)
                if decoded:
                    key = ("smtp_plain", decoded)
                    if key not in seen:
                        seen.add(key)
                        results.append(
                            make_finding(
                                timestamp=ts, src_ip=src, dst_ip=dst,
                                protocol="SMTP",
                                finding_type="smtp_auth_plain",
                                value=decoded,
                                details=f"AUTH PLAIN decoded from: {auth_data[:60]}",
                            )
                        )
            elif auth_type == "LOGIN":
                # Next lines after AUTH LOGIN are base64(user) and base64(pass)
                for line in text.splitlines():
                    line = line.strip()
                    if not line or len(line) < 4:
                        continue
                    if not re.match(r"^[A-Za-z0-9+/]+=*$", line):
                        continue
                    try:
                        decoded = base64.b64decode(line).decode("utf-8", errors="replace")
                    except Exception:
                        continue
                    if decoded.isprintable() and len(decoded) < 200:
                        key = ("smtp_login_b64", decoded)
                        if key not in seen:
                            seen.add(key)
                            results.append(
                                make_finding(
                                    timestamp=ts, src_ip=src, dst_ip=dst,
                                    protocol="SMTP",
                                    finding_type="smtp_auth_login",
                                    value=decoded,
                                    details=f"AUTH LOGIN b64: {line[:60]}",
                                )
                            )

    @staticmethod
    def _scan_pop3(
        text: str, ts: str, src: str, dst: str,
        results: list[dict[str, str]], seen: set[tuple[str, str]],
    ) -> None:
        for m in _POP3_USER.finditer(text):
            val = m.group(1).strip()
            key = ("pop3_user", val)
            if key not in seen:
                seen.add(key)
                results.append(
                    make_finding(
                        timestamp=ts, src_ip=src, dst_ip=dst,
                        protocol="POP3", finding_type="pop3_user",
                        value=val, details="POP3 USER (dpkt)",
                    )
                )
        for m in _POP3_PASS.finditer(text):
            val = m.group(1).strip()
            key = ("pop3_pass", val)
            if key not in seen:
                seen.add(key)
                results.append(
                    make_finding(
                        timestamp=ts, src_ip=src, dst_ip=dst,
                        protocol="POP3", finding_type="pop3_pass",
                        value=val, details="POP3 PASS (dpkt)",
                    )
                )

    @staticmethod
    def _scan_imap(
        text: str, ts: str, src: str, dst: str,
        results: list[dict[str, str]], seen: set[tuple[str, str]],
    ) -> None:
        for m in _IMAP_LOGIN.finditer(text):
            user = m.group(1)
            passwd = m.group(2)
            combo = f"{user}:{passwd}"
            key = ("imap_login", combo)
            if key not in seen:
                seen.add(key)
                results.append(
                    make_finding(
                        timestamp=ts, src_ip=src, dst_ip=dst,
                        protocol="IMAP", finding_type="imap_login",
                        value=combo, details="IMAP LOGIN (dpkt)",
                    )
                )


# ---------------------------------------------------------------------------
# Module-level helpers
# ---------------------------------------------------------------------------
def _decode_basic(auth_header: str) -> str | None:
    m = re.match(r"(?i)basic\s+([A-Za-z0-9+/=]+)", auth_header)
    if not m:
        return None
    try:
        return base64.b64decode(m.group(1)).decode("utf-8", errors="replace")
    except Exception:
        return None


def _decode_smtp_plain(data: str) -> str | None:
    """Decode SMTP AUTH PLAIN: base64(\\x00user\\x00pass)."""
    try:
        raw = base64.b64decode(data)
        parts = [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p]
        return ":".join(parts) if parts else None
    except Exception:
        return None

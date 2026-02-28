"""DNS traffic analysis — query extraction, entropy scoring, tunneling detection."""

from __future__ import annotations

import logging
import re
from typing import Any

from .packet_parser import PacketParser
from .tshark_engine import TsharkEngine
from .utils import detect_flags, make_finding, shannon_entropy

logger = logging.getLogger("pcapX.dns")

_B32_LABEL_RE = re.compile(r"^[A-Z2-7]{16,}$", re.IGNORECASE)
_B64_LABEL_RE = re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$")
_HEX_LABEL_RE = re.compile(r"^[0-9a-fA-F]{16,}$")


class DnsAnalyzer:
    """Analyse DNS traffic for anomalies and potential data exfiltration."""

    def __init__(self, tshark: TsharkEngine, parser: PacketParser) -> None:
        self.tshark = tshark
        self.parser = parser

    # ------------------------------------------------------------------
    # Public
    # ------------------------------------------------------------------
    def analyze(self) -> dict[str, Any]:
        """Return a findings dict with queries, TXT records, suspicious items, flags."""
        raw_rows = self.tshark.extract_dns_queries()

        findings: dict[str, Any] = {
            "queries": [],
            "txt_records": [],
            "suspicious": [],
            "flags": [],
        }

        seen_names: set[str] = set()

        for row in raw_rows:
            name = row.get("dns.qry.name", "").strip()
            if not name:
                continue

            query: dict[str, str] = {
                "timestamp": row.get("frame.time", ""),
                "src_ip": row.get("ip.src", ""),
                "dst_ip": row.get("ip.dst", ""),
                "name": name,
                "type": row.get("dns.qry.type", ""),
                "a_record": row.get("dns.a", ""),
                "aaaa_record": row.get("dns.aaaa", ""),
            }
            findings["queries"].append(query)

            # TXT records
            txt = row.get("dns.txt", "").strip()
            if txt and txt not in findings["txt_records"]:
                findings["txt_records"].append(txt)
                for flag in detect_flags(txt):
                    if flag not in findings["flags"]:
                        findings["flags"].append(flag)

            # Suspicious-pattern check (once per unique domain)
            if name not in seen_names:
                seen_names.add(name)
                findings["suspicious"].extend(self._analyze_domain(name, query))

            # Flags in query name
            for flag in detect_flags(name):
                if flag not in findings["flags"]:
                    findings["flags"].append(flag)

        # dpkt supplementary scan (picks up TXT records tshark may miss)
        self._dpkt_dns_scan(findings)

        logger.info(
            "DNS analysis: %d queries, %d suspicious, %d TXT, %d flags",
            len(findings["queries"]),
            len(findings["suspicious"]),
            len(findings["txt_records"]),
            len(findings["flags"]),
        )
        return findings

    # ------------------------------------------------------------------
    # Domain heuristics
    # ------------------------------------------------------------------
    @staticmethod
    def _analyze_domain(
        name: str, query: dict[str, str],
    ) -> list[dict[str, str]]:
        results: list[dict[str, str]] = []
        labels = name.split(".")
        ts = query.get("timestamp", "")
        src = query.get("src_ip", "")
        dst = query.get("dst_ip", "")

        for label in labels:
            if len(label) < 6:
                continue
            ent = shannon_entropy(label)

            if ent > 3.5 and len(label) > 10:
                results.append(
                    make_finding(
                        timestamp=ts, src_ip=src, dst_ip=dst,
                        protocol="DNS",
                        finding_type="high_entropy_label",
                        value=name,
                        details=f"label='{label}' entropy={ent:.2f}",
                    )
                )

            if _B32_LABEL_RE.match(label):
                results.append(
                    make_finding(
                        timestamp=ts, src_ip=src, dst_ip=dst,
                        protocol="DNS",
                        finding_type="base32_subdomain",
                        value=name,
                        details=f"base32-like: {label}",
                    )
                )

            if _B64_LABEL_RE.match(label):
                results.append(
                    make_finding(
                        timestamp=ts, src_ip=src, dst_ip=dst,
                        protocol="DNS",
                        finding_type="base64_subdomain",
                        value=name,
                        details=f"base64-like: {label}",
                    )
                )

            if _HEX_LABEL_RE.match(label):
                results.append(
                    make_finding(
                        timestamp=ts, src_ip=src, dst_ip=dst,
                        protocol="DNS",
                        finding_type="hex_subdomain",
                        value=name,
                        details=f"hex-like: {label}",
                    )
                )

        if len(name) > 60:
            results.append(
                make_finding(
                    timestamp=ts, src_ip=src, dst_ip=dst,
                    protocol="DNS",
                    finding_type="long_domain",
                    value=name,
                    details=f"length={len(name)}",
                )
            )

        if len(labels) > 5:
            results.append(
                make_finding(
                    timestamp=ts, src_ip=src, dst_ip=dst,
                    protocol="DNS",
                    finding_type="many_labels",
                    value=name,
                    details=f"labels={len(labels)}",
                )
            )

        return results

    # ------------------------------------------------------------------
    # dpkt supplementary scan
    # ------------------------------------------------------------------
    def _dpkt_dns_scan(self, findings: dict[str, Any]) -> None:
        """Parse DNS packets with dpkt for TXT record data tshark may miss."""
        try:
            import dpkt
        except ImportError:
            return

        for pkt in self.parser.get_raw_payloads():
            if pkt["src_port"] != 53 and pkt["dst_port"] != 53:
                continue
            payload = pkt["payload"]
            if len(payload) < 12:
                continue
            try:
                dns_pkt = dpkt.dns.DNS(payload)
            except (dpkt.dpkt.UnpackError, dpkt.dpkt.NeedData, Exception):
                continue

            for rr in dns_pkt.an:
                if rr.type != 16:  # TXT
                    continue
                # Parse length-prefixed TXT strings from rdata
                txt_str = self._parse_txt_rdata(rr.rdata)
                if txt_str and txt_str not in findings["txt_records"]:
                    findings["txt_records"].append(txt_str)
                    for flag in detect_flags(txt_str):
                        if flag not in findings["flags"]:
                            findings["flags"].append(flag)

    @staticmethod
    def _parse_txt_rdata(rdata: bytes) -> str:
        """Decode DNS TXT rdata (one or more length-prefixed strings)."""
        parts: list[str] = []
        i = 0
        try:
            while i < len(rdata):
                length = rdata[i]
                i += 1
                if i + length > len(rdata):
                    break
                parts.append(rdata[i : i + length].decode("utf-8", errors="replace"))
                i += length
        except Exception:
            # Fallback: decode the whole thing
            return rdata.decode("utf-8", errors="replace")
        return " ".join(parts)

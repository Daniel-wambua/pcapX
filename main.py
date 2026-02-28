#!/usr/bin/env python3
"""pcapX — Automated CTF PCAP Analysis Tool.

Usage::

    python main.py -f capture.pcap -o report.md
    python main.py -f capture.pcap --quick --no-carve
    python main.py -f capture.pcap --threads 8 --entropy-threshold 7.0 -v
"""

from __future__ import annotations

import argparse
import logging
import sys
import time
from pathlib import Path

from modules.credential_hunter import CredentialHunter
from modules.covert_channel import CovertChannelDetector
from modules.dns_analyzer import DnsAnalyzer
from modules.encoding_detector import EncodingDetector
from modules.entropy_analyzer import EntropyAnalyzer
from modules.file_carver import FileCarver
from modules.http_analyzer import HttpAnalyzer
from modules.packet_parser import PacketParser
from modules.stream_extractor import StreamExtractor
from modules.tshark_engine import TsharkEngine
from modules.utils import check_tool, detect_flags, ensure_dir

logger = logging.getLogger("pcapX")

__version__ = "1.1.0"

BANNER = r"""
                         ___  __
    ____  _________ _____  \/ /
   / __ \/ ___/ __ `/ __ \ \  /
  / /_/ / /__/ /_/ / /_/ / /  \
 / .___/\___/\__,_/ .___/ /__/\\ v{version}
/_/              /_/
 ╔══════════════════════════════════════════╗
 ║   Automated CTF PCAP Analysis Engine    ║
 ║   tshark · dpkt · binwalk · entropy     ║
 ╚══════════════════════════════════════════╝
""".format(version=__version__)


# ======================================================================
# CLI
# ======================================================================
def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        prog="pcapX",
        description="Automated CTF PCAP analysis — multi-engine approach.",
    )
    ap.add_argument("-f", "--file", required=True, type=Path, help="Path to PCAP/PCAPNG file")
    ap.add_argument("-o", "--output", default="reports/report.md", type=Path, help="Markdown report output path")
    ap.add_argument("--quick", action="store_true", help="Quick mode: skip stream extraction and carving")
    ap.add_argument("--no-carve", action="store_true", help="Disable file carving (binwalk)")
    ap.add_argument("--threads", type=int, default=4, help="Worker threads for stream extraction")
    ap.add_argument("--entropy-threshold", type=float, default=7.5, help="Shannon entropy alert threshold")
    ap.add_argument("-v", "--verbose", action="store_true", help="Debug-level logging")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return ap.parse_args()


def setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


# ======================================================================
# Analysis orchestrator
# ======================================================================
def run_analysis(args: argparse.Namespace) -> dict:
    """Execute every analysis module and return a unified findings dict."""
    pcap_path: Path = args.file
    output_dir: Path = args.output.parent

    # --- engines ---
    tshark = TsharkEngine(pcap_path)
    parser = PacketParser(pcap_path)

    findings: dict = {
        "http": {},
        "dns": {},
        "credentials": [],
        "stream_count": 0,
        "stream_findings": [],
        "encoded_data": [],
        "high_entropy": [],
        "carved_files": [],
        "covert_channel": {},
        "flags": [],
        "iocs": [],
        "protocol_stats": {},
    }

    # 1) Protocol stats (dpkt) -----------------------------------------
    logger.info("Gathering protocol statistics …")
    findings["protocol_stats"] = parser.get_protocol_stats()

    # 2) HTTP -----------------------------------------------------------
    logger.info("Analysing HTTP traffic …")
    http_analyzer = HttpAnalyzer(tshark, parser)
    findings["http"] = http_analyzer.analyze()
    findings["flags"].extend(findings["http"].get("flags", []))
    findings["credentials"].extend(findings["http"].get("credentials", []))

    # 3) DNS ------------------------------------------------------------
    logger.info("Analysing DNS traffic …")
    dns_analyzer = DnsAnalyzer(tshark, parser)
    findings["dns"] = dns_analyzer.analyze()
    findings["flags"].extend(findings["dns"].get("flags", []))

    # 4) Credential hunting ---------------------------------------------
    logger.info("Hunting credentials …")
    cred_hunter = CredentialHunter(tshark, parser)
    findings["credentials"].extend(cred_hunter.hunt())

    # 4.5) Covert channel detection -------------------------------------
    if not args.quick:
        logger.info("Scanning for covert channels …")
        covert_dir = ensure_dir(output_dir / "covert")
        covert_detector = CovertChannelDetector(parser, covert_dir)
        findings["covert_channel"] = covert_detector.detect()
        findings["flags"].extend(findings["covert_channel"].get("flags", []))

    # 5) TCP stream extraction ------------------------------------------
    enc_detector = EncodingDetector()
    if not args.quick:
        logger.info("Extracting TCP streams …")
        stream_dir = ensure_dir(output_dir / "streams")
        extractor = StreamExtractor(tshark, stream_dir, max_workers=args.threads)
        stream_result = extractor.extract_all()

        findings["stream_count"] = stream_result["count"]
        findings["stream_findings"].extend(stream_result["findings"])
        findings["flags"].extend(stream_result["flags"])

        # 5a) Encoding detection on streams
        logger.info("Scanning streams for encoded data …")
        for sid, content in stream_result["streams"].items():
            for hit in enc_detector.detect_and_decode(content):
                hit["source"] = f"TCP stream {sid}"
                findings["encoded_data"].append(hit)
                for flag in detect_flags(hit.get("decoded", "")):
                    findings["flags"].append(flag)

        # 5b) Entropy analysis on streams
        logger.info("Entropy scoring streams …")
        ent_stream = EntropyAnalyzer(threshold=args.entropy_threshold)
        findings["high_entropy"].extend(
            ent_stream.analyze_streams(stream_result["streams"])
        )

    # 6) DNS entropy (lower threshold for labels) ----------------------
    dns_ent = EntropyAnalyzer(threshold=3.5)
    dns_labels = [
        q.get("name", "")
        for q in findings["dns"].get("queries", [])
        if q.get("name")
    ]
    findings["high_entropy"].extend(dns_ent.analyze_labels(dns_labels))

    # 7) File carving ---------------------------------------------------
    if not args.quick and not args.no_carve:
        logger.info("Running file carving …")
        carve_dir = ensure_dir(output_dir / "carved")
        carver = FileCarver(carve_dir)
        carved = carver.carve(pcap_path)
        findings["carved_files"] = carved.get("files", [])
        findings["flags"].extend(carved.get("flags", []))

    # 8) Encoding detection on raw payloads (sampled) -------------------
    logger.info("Scanning raw payloads for encoded data …")
    payloads = parser.get_raw_payloads()
    scanned = 0
    for pkt in payloads:
        payload = pkt["payload"]
        if len(payload) < 20:
            continue
        text = payload.decode("utf-8", errors="replace")
        for hit in enc_detector.detect_and_decode(text):
            hit["source"] = (
                f"{pkt['src_ip']}:{pkt['src_port']} → "
                f"{pkt['dst_ip']}:{pkt['dst_port']}"
            )
            findings["encoded_data"].append(hit)
            for flag in detect_flags(hit.get("decoded", "")):
                findings["flags"].append(flag)
        scanned += 1
        if scanned >= 500:  # safety cap
            break

    # 9) XOR brute on high-entropy blobs (quick pass) -------------------
    if not args.quick:
        logger.info("XOR brute-force on suspicious blobs …")
        for pkt in payloads[:200]:
            payload = pkt["payload"]
            if 20 < len(payload) < 2048:
                for hit in enc_detector.xor_brute(payload):
                    if hit["flags"]:
                        findings["flags"].extend(hit["flags"])
                        findings["encoded_data"].append({
                            "encoding": hit["encoding"],
                            "decoded": hit["decoded"][:500],
                            "source": f"XOR {pkt['src_ip']}→{pkt['dst_ip']}",
                        })

    # --- dedup ---------------------------------------------------------
    findings["flags"] = _dedup_list(findings["flags"])
    findings["credentials"] = _dedup_creds(findings["credentials"])
    findings["encoded_data"] = _dedup_encoded(findings["encoded_data"])

    # IOCs
    findings["iocs"] = _collect_iocs(findings)

    return findings


# ======================================================================
# Deduplication helpers
# ======================================================================
def _dedup_list(items: list[str]) -> list[str]:
    """Remove exact duplicates **and** flags that are substrings of longer ones."""
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    # Remove any flag that is a strict substring of another flag
    final: list[str] = []
    for flag in out:
        if any(flag != other and flag in other for other in out):
            continue
        final.append(flag)
    return final


def _dedup_creds(creds: list[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, str]] = []
    for c in creds:
        key = (c["finding_type"], c["value"])
        if key not in seen:
            seen.add(key)
            out.append(c)
    return out


def _dedup_encoded(items: list[dict]) -> list[dict]:
    seen: set[str] = set()
    out: list[dict] = []
    for item in items:
        key = item.get("decoded", "")[:120]
        if key and key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _collect_iocs(findings: dict) -> list[dict[str, str]]:
    iocs: list[dict[str, str]] = []
    seen: set[str] = set()

    for item in findings.get("dns", {}).get("suspicious", []):
        domain = item.get("value", "")
        if domain and domain not in seen:
            seen.add(domain)
            iocs.append({"type": "suspicious_domain", "value": domain})

    for cred in findings.get("credentials", []):
        if cred["finding_type"] in ("aws_access_key", "api_key", "bearer_token", "jwt"):
            val = cred["value"][:80]
            if val not in seen:
                seen.add(val)
                iocs.append({"type": cred["finding_type"], "value": val})

    return iocs


# ======================================================================
# Markdown report
# ======================================================================
def generate_report(findings: dict, output_path: Path) -> None:
    """Write a Markdown report to *output_path*."""
    ensure_dir(output_path.parent)
    lines: list[str] = []

    def _h(level: int, title: str) -> None:
        lines.append(f"\n{'#' * level} {title}\n")

    _h(1, "pcapX Analysis Report")
    lines.append(f"**Generated:** {time.strftime('%Y-%m-%d %H:%M:%S')}\n")

    # --- summary ---
    _h(2, "Summary")
    http = findings.get("http", {})
    dns = findings.get("dns", {})
    lines.append(f"| Metric | Count |")
    lines.append(f"|--------|------:|")
    lines.append(f"| HTTP Requests | {len(http.get('requests', []))} |")
    lines.append(f"| DNS Queries | {len(dns.get('queries', []))} |")
    lines.append(f"| Credentials | {len(findings.get('credentials', []))} |")
    lines.append(f"| Streams Analysed | {findings.get('stream_count', 0)} |")
    lines.append(f"| Encoded Findings | {len(findings.get('encoded_data', []))} |")
    lines.append(f"| High Entropy Items | {len(findings.get('high_entropy', []))} |")
    lines.append(f"| Carved Files | {len(findings.get('carved_files', []))} |")
    cc_files = len(findings.get('covert_channel', {}).get('extracted_files', []))
    lines.append(f"| Covert Channel Files | {cc_files} |")
    lines.append(f"| Flag Candidates | {len(findings.get('flags', []))} |")
    lines.append("")

    # --- flags ---
    if findings.get("flags"):
        _h(2, "🚩 Flag Candidates")
        for flag in findings["flags"]:
            lines.append(f"- `{flag}`")
        lines.append("")

    # --- credentials ---
    if findings.get("credentials"):
        _h(2, "🔑 Credentials")
        lines.append("| Timestamp | Src | Dst | Proto | Type | Value |")
        lines.append("|-----------|-----|-----|-------|------|-------|")
        for c in findings["credentials"]:
            lines.append(
                f"| {c['timestamp'][:24]} | {c['src_ip']} | {c['dst_ip']} "
                f"| {c['protocol']} | {c['finding_type']} | `{c['value'][:80]}` |"
            )
        lines.append("")

    # --- HTTP ---
    if http.get("requests"):
        _h(2, "🌐 HTTP Analysis")
        _h(3, "Requests")
        lines.append("| Method | Host | URI |")
        lines.append("|--------|------|-----|")
        for req in http["requests"][:80]:
            lines.append(f"| {req['method']} | {req['host']} | `{req['uri'][:90]}` |")
        lines.append("")

    if http.get("credentials"):
        _h(3, "HTTP Credentials")
        for c in http["credentials"]:
            lines.append(f"- **{c['finding_type']}**: `{c['value'][:120]}`")
        lines.append("")

    if http.get("file_downloads"):
        _h(3, "File Downloads")
        for dl in http["file_downloads"]:
            lines.append(
                f"- `{dl['content_type']}` ({dl['size']} bytes) from {dl['src_ip']}"
            )
        lines.append("")

    if http.get("response_bodies"):
        _h(3, "Response Bodies")
        for rb in http["response_bodies"]:
            lines.append(f"**{rb.get('content_type', '')}** from `{rb['src_ip']}`:")
            lines.append(f"```")
            lines.append(rb["body"][:2000])
            lines.append(f"```")
        lines.append("")

    # --- Covert channel ---
    cc = findings.get("covert_channel", {})
    if cc.get("suspicious_flows") or cc.get("extracted_files") or cc.get("details"):
        _h(2, "🕵️ Covert Channel Analysis")

        if cc.get("suspicious_flows"):
            _h(3, "Suspicious Flows")
            for sf in cc["suspicious_flows"]:
                lines.append(
                    f"- **{sf['dst']}**: {sf['packets']} packets, "
                    f"{sf['unique_sources']} unique src IPs ({sf['ratio']:.0%})"
                )
            lines.append("")

        if cc.get("details"):
            _h(3, "Extraction Results")
            for d in cc["details"]:
                lines.append(
                    f"- **{d.get('technique', '?')}** on flow `{d.get('flow', '?')}` → "
                    f"{d.get('magic', 'unknown')} ({d.get('reconstructed_size', '?')} bytes)"
                )
                if d.get("saved_to"):
                    lines.append(f"  - Saved to: `{d['saved_to']}`")
                if d.get("hex_preview"):
                    lines.append(f"  - Hex: `{d['hex_preview']}`")
            lines.append("")

        if cc.get("extracted_files"):
            _h(3, "Extracted Files")
            for ef in cc["extracted_files"]:
                lines.append(
                    f"- `{ef.get('path', '?')}` — {ef.get('type', 'unknown')} "
                    f"({ef.get('size', '?')} bytes)"
                )
                if ef.get("file_output"):
                    lines.append(f"  - `file`: {ef['file_output']}")
                if ef.get("extracted_contents"):
                    lines.append(f"  - Archive contents: {len(ef['extracted_contents'])} files")
                if ef.get("reconstructed_message"):
                    lines.append(f"  - Reconstructed message (first 500 chars):")
                    lines.append(f"  ```")
                    lines.append(f"  {ef['reconstructed_message'][:500]}")
                    lines.append(f"  ```")
                for s in ef.get("strings_of_interest", [])[:10]:
                    lines.append(f"  - `{s[:120]}`")
            lines.append("")

    # --- DNS ---
    if dns.get("queries"):
        _h(2, "📡 DNS Analysis")
        _h(3, "Unique Queries")
        unique = list({q["name"]: q for q in dns["queries"]}.values())
        for q in unique[:80]:
            lines.append(f"- `{q['name']}`")
        lines.append("")

    if dns.get("suspicious"):
        _h(3, "Suspicious DNS")
        for s in dns["suspicious"]:
            lines.append(f"- **{s['finding_type']}**: `{s['value'][:100]}` — {s['details']}")
        lines.append("")

    if dns.get("txt_records"):
        _h(3, "TXT Records")
        for txt in dns["txt_records"]:
            lines.append(f"- `{txt[:250]}`")
        lines.append("")

    # --- entropy ---
    if findings.get("high_entropy"):
        _h(2, "🔥 High Entropy Data")
        for item in findings["high_entropy"]:
            lines.append(
                f"- **{item['source']}** — entropy {item['entropy']:.2f} — "
                f"`{item['preview'][:100]}`"
            )
        lines.append("")

    # --- encoded data ---
    if findings.get("encoded_data"):
        _h(2, "🔐 Encoded Data")
        for enc in findings["encoded_data"][:60]:
            lines.append(f"- **{enc.get('encoding', '?')}**: `{enc['decoded'][:150]}`")
            if enc.get("source"):
                lines.append(f"  - Source: {enc['source']}")
        lines.append("")

    # --- carved files ---
    if findings.get("carved_files"):
        _h(2, "📁 Carved Files")
        for cf in findings["carved_files"]:
            lines.append(f"- `{cf['path']}` — {cf.get('type', 'unknown')} ({cf['size']} bytes)")
            for s in cf.get("strings_of_interest", [])[:5]:
                lines.append(f"  - `{s[:120]}`")
        lines.append("")

    # --- stream findings ---
    if findings.get("stream_findings"):
        _h(2, "🔄 Stream Findings")
        for sf in findings["stream_findings"][:80]:
            lines.append(
                f"- Stream {sf['stream_id']}: **{sf['finding_type']}** — "
                f"`{sf['value'][:120]}`"
            )
        lines.append("")

    # --- IOCs ---
    if findings.get("iocs"):
        _h(2, "🎯 Indicators of Compromise")
        for ioc in findings["iocs"]:
            lines.append(f"- **{ioc['type']}**: `{ioc['value']}`")
        lines.append("")

    # --- protocol stats ---
    if findings.get("protocol_stats"):
        _h(2, "📊 Protocol Statistics")
        for proto, count in sorted(
            findings["protocol_stats"].items(), key=lambda x: -x[1]
        ):
            lines.append(f"- {proto}: {count}")
        lines.append("")

    report_text = "\n".join(lines)
    output_path.write_text(report_text)
    logger.info("Report written to %s (%d bytes)", output_path, len(report_text))


# ======================================================================
# Entry point
# ======================================================================
def main() -> None:
    args = parse_args()
    setup_logging(args.verbose)
    print(BANNER)

    pcap_path: Path = args.file
    if not pcap_path.exists():
        logger.error("PCAP file not found: %s", pcap_path)
        sys.exit(1)

    output_path: Path = args.output
    ensure_dir(output_path.parent)

    logger.info("pcapX %s — analysing %s", __version__, pcap_path.name)
    t0 = time.time()

    # Tool availability
    has_tshark = check_tool("tshark")
    has_binwalk = check_tool("binwalk")
    logger.info("Tools — tshark: %s | binwalk: %s", has_tshark, has_binwalk)

    if not has_tshark:
        logger.warning(
            "tshark is not installed. Install wireshark-cli / tshark for best results."
        )

    # Run
    findings = run_analysis(args)

    # Report
    generate_report(findings, output_path)

    elapsed = time.time() - t0

    # Terminal summary
    print(f"\n{'=' * 60}")
    print(f"  pcapX Analysis Complete")
    print(f"{'=' * 60}")
    print(f"  Report : {output_path}")
    print(f"  Time   : {elapsed:.1f}s")
    print(f"  Flags  : {len(findings['flags'])}")
    print(f"  Creds  : {len(findings['credentials'])}")
    print(f"{'=' * 60}")

    if findings["flags"]:
        print("\n🚩 Flag Candidates:")
        for flag in findings["flags"]:
            print(f"   → {flag}")

    if findings["credentials"]:
        print("\n🔑 Credentials:")
        for c in findings["credentials"][:15]:
            print(f"   → [{c['protocol']}] {c['finding_type']}: {c['value'][:80]}")

    print()


if __name__ == "__main__":
    main()

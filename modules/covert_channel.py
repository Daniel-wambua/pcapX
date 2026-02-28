"""Covert channel detection — finds data hidden in TCP/IP header fields.

Detects steganographic exfiltration where information is encoded inside
protocol metadata (source IPs, TCP sequence / acknowledgement numbers,
IP identification fields, etc.) rather than in application-layer payloads.

Techniques currently detected
-----------------------------
1. **Metadata XOR** — ``SRC_IP ⊕ TCP_SEQ || SRC_IP ⊕ TCP_ACK`` per packet,
   concatenated across a flow, yields a hidden byte stream.
2. **IP-ID sequencing** — sequential data encoded in the 16-bit IP ID field.
3. **Spoofed-source indicator** — an abnormally high ratio of unique source
   IPs targeting the same destination is a strong exfil signal.
"""

from __future__ import annotations

import logging
import struct
from collections import defaultdict
from pathlib import Path
from typing import Any

from .packet_parser import PacketParser
from .utils import (
    detect_flags,
    ensure_dir,
    identify_magic,
    run_subprocess,
    shannon_entropy,
)

logger = logging.getLogger("pcapX.covert")


class CovertChannelDetector:
    """Detect and extract covert channels hidden in TCP/IP header fields."""

    def __init__(self, parser: PacketParser, output_dir: Path) -> None:
        self.parser = parser
        self.output_dir = ensure_dir(output_dir)

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------
    def detect(self) -> dict[str, Any]:
        """Run all covert-channel heuristics and return findings."""
        results: dict[str, Any] = {
            "suspicious_flows": [],
            "extracted_files": [],
            "flags": [],
            "details": [],
        }

        all_pkts = self.parser.get_all_packets()
        if not all_pkts:
            return results

        # Group TCP packets by (dst_ip, dst_port)
        flows: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
        for pkt in all_pkts:
            if pkt["protocol"] != "TCP":
                continue
            key = (pkt["dst_ip"], pkt["dst_port"])
            flows[key] = flows.get(key, [])
            flows[key].append(pkt)

        for flow_key, pkts in flows.items():
            if len(pkts) < 10:
                continue

            dst_ip, dst_port = flow_key
            unique_srcs = {p["src_ip"] for p in pkts}
            ratio = len(unique_srcs) / len(pkts)

            # Heuristic: if >30% of packets have unique source IPs → suspicious
            if ratio > 0.30 and len(unique_srcs) > 10:
                flow_label = f"{dst_ip}:{dst_port}"
                logger.info(
                    "Suspicious flow → %s: %d packets, %d unique src IPs (%.0f%%)",
                    flow_label, len(pkts), len(unique_srcs), ratio * 100,
                )
                results["suspicious_flows"].append({
                    "dst": flow_label,
                    "packets": len(pkts),
                    "unique_sources": len(unique_srcs),
                    "ratio": round(ratio, 2),
                })

                # Try metadata XOR extraction
                extracted = self._try_metadata_xor(pkts, flow_label)
                if extracted:
                    results["extracted_files"].extend(extracted["files"])
                    results["flags"].extend(extracted["flags"])
                    results["details"].extend(extracted["details"])

                # Try IP-ID extraction
                ipid_result = self._try_ipid_extraction(pkts, flow_label)
                if ipid_result:
                    results["details"].extend(ipid_result["details"])
                    results["flags"].extend(ipid_result["flags"])

        if results["extracted_files"] or results["flags"]:
            logger.info(
                "Covert channel: %d files extracted, %d flags found",
                len(results["extracted_files"]),
                len(results["flags"]),
            )
        else:
            logger.info("Covert channel: no hidden data recovered")

        return results

    # ------------------------------------------------------------------
    # Technique 1: SRC_IP ⊕ SEQ || SRC_IP ⊕ ACK
    # ------------------------------------------------------------------
    def _try_metadata_xor(
        self, pkts: list[dict[str, Any]], flow_label: str,
    ) -> dict[str, Any] | None:
        """XOR src_ip with seq/ack, concatenate, check for file magic."""
        results: dict[str, Any] = {"files": [], "flags": [], "details": []}

        # Sort by IP ID (exfil ordering), then by timestamp as fallback
        sorted_pkts = sorted(pkts, key=lambda p: (p.get("ip_id", 0), p["timestamp"]))

        chunks: list[bytes] = []
        for pkt in sorted_pkts:
            src_bytes = pkt.get("src_ip_bytes", b"")
            if len(src_bytes) != 4:
                continue
            seq = pkt["tcp_seq"]
            ack = pkt["tcp_ack"]

            seq_bytes = struct.pack("!I", seq)
            ack_bytes = struct.pack("!I", ack)

            chunk = _xor4(src_bytes, seq_bytes) + _xor4(src_bytes, ack_bytes)
            chunks.append(chunk)

        if not chunks:
            return None

        reconstructed = b"".join(chunks)
        if len(reconstructed) < 16:
            return None

        magic_label = identify_magic(reconstructed)
        entropy = shannon_entropy(reconstructed[:4096])

        results["details"].append({
            "technique": "metadata_xor",
            "flow": flow_label,
            "reconstructed_size": len(reconstructed),
            "magic": magic_label or "unknown",
            "entropy": round(entropy, 2),
            "hex_preview": reconstructed[:32].hex(),
        })

        if magic_label:
            logger.info(
                "Covert channel XOR → %s (%d bytes, %s)",
                flow_label, len(reconstructed), magic_label,
            )
            # Save the reconstructed binary
            safe_label = flow_label.replace(":", "_").replace("/", "_")
            out_path = self.output_dir / f"covert_{safe_label}.bin"
            out_path.write_bytes(reconstructed)
            results["details"][-1]["saved_to"] = str(out_path)

            file_info = self._inspect_extracted(out_path, magic_label)
            results["files"].append(file_info)
            results["flags"].extend(file_info.get("flags", []))
        elif entropy > 6.5:
            # High entropy but no magic — still save for manual inspection
            safe_label = flow_label.replace(":", "_").replace("/", "_")
            out_path = self.output_dir / f"covert_{safe_label}_raw.bin"
            out_path.write_bytes(reconstructed)
            results["details"][-1]["saved_to"] = str(out_path)
            logger.info(
                "Covert channel XOR → %s: high entropy (%.1f) but no magic, "
                "saved %d bytes to %s",
                flow_label, entropy, len(reconstructed), out_path.name,
            )

        # Flag scan on decoded text attempt
        text = reconstructed.decode("utf-8", errors="replace")
        for flag in detect_flags(text):
            if flag not in results["flags"]:
                results["flags"].append(flag)

        return results if (results["files"] or results["flags"] or results["details"]) else None

    # ------------------------------------------------------------------
    # Technique 2: IP Identification field as data carrier
    # ------------------------------------------------------------------
    def _try_ipid_extraction(
        self, pkts: list[dict[str, Any]], flow_label: str,
    ) -> dict[str, Any] | None:
        """Extract raw bytes from IP ID fields (2 bytes per packet)."""
        results: dict[str, Any] = {"details": [], "flags": []}
        sorted_pkts = sorted(pkts, key=lambda p: p["timestamp"])

        raw = b"".join(
            struct.pack("!H", pkt.get("ip_id", 0) & 0xFFFF) for pkt in sorted_pkts
        )
        if len(raw) < 16:
            return None

        magic_label = identify_magic(raw)
        if magic_label:
            safe_label = flow_label.replace(":", "_").replace("/", "_")
            out_path = self.output_dir / f"covert_ipid_{safe_label}.bin"
            out_path.write_bytes(raw)
            results["details"].append({
                "technique": "ip_id",
                "flow": flow_label,
                "magic": magic_label,
                "saved_to": str(out_path),
            })

        text = raw.decode("utf-8", errors="replace")
        for flag in detect_flags(text):
            if flag not in results["flags"]:
                results["flags"].append(flag)

        return results if (results["details"] or results["flags"]) else None

    # ------------------------------------------------------------------
    # Inspect extracted file (run `file`, try binwalk/7z, search for flags)
    # ------------------------------------------------------------------
    def _inspect_extracted(
        self, filepath: Path, magic_label: str,
    ) -> dict[str, Any]:
        """Inspect an extracted binary file for further artefacts."""
        info: dict[str, Any] = {
            "path": str(filepath),
            "size": filepath.stat().st_size,
            "type": magic_label,
            "flags": [],
            "strings_of_interest": [],
        }

        # `file` command
        stdout, _, rc = run_subprocess(
            ["file", "--brief", str(filepath)], timeout=10,
        )
        if rc == 0:
            info["file_output"] = stdout.strip()[:200]

        # `strings` for quick flag search
        stdout, _, rc = run_subprocess(
            ["strings", "-n", "6", str(filepath)], timeout=30,
        )
        if rc == 0:
            for line in stdout.splitlines():
                line = line.strip()
                flags = detect_flags(line)
                info["flags"].extend(flags)
                interesting = {
                    "flag", "ctf", "password", "secret", "key", "target",
                }
                if any(w in line.lower() for w in interesting):
                    info["strings_of_interest"].append(line[:250])

        # If it's a 7z archive, try extracting with 7z command
        if "7z" in magic_label.lower():
            self._try_7z_extract(filepath, info)

        # If it's a ZIP, try unzip
        elif "zip" in magic_label.lower():
            self._try_unzip(filepath, info)

        return info

    def _try_7z_extract(self, filepath: Path, info: dict[str, Any]) -> None:
        """Try to extract a 7z archive and inspect contents."""
        extract_dir = self.output_dir / f"{filepath.stem}_extracted"
        extract_dir.mkdir(parents=True, exist_ok=True)

        stdout, stderr, rc = run_subprocess(
            ["7z", "x", f"-o{extract_dir}", "-y", str(filepath)],
            timeout=60,
        )
        if rc != 0:
            logger.warning("7z extraction failed (rc=%d): %s", rc, stderr[:200])
            info["extraction_error"] = stderr[:200]
            return

        extracted_files: list[str] = []
        for child in extract_dir.rglob("*"):
            if child.is_file():
                extracted_files.append(str(child.relative_to(extract_dir)))
                # `strings` on each extracted file
                s_out, _, s_rc = run_subprocess(
                    ["strings", "-n", "6", str(child)], timeout=15,
                )
                if s_rc == 0:
                    for line in s_out.splitlines():
                        for flag in detect_flags(line.strip()):
                            if flag not in info["flags"]:
                                info["flags"].append(flag)

        info["extracted_contents"] = extracted_files[:200]
        logger.info(
            "7z extracted %d files from %s",
            len(extracted_files), filepath.name,
        )

        # If there are ELF binaries inside, try running them (CTF pattern)
        self._try_run_elfs(extract_dir, info)

    def _try_unzip(self, filepath: Path, info: dict[str, Any]) -> None:
        """Try to extract a ZIP archive and inspect contents."""
        extract_dir = self.output_dir / f"{filepath.stem}_extracted"
        extract_dir.mkdir(parents=True, exist_ok=True)

        stdout, stderr, rc = run_subprocess(
            ["unzip", "-o", str(filepath), "-d", str(extract_dir)],
            timeout=60,
        )
        if rc != 0:
            logger.warning("unzip failed (rc=%d): %s", rc, stderr[:200])
            return

        for child in extract_dir.rglob("*"):
            if child.is_file():
                s_out, _, s_rc = run_subprocess(
                    ["strings", "-n", "6", str(child)], timeout=15,
                )
                if s_rc == 0:
                    for line in s_out.splitlines():
                        for flag in detect_flags(line.strip()):
                            if flag not in info["flags"]:
                                info["flags"].append(flag)

    def _try_run_elfs(self, extract_dir: Path, info: dict[str, Any]) -> None:
        """If extracted files are ELFs with Target_N embedded, run in order.

        The Target_N identifier can appear *anywhere* inside the binary,
        typically in a PDB/build path like ``C:\\Builds\\Secret\\Target_31\\link.pdb``.
        We use ``re.search`` so it is found regardless of position.
        """
        import re

        target_map: dict[int, Path] = {}

        for child in extract_dir.rglob("*"):
            if not child.is_file():
                continue
            # Check if it's an ELF
            try:
                header = child.read_bytes()[:4]
            except OSError:
                continue
            if header != b"\x7fELF":
                continue

            # Look for Target_N pattern anywhere in strings output
            stdout, _, rc = run_subprocess(
                ["strings", "-n", "6", str(child)], timeout=10,
            )
            if rc != 0:
                continue

            for line in stdout.splitlines():
                m = re.search(r"Target_(\d+)", line)
                if m:
                    target_map[int(m.group(1))] = child
                    break

        if len(target_map) < 5:
            return

        logger.info(
            "Found %d Target_N ELFs — executing in order …",
            len(target_map),
        )

        # Make them all executable first
        for elf_path in target_map.values():
            run_subprocess(["chmod", "+x", str(elf_path)], timeout=5)

        # Run in numeric order and collect output
        output_parts: list[str] = []
        for i in sorted(target_map.keys()):
            elf_path = target_map[i]
            stdout, _, rc = run_subprocess([str(elf_path)], timeout=5)
            if rc == 0:
                output_parts.append(stdout)

        if output_parts:
            message = "".join(output_parts)
            info["reconstructed_message"] = message[:2000]

            # Flag search on reconstructed message
            for flag in detect_flags(message):
                if flag not in info["flags"]:
                    info["flags"].append(flag)

            # Save
            msg_path = self.output_dir / "reconstructed_message.txt"
            msg_path.write_text(message, encoding="utf-8")
            logger.info(
                "Reconstructed message from %d ELFs (%d chars) → %s",
                len(output_parts), len(message), msg_path.name,
            )


# ---------------------------------------------------------------------------
# Module-level helpers
# ---------------------------------------------------------------------------
def _xor4(a: bytes, b: bytes) -> bytes:
    """XOR two 4-byte values."""
    return bytes(x ^ y for x, y in zip(a, b))

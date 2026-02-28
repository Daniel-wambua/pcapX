"""Low-level packet parsing via **dpkt**.

Reads the PCAP directly with dpkt, handles both pcap and pcapng
formats, and caches parsed payloads so multiple consumers can
iterate without re-reading the file.
"""

from __future__ import annotations

import logging
import socket
from collections import Counter
from pathlib import Path
from typing import Any, Iterator

logger = logging.getLogger("pcapX.parser")

# Lazy import – if dpkt is missing the class degrades gracefully.
_dpkt = None

_PROTO_PORT_MAP: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 465: "SMTPS", 587: "SMTP", 993: "IMAPS",
    995: "POP3S", 8080: "HTTP", 8000: "HTTP", 8443: "HTTPS",
}


def _ensure_dpkt() -> bool:
    global _dpkt
    if _dpkt is not None:
        return True
    try:
        import dpkt as _mod
        _dpkt = _mod
        return True
    except ImportError:
        return False


class PacketParser:
    """Parse raw packets from a PCAP file using *dpkt*."""

    def __init__(self, pcap_path: Path) -> None:
        self.pcap_path = pcap_path
        self._available = _ensure_dpkt()
        self._cached_all: list[dict[str, Any]] | None = None
        self._cached_payloads: list[dict[str, Any]] | None = None
        if not self._available:
            logger.warning("dpkt not installed – raw packet parsing disabled")

    # ------------------------------------------------------------------
    # Core iterator
    # ------------------------------------------------------------------
    def iter_packets(self) -> Iterator[dict[str, Any]]:
        """Yield one dict per IP packet containing metadata + payload."""
        if not self._available:
            return
        dpkt = _dpkt  # type: ignore[assignment]
        try:
            with open(self.pcap_path, "rb") as fh:
                reader = self._open_reader(fh, dpkt)
                if reader is None:
                    return
                dl = getattr(reader, "datalink", lambda: 1)()
                for ts, buf in reader:
                    pkt = self._parse_frame(ts, buf, dl, dpkt)
                    if pkt is not None:
                        yield pkt
        except Exception as exc:
            logger.error("Error iterating pcap: %s", exc)

    # ------------------------------------------------------------------
    # Cached accessors
    # ------------------------------------------------------------------
    def get_all_packets(self) -> list[dict[str, Any]]:
        """Return all parsed packets (cached), including empty-payload ones."""
        if self._cached_all is not None:
            return self._cached_all
        self._cached_all = list(self.iter_packets())
        self._cached_payloads = [p for p in self._cached_all if p["payload"]]
        return self._cached_all

    def get_raw_payloads(self) -> list[dict[str, Any]]:
        """Return all packets that carry a non-empty payload (cached)."""
        if self._cached_payloads is not None:
            return self._cached_payloads
        self.get_all_packets()  # populates both caches
        return self._cached_payloads  # type: ignore[return-value]

    def get_protocol_stats(self) -> dict[str, int]:
        """Return {protocol_label: packet_count}."""
        protos: Counter[str] = Counter()
        for pkt in self.iter_packets():
            label = pkt["protocol"]
            for port in (pkt["dst_port"], pkt["src_port"]):
                if port in _PROTO_PORT_MAP:
                    label = _PROTO_PORT_MAP[port]
                    break
            protos[label] += 1
        return dict(protos)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _open_reader(fh: Any, dpkt: Any) -> Any:
        """Try pcap then pcapng readers."""
        try:
            return dpkt.pcap.Reader(fh)
        except (ValueError, dpkt.dpkt.NeedData, Exception):
            fh.seek(0)
        try:
            return dpkt.pcapng.Reader(fh)
        except Exception as exc:
            logger.error("dpkt cannot open pcap: %s", exc)
            return None

    @staticmethod
    def _parse_frame(
        ts: float, buf: bytes, datalink: int, dpkt: Any,
    ) -> dict[str, Any] | None:
        """Parse a single captured frame into a normalised dict."""
        ip = None
        DLT_EN10MB = 1
        DLT_RAW = 101
        DLT_LINUX_SLL = 113
        DLT_IPV4 = 228

        try:
            if datalink == DLT_EN10MB:
                eth = dpkt.ethernet.Ethernet(buf)
                if isinstance(eth.data, dpkt.ip.IP):
                    ip = eth.data
            elif datalink in (DLT_RAW, DLT_IPV4):
                ip = dpkt.ip.IP(buf)
            elif datalink == DLT_LINUX_SLL:
                sll = dpkt.sll.SLL(buf)
                if isinstance(sll.data, dpkt.ip.IP):
                    ip = sll.data
            else:
                # Fallback: try Ethernet, then raw IP
                try:
                    eth = dpkt.ethernet.Ethernet(buf)
                    if isinstance(eth.data, dpkt.ip.IP):
                        ip = eth.data
                except Exception:
                    pass
                if ip is None:
                    try:
                        ip = dpkt.ip.IP(buf)
                    except Exception:
                        return None
        except (dpkt.dpkt.UnpackError, dpkt.dpkt.NeedData):
            return None
        except Exception:
            return None

        if ip is None:
            return None

        try:
            src_ip = socket.inet_ntoa(ip.src)
            dst_ip = socket.inet_ntoa(ip.dst)
        except Exception:
            return None

        pkt: dict[str, Any] = {
            "timestamp": ts,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "ip_proto": ip.p,
            "ip_id": getattr(ip, 'id', 0),
            "src_port": 0,
            "dst_port": 0,
            "protocol": "IP",
            "payload": b"",
            "tcp_flags": 0,
            "tcp_seq": 0,
            "tcp_ack": 0,
            "src_ip_bytes": ip.src,
        }

        if isinstance(ip.data, dpkt.tcp.TCP):
            tcp = ip.data
            pkt["src_port"] = tcp.sport
            pkt["dst_port"] = tcp.dport
            pkt["payload"] = bytes(tcp.data)
            pkt["protocol"] = "TCP"
            pkt["tcp_flags"] = tcp.flags
            pkt["tcp_seq"] = tcp.seq
            pkt["tcp_ack"] = tcp.ack
        elif isinstance(ip.data, dpkt.udp.UDP):
            udp = ip.data
            pkt["src_port"] = udp.sport
            pkt["dst_port"] = udp.dport
            pkt["payload"] = bytes(udp.data)
            pkt["protocol"] = "UDP"
        elif isinstance(ip.data, dpkt.icmp.ICMP):
            pkt["protocol"] = "ICMP"
            pkt["payload"] = bytes(ip.data)
        else:
            return None

        return pkt

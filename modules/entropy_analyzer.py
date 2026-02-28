"""Shannon entropy analysis for anomaly detection."""

from __future__ import annotations

import logging
from typing import Any

from .utils import shannon_entropy

logger = logging.getLogger("pcapX.entropy")


class EntropyAnalyzer:
    """Apply Shannon entropy scoring to streams, labels, and blobs."""

    def __init__(self, threshold: float = 7.5) -> None:
        self.threshold = threshold

    # ------------------------------------------------------------------
    # TCP streams
    # ------------------------------------------------------------------
    def analyze_streams(
        self, streams: dict[int | str, str],
    ) -> list[dict[str, Any]]:
        """Return high-entropy stream descriptors."""
        results: list[dict[str, Any]] = []
        for sid, content in streams.items():
            if len(content) < 32:
                continue
            ent = shannon_entropy(content)
            if ent >= self.threshold:
                results.append({
                    "source": f"TCP stream {sid}",
                    "entropy": round(ent, 3),
                    "size": len(content),
                    "preview": content[:120].replace("\n", "\\n"),
                })
        return results

    # ------------------------------------------------------------------
    # String labels (DNS, etc.)
    # ------------------------------------------------------------------
    def analyze_labels(
        self, labels: list[str],
    ) -> list[dict[str, Any]]:
        """Return labels whose entropy exceeds *threshold*."""
        results: list[dict[str, Any]] = []
        seen: set[str] = set()
        for label in labels:
            if label in seen or len(label) < 8:
                continue
            seen.add(label)
            ent = shannon_entropy(label)
            if ent >= self.threshold:
                results.append({
                    "source": f"DNS: {label[:80]}",
                    "entropy": round(ent, 3),
                    "size": len(label),
                    "preview": label[:120],
                })
        return results

    # ------------------------------------------------------------------
    # Raw binary blobs
    # ------------------------------------------------------------------
    def analyze_blobs(
        self, blobs: list[tuple[str, bytes]],
    ) -> list[dict[str, Any]]:
        """Analyse named blobs ``(name, data)``."""
        results: list[dict[str, Any]] = []
        for name, data in blobs:
            if len(data) < 32:
                continue
            ent = shannon_entropy(data)
            if ent >= self.threshold:
                results.append({
                    "source": name,
                    "entropy": round(ent, 3),
                    "size": len(data),
                    "preview": repr(data[:60]),
                })
        return results

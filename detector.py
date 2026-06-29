"""
detector.py
-----------
Stateful detection engine for NetGuard.

Each detector consumes lightweight packet summaries (dicts) and emits Alert
objects. Keeping detection independent of Scapy makes the logic unit-testable
without needing live packet capture or root privileges.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional, Set, Tuple


@dataclass
class Alert:
    """A single security alert raised by a detector."""
    severity: str          # "info" | "low" | "medium" | "high"
    category: str          # e.g. "port_scan", "arp_spoof"
    source: str            # offending IP / MAC
    message: str
    timestamp: float = field(default_factory=time.time)

    def __str__(self) -> str:
        ts = time.strftime("%H:%M:%S", time.localtime(self.timestamp))
        return f"[{ts}] [{self.severity.upper():6}] {self.category}: {self.message}"


class PortScanDetector:
    """
    Flags hosts that contact many distinct destination ports in a short window.

    A classic horizontal/vertical scan signature: a single source IP touching
    more than `port_threshold` unique ports on destinations within
    `window_seconds`.
    """

    def __init__(self, port_threshold: int = 15, window_seconds: float = 10.0):
        self.port_threshold = port_threshold
        self.window_seconds = window_seconds
        # src_ip -> deque[(timestamp, dst_ip, dst_port)]
        self._activity: Dict[str, Deque[Tuple[float, str, int]]] = defaultdict(deque)
        self._already_alerted: Set[str] = set()

    def inspect(self, pkt: dict) -> Optional[Alert]:
        if pkt.get("proto") not in ("TCP", "UDP"):
            return None
        src = pkt.get("src_ip")
        dport = pkt.get("dst_port")
        dst = pkt.get("dst_ip")
        if src is None or dport is None:
            return None

        now = pkt.get("ts", time.time())
        window = self._activity[src]
        window.append((now, dst, dport))

        # Evict entries outside the sliding window.
        cutoff = now - self.window_seconds
        while window and window[0][0] < cutoff:
            window.popleft()

        unique_ports = {p for _, _, p in window}
        if len(unique_ports) >= self.port_threshold and src not in self._already_alerted:
            self._already_alerted.add(src)
            return Alert(
                severity="high",
                category="port_scan",
                source=src,
                message=(
                    f"{src} probed {len(unique_ports)} distinct ports "
                    f"in {self.window_seconds:.0f}s (possible port scan)"
                ),
            )
        return None


class ArpSpoofDetector:
    """
    Detects ARP cache poisoning by tracking IP -> MAC bindings.

    If an IP that was previously bound to one MAC suddenly resolves to a
    different MAC, that is a strong indicator of a man-in-the-middle attempt.
    """

    def __init__(self) -> None:
        self._ip_to_mac: Dict[str, str] = {}

    def inspect(self, pkt: dict) -> Optional[Alert]:
        if pkt.get("proto") != "ARP" or pkt.get("arp_op") != "reply":
            return None
        ip = pkt.get("arp_src_ip")
        mac = pkt.get("arp_src_mac")
        if ip is None or mac is None:
            return None

        known = self._ip_to_mac.get(ip)
        if known is None:
            self._ip_to_mac[ip] = mac
            return None
        if known != mac:
            old = known
            self._ip_to_mac[ip] = mac
            return Alert(
                severity="high",
                category="arp_spoof",
                source=mac,
                message=(
                    f"IP {ip} changed MAC {old} -> {mac} "
                    f"(possible ARP spoofing / MITM)"
                ),
            )
        return None


class SynFloodDetector:
    """
    Flags a destination receiving an abnormal rate of TCP SYN packets,
    a hallmark of a SYN-flood denial-of-service attempt.
    """

    def __init__(self, syn_threshold: int = 100, window_seconds: float = 5.0):
        self.syn_threshold = syn_threshold
        self.window_seconds = window_seconds
        self._syns: Dict[str, Deque[float]] = defaultdict(deque)
        self._already_alerted: Set[str] = set()

    def inspect(self, pkt: dict) -> Optional[Alert]:
        if pkt.get("proto") != "TCP":
            return None
        flags = pkt.get("tcp_flags", "")
        # SYN set but ACK not set => connection initiation.
        if "S" not in flags or "A" in flags:
            return None
        dst = pkt.get("dst_ip")
        if dst is None:
            return None

        now = pkt.get("ts", time.time())
        window = self._syns[dst]
        window.append(now)
        cutoff = now - self.window_seconds
        while window and window[0] < cutoff:
            window.popleft()

        if len(window) >= self.syn_threshold and dst not in self._already_alerted:
            self._already_alerted.add(dst)
            return Alert(
                severity="medium",
                category="syn_flood",
                source=dst,
                message=(
                    f"{len(window)} SYN packets to {dst} in "
                    f"{self.window_seconds:.0f}s (possible SYN flood)"
                ),
            )
        return None


class DetectionEngine:
    """Aggregates all detectors and fans packets out to each."""

    def __init__(self) -> None:
        self.detectors = [
            PortScanDetector(),
            ArpSpoofDetector(),
            SynFloodDetector(),
        ]
        self.alerts: List[Alert] = []

    def process(self, pkt: dict) -> List[Alert]:
        raised: List[Alert] = []
        for det in self.detectors:
            alert = det.inspect(pkt)
            if alert is not None:
                raised.append(alert)
                self.alerts.append(alert)
        return raised

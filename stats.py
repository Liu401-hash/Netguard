"""
stats.py
--------
Rolling traffic statistics: protocol mix, top talkers, and packet counts.
"""

from __future__ import annotations

from collections import Counter
from typing import List, Tuple


class TrafficStats:
    def __init__(self) -> None:
        self.total_packets = 0
        self.protocols: Counter = Counter()
        self.talkers: Counter = Counter()      # by source IP
        self.dst_ports: Counter = Counter()

    def update(self, pkt: dict) -> None:
        self.total_packets += 1
        self.protocols[pkt.get("proto", "OTHER")] += 1
        if pkt.get("src_ip"):
            self.talkers[pkt["src_ip"]] += 1
        if pkt.get("dst_port") is not None:
            self.dst_ports[pkt["dst_port"]] += 1

    def top_talkers(self, n: int = 5) -> List[Tuple[str, int]]:
        return self.talkers.most_common(n)

    def top_ports(self, n: int = 5) -> List[Tuple[int, int]]:
        return self.dst_ports.most_common(n)

    def summary(self) -> str:
        lines = [
            "=" * 48,
            f"Total packets : {self.total_packets}",
            f"Protocol mix  : {dict(self.protocols)}",
            "Top talkers   :",
        ]
        for ip, c in self.top_talkers():
            lines.append(f"    {ip:<18} {c} pkts")
        lines.append("Top dst ports :")
        for port, c in self.top_ports():
            lines.append(f"    {port:<18} {c} pkts")
        lines.append("=" * 48)
        return "\n".join(lines)

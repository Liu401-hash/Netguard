"""
capture.py
----------
Scapy-based live capture that normalizes packets into the plain-dict format
the detection engine expects. This isolates Scapy so the rest of the codebase
stays framework-independent and testable.
"""

from __future__ import annotations

import time
from typing import Callable, Optional

try:
    from scapy.all import sniff, ARP, IP, TCP, UDP, Ether
except ImportError:  # pragma: no cover
    sniff = None  # allows importing the module without scapy for tests


def packet_to_dict(packet) -> Optional[dict]:
    """Convert a Scapy packet into a normalized summary dict, or None."""
    summary = {"ts": time.time()}

    if packet.haslayer(ARP):
        arp = packet[ARP]
        summary.update({
            "proto": "ARP",
            "arp_op": "reply" if arp.op == 2 else "request",
            "arp_src_ip": arp.psrc,
            "arp_src_mac": arp.hwsrc,
        })
        return summary

    if packet.haslayer(IP):
        ip = packet[IP]
        summary["src_ip"] = ip.src
        summary["dst_ip"] = ip.dst
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            summary.update({
                "proto": "TCP",
                "src_port": int(tcp.sport),
                "dst_port": int(tcp.dport),
                "tcp_flags": str(tcp.flags),
            })
            return summary
        if packet.haslayer(UDP):
            udp = packet[UDP]
            summary.update({
                "proto": "UDP",
                "src_port": int(udp.sport),
                "dst_port": int(udp.dport),
            })
            return summary
        summary["proto"] = "IP"
        return summary

    return None


def start_capture(
    on_packet: Callable[[dict], None],
    iface: Optional[str] = None,
    bpf_filter: str = "",
    count: int = 0,
) -> None:
    """
    Begin live capture. Requires root/admin privileges.

    on_packet : callback invoked with each normalized packet dict
    iface     : interface name (None = scapy default)
    bpf_filter: optional BPF filter string, e.g. "tcp or arp"
    count     : number of packets to capture (0 = run until interrupted)
    """
    if sniff is None:
        raise RuntimeError("scapy is not installed; run: pip install scapy")

    def _handle(packet):
        summary = packet_to_dict(packet)
        if summary is not None:
            on_packet(summary)

    sniff(iface=iface, filter=bpf_filter or None, prn=_handle,
          store=False, count=count)

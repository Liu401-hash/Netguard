"""
main.py
-------
NetGuard command-line entry point.

Examples
--------
    sudo python -m netguard.main --iface eth0
    sudo python -m netguard.main --iface eth0 --filter "tcp or arp"
    python -m netguard.main --demo        # offline demo, no root needed
"""

from __future__ import annotations

import argparse
import sys
import time

from netguard.detector import DetectionEngine
from netguard.stats import TrafficStats


def run_live(iface: str, bpf_filter: str, summary_every: float) -> None:
    from netguard.capture import start_capture

    engine = DetectionEngine()
    stats = TrafficStats()
    last_summary = [time.time()]

    print(f"[*] NetGuard listening on {iface or 'default'} "
          f"(filter: {bpf_filter or 'none'}). Ctrl-C to stop.\n")

    def on_packet(pkt: dict) -> None:
        stats.update(pkt)
        for alert in engine.process(pkt):
            print(alert)
        if time.time() - last_summary[0] >= summary_every:
            print("\n" + stats.summary() + "\n")
            last_summary[0] = time.time()

    try:
        start_capture(on_packet, iface=iface or None, bpf_filter=bpf_filter)
    except KeyboardInterrupt:
        pass
    except PermissionError:
        print("[!] Live capture needs root. Try: sudo python -m netguard.main ...")
        sys.exit(1)

    print("\n[*] Final report:")
    print(stats.summary())
    print(f"[*] Total alerts raised: {len(engine.alerts)}")


def run_demo() -> None:
    """Replay synthetic traffic so the tool can be shown without root."""
    engine = DetectionEngine()
    stats = TrafficStats()
    print("[*] NetGuard DEMO mode - replaying synthetic attack traffic\n")

    # Simulate a port scan.
    for port in range(20, 45):
        pkt = {"proto": "TCP", "src_ip": "10.0.0.66", "dst_ip": "10.0.0.1",
               "dst_port": port, "tcp_flags": "S", "ts": time.time()}
        stats.update(pkt)
        for a in engine.process(pkt):
            print(a)

    # Simulate ARP spoofing.
    for mac in ("aa:bb:cc:00:00:01", "de:ad:be:ef:00:99"):
        pkt = {"proto": "ARP", "arp_op": "reply",
               "arp_src_ip": "192.168.1.1", "arp_src_mac": mac, "ts": time.time()}
        stats.update(pkt)
        for a in engine.process(pkt):
            print(a)

    print("\n" + stats.summary())
    print(f"[*] Total alerts raised: {len(engine.alerts)}")


def main() -> None:
    p = argparse.ArgumentParser(description="NetGuard - network IDS & analyzer")
    p.add_argument("--iface", default="", help="network interface to sniff")
    p.add_argument("--filter", default="", help="BPF filter, e.g. 'tcp or arp'")
    p.add_argument("--summary-every", type=float, default=15.0,
                   help="seconds between live stat summaries")
    p.add_argument("--demo", action="store_true",
                   help="run offline demo with synthetic traffic (no root)")
    args = p.parse_args()

    if args.demo:
        run_demo()
    else:
        run_live(args.iface, args.filter, args.summary_every)


if __name__ == "__main__":
    main()

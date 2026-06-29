"""Unit tests for the NetGuard detection engine (no root / live capture needed)."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netguard.detector import (
    DetectionEngine,
    PortScanDetector,
    ArpSpoofDetector,
    SynFloodDetector,
)


def test_port_scan_detected():
    det = PortScanDetector(port_threshold=15, window_seconds=10)
    alert = None
    for port in range(1, 20):
        alert = det.inspect({
            "proto": "TCP", "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1",
            "dst_port": port, "ts": 1000.0 + port * 0.1,
        }) or alert
    assert alert is not None, "expected a port-scan alert"
    assert alert.category == "port_scan"
    print("PASS: port scan detected ->", alert.message)


def test_port_scan_not_triggered_for_few_ports():
    det = PortScanDetector(port_threshold=15, window_seconds=10)
    for port in range(1, 5):
        a = det.inspect({
            "proto": "TCP", "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1",
            "dst_port": port, "ts": 1000.0 + port,
        })
        assert a is None
    print("PASS: benign low-port-count traffic produced no alert")


def test_arp_spoof_detected():
    det = ArpSpoofDetector()
    base = {"proto": "ARP", "arp_op": "reply", "arp_src_ip": "192.168.1.1"}
    assert det.inspect({**base, "arp_src_mac": "aa:bb:cc:dd:ee:01"}) is None
    alert = det.inspect({**base, "arp_src_mac": "aa:bb:cc:dd:ee:99"})
    assert alert is not None and alert.category == "arp_spoof"
    print("PASS: ARP spoof detected ->", alert.message)


def test_arp_stable_binding_ok():
    det = ArpSpoofDetector()
    base = {"proto": "ARP", "arp_op": "reply", "arp_src_ip": "192.168.1.1",
            "arp_src_mac": "aa:bb:cc:dd:ee:01"}
    det.inspect(base)
    assert det.inspect(base) is None
    print("PASS: stable IP->MAC binding raised no false positive")


def test_syn_flood_detected():
    det = SynFloodDetector(syn_threshold=100, window_seconds=5)
    alert = None
    for i in range(120):
        alert = det.inspect({
            "proto": "TCP", "tcp_flags": "S", "dst_ip": "10.0.0.9",
            "ts": 2000.0 + i * 0.01,
        }) or alert
    assert alert is not None and alert.category == "syn_flood"
    print("PASS: SYN flood detected ->", alert.message)


def test_engine_aggregates():
    eng = DetectionEngine()
    raised = []
    for port in range(1, 20):
        raised += eng.process({
            "proto": "TCP", "src_ip": "1.2.3.4", "dst_ip": "5.6.7.8",
            "dst_port": port, "ts": 3000.0 + port * 0.1,
        })
    assert any(a.category == "port_scan" for a in raised)
    assert len(eng.alerts) >= 1
    print("PASS: engine aggregated alerts correctly")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
    print(f"\nAll {len(tests)} tests passed.")

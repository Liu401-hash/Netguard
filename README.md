# NetGuard — Network Traffic Analyzer & Intrusion Detection System

A lightweight, real-time network monitoring tool that captures live traffic,
builds traffic statistics, and detects common network attacks using stateful
detection logic. Built in Python with Scapy.

NetGuard demonstrates an understanding of **network internals** (the TCP/IP
stack, ARP, packet structure) combined with **defensive security** (signature-
and heuristic-based intrusion detection).

---

## Features

- **Live packet capture** on any interface, with optional BPF filtering.
- **Port-scan detection** — flags a host probing many distinct ports inside a
  sliding time window (vertical/horizontal scan signature).
- **ARP-spoofing / MITM detection** — tracks IP→MAC bindings and alerts when an
  IP's MAC changes (ARP cache poisoning).
- **SYN-flood detection** — flags an abnormal rate of TCP SYN packets to one host.
- **Live traffic statistics** — protocol mix, top talkers, top destination ports.
- **Offline demo mode** — replays synthetic attack traffic so the tool can be
  demonstrated without root privileges.

## Architecture

```
            +------------------+
 live NIC ->|  capture.py      |  Scapy sniff -> normalized dict
            +--------+---------+
                     |
                     v
            +------------------+      +------------------+
            |  DetectionEngine | ---> |  Alert stream    |
            |  (detector.py)   |      |  (stdout / log)  |
            +--------+---------+      +------------------+
                     |
                     v
            +------------------+
            |  TrafficStats    |  protocol mix, top talkers
            |  (stats.py)      |
            +------------------+
```

The capture layer normalizes every packet into a plain dictionary, so the
detection engine has **no dependency on Scapy** and is fully unit-testable
without live capture or root access.

## Detection methods

| Detector            | Technique                        | Signal |
|---------------------|----------------------------------|--------|
| PortScanDetector    | sliding-window unique-port count | many ports from one source |
| ArpSpoofDetector    | IP→MAC binding consistency       | MAC change for a known IP  |
| SynFloodDetector    | sliding-window SYN rate          | SYN burst to one host      |

## Installation

```bash
git clone https://github.com/<you>/netguard.git
cd netguard
pip install -r requirements.txt
```

## Usage

Offline demo (no root needed — good for screenshots / showing reviewers):

```bash
python -m netguard.main --demo
```

Live capture (needs root for promiscuous mode):

```bash
sudo python -m netguard.main --iface eth0
sudo python -m netguard.main --iface eth0 --filter "tcp or arp"
```

## Testing

```bash
python tests/test_detector.py
```

All detection logic is covered by unit tests that feed synthetic packets and
assert on the alerts produced — including negative cases to guard against
false positives.

## Threat model & limitations

NetGuard is a **defensive, educational** tool for monitoring traffic on a
network you own or are authorized to monitor. The heuristics use fixed
thresholds; a production IDS would add adaptive baselines and signature feeds.
Do not run packet capture on networks without authorization.

## Tech stack

Python 3 · Scapy · standard library (sockets, threading, collections)

## License

MIT

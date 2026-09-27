# VesperGuard

VesperGuard is an endpoint-oriented defensive tool for detecting ARP-based local-network anomalies such as unexpected IP-to-MAC changes.

The project turns the Free2Wins 2026 preliminary report into a structured, testable Python/Scapy implementation. It does not perform ARP poisoning or packet injection.

## Features

- Automatic interface and default-gateway discovery
- Scapy-based ARP monitoring
- IP-to-MAC change detection
- Gateway anomaly detection
- SQLite event logging
- Optional latency measurements
- JSONL event export
- CLI
- Unit tests without network access

## Installation

```bash
git clone https://github.com/M0rphy2020/Anti-Spoofing.git
cd Anti-Spoofing
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python -m vesperguard info
sudo python -m vesperguard monitor
python -m vesperguard export --database data/vesperguard.db --output events.jsonl
```

## Detection model

The detector maintains an IP-to-MAC observation table. When an IP address is observed with a different MAC address, an anomaly is emitted. Gateway changes are treated with higher severity.

The result is intentionally described as an **ARP anomaly** rather than proof of sniffing. ARP spoofing can facilitate traffic interception, but an ARP observation alone does not prove that traffic was actually captured.

## Safety

VesperGuard is defensive software. It does not generate spoofed ARP traffic, perform MITM attacks, capture application payloads, or attempt credential recovery.

## Team

Free2Wins — Yusuf Selim Kök, Abdullah Enes Gülerli, Yağız Efe İplikçioğlu.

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

### Windows packet-capture requirement

Scapy requires [Npcap](https://npcap.com/#download) on Windows to capture ARP frames. Scapy's installation guide recommends leaving the WinPcap compatibility-mode option disabled during Npcap installation. After installing, open a fresh terminal and run the monitor as Administrator. Layer-3 ICMP latency may fall back to a native raw socket, but that does not replace Layer-2 ARP monitoring.


## Safe two-computer Lab Mode

Lab Mode validates the ARP + latency correlation pipeline across two computers without generating ARP poisoning, MITM, or spoofed traffic.

- **PC-1:** run the Lab Server.
- **PC-2:** run the Lab Client.
- The client sends a controlled JSON test request over TCP.
- The server runs four synthetic scenarios through the real correlation engine and returns a JSON report.

### PC-1

\`\`\`powershell
python -m vesperguard lab-server
\`\`\`

Optional:

\`\`\`powershell
python -m vesperguard lab-server --port 8765 --output data/lab_report.json
\`\`\`

### PC-2

Replace the address with PC-1's LAN address:

\`\`\`powershell
python -m vesperguard lab-client --server 192.168.1.100
\`\`\`

The client stores the returned report in \`data/lab_client_report.json\` by default.

### Scenarios

1. Latency-only anomaly → no correlation
2. Non-gateway MAC change + latency → WARNING
3. Gateway MAC change + latency → CRITICAL
4. Events outside the correlation window → no correlation

No ARP packets are generated, no network configuration is changed, and application payloads are not collected.

## Detection model

The detector validates ARP sender IP/MAC fields and maintains an IP-to-MAC observation table. When an IP address is observed with a different MAC address, an anomaly is emitted. Gateway changes are treated with higher severity. For a stronger first-observation check, operators can provide a gateway MAC verified from an independent trusted source via `--expected-gateway-mac`. A value copied only from the potentially poisoned local ARP cache is not an independent trust anchor.

The result is intentionally described as an **ARP anomaly** rather than proof of sniffing. Correlation is limited to the same IP target or a configured gateway affecting a routed target, rather than joining any two nearby-in-time events. Lab requests are bounded by a payload size limit, socket timeout, and concurrent-client cap. ARP spoofing can facilitate traffic interception, but an ARP observation alone does not prove that traffic was actually captured.

## Safety

VesperGuard is defensive software. It does not generate spoofed ARP traffic, perform MITM attacks, capture application payloads, or attempt credential recovery.

## Team

Free2Wins — Yusuf Selim Kök, Abdullah Enes Gülerli, Yağız Efe İplikçioğlu.

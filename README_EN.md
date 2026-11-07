# VesperGuard

VesperGuard is an endpoint-oriented defensive tool for detecting **indicators** of ARP spoofing/poisoning on the local network. It combines passive ARP observation, optional safe validation probes, an adaptive latency sensor, an explainable risk-scoring engine, and synthetic scenario/benchmark tooling.

> **Terminology discipline:** VesperGuard does not claim "spoofing detected". Output must be read as *an ARP anomaly / spoofing indicators requiring review*. An ARP observation alone does not prove that traffic was actually captured.

## What it detects vs. what it cannot prove

**Detected indicators:** IP→MAC mapping changes; gateway MAC change and contradiction with an operator-provided trusted reference; duplicate IP claims (same IP announced by multiple MACs); one MAC claiming many IPs; rapid MAC flapping; gratuitous ARP; replies without a matching request; ARP rate/burst anomalies; latency anomalies and temporally correlated ARP+latency events.

**Cannot prove:** that the change was attacker-caused, that traffic was intercepted, or that anything happened before monitoring started (unless a trusted reference was provided).

**False-positive sources (benign causes):** DHCP/interface changes, VM/container network changes, router reboot/failover, load balancers/proxies. Therefore a lone MAC change is LOW/MEDIUM; CRITICAL is reserved for trusted-reference contradictions or multi-signal build-up. **False-negative sources:** poisoning before monitoring start (without a trusted anchor), unicast replies invisible across switches, attacks that never change the gateway MAC.

## Risk model

Each ARP event carries an explainable result:

```json
{
  "risk_score": 87,
  "confidence": 0.9,
  "severity": "high",
  "signals": ["trusted_gateway_mismatch", "gateway_mac_change", "unsolicited_arp_reply"],
  "sufficient_baseline": true
}
```

Severity bands: `<20 INFO`, `<40 LOW`, `<60 MEDIUM`, `<80 HIGH`, `≥80 CRITICAL`. Weights live in `vesperguard/config.py`. Signal catalog (weights): trusted_gateway_mismatch +45, duplicate_ip_claim +40, trusted_mapping_mismatch +40, gateway_mac_change +35, rapid_mac_flapping +25..45, gratuitous_arp +20, unsolicited_arp_reply +20, mac_claiming_multiple_ips +25, latency_anomaly +20, arp_rate_anomaly +15, correlated_sensors +15, latency_trend +12, insufficient_baseline +10, transient_change −20 (benign revert dampener).

## Trust model

- **trusted mapping** — only the operator-supplied `--expected-gateway-mac`, verified from an independent source (router UI, device label, network admin). A value copied from the potentially poisoned ARP cache is not a trust anchor.
- **learned baseline** — the first observed MAC. **The first-seen MAC is NOT treated as verified truth**: gateway assessments without a trusted anchor carry an `insufficient_baseline` signal and reduced confidence.
- **observed mapping** — the live IP→MAC table used to catch changes.

Without a trusted reference, in-flight gateway changes are still detected, but risk is capped around MEDIUM with explicitly lower confidence, and pre-start poisoning cannot be seen.

## Sensors

- **ARP sensor:** passive sniffing (`filter="arp"`, `store=False`); validates sender IPv4/unicast MAC, extracts opcode, gratuitous-ARP flag and Ethernet/ARP source mismatch; all tracking state is bounded (long-run memory safe).
- **Latency sensor:** median + MAD adaptive threshold (`baseline + max(3×MAD, 75% of baseline, 15 ms)`); single spikes never poison the baseline; consecutive anomalies add a `latency_trend` signal. Uses ICMP echo (plus local neighbor resolution) — the only active step, and it does not alter network state.
- **Correlation:** scope-aware 30 s window (same IP, or a routed target affected by the gateway); independent sensor agreement adds `correlated_sensors` (+15); per-scope cooldown prevents alert storms.

## Commands

```bash
python -m vesperguard info [--interface X] [--json]     # environment; observed gateway MAC labeled "not independently verified"
python -m vesperguard demo                              # offline synthetic demo with risk scores
python -m vesperguard lab [--json] [--output FILE]      # 14-scenario local suite through the real pipeline
python -m vesperguard monitor [options]                 # live monitoring (requires capture privileges)
python -m vesperguard export --database DB --output OUT # streaming JSONL export
python -m vesperguard benchmark [--thresholds 40,50,60,70,80] [--json]
```

Monitor options: `--interface`, `--database`, `--latency-interval`, `--latency-target`, `--expected-gateway-mac`, `--correlation-window`, `--no-latency`, `--diagnostic`, `--json`, `--quiet`, `--verbose`, `--risk-threshold` (console alerting only; all events still stored), `--max-events` (bounded storage). Exit codes: 0 success, 1 controlled runtime failure, 2 usage/permission, 130 interrupted.

### Windows packet-capture requirement

Scapy requires [Npcap](https://npcap.com/#download) on Windows to capture ARP frames. Scapy's installation guide recommends leaving the WinPcap compatibility-mode option disabled during Npcap installation. After installing, open a fresh terminal and run the monitor as Administrator. Layer-3 ICMP latency may fall back to a native raw socket, but that does not replace Layer-2 ARP monitoring.

## Scenarios (Lab Mode)

`vesperguard/scenarios.py` runs 14 deterministic synthetic timelines through the real detection pipeline — no packets are generated, no network configuration is changed, no payloads are collected:

NORMAL_NETWORK, GATEWAY_MAC_CHANGE, NON_GATEWAY_MAC_CHANGE, RAPID_MAC_FLAPPING, GRATUITOUS_ARP_ANOMALY, ARP_BURST, DUPLICATE_IP, LATENCY_SPIKE, ARP_PLUS_LATENCY_CORRELATION, BENIGN_NETWORK_RECONFIGURATION, ROUTER_RESTART, NOISY_WIFI, INSUFFICIENT_BASELINE, MULTIPLE_SIMULTANEOUS_ANOMALIES — each with an expected severity band, required signals and confidence range.

The two-computer Lab Mode (`lab-server` / `lab-client`) runs the same suite over TCP with payload-size (8 KiB), socket-timeout and client-cap (8) protections.

## Benchmark interpretation

`vesperguard benchmark` computes TP/TN/FP/FN, precision, recall, F1, FPR and FNR across thresholds — **on a fully synthetic, deterministic dataset (14 scenarios; 7 positive / 7 negative)**. The numbers do NOT represent real-world accuracy. They show how the threshold trades recall against false positives: e.g. threshold 40 → recall 1.0 but FPR 0.143 (an unverified gateway change counted as FP); thresholds 50-60 → FPR 0 but the trusted-reference-free gateway change becomes an FN. This is the quantitative rationale for providing `--expected-gateway-mac`. Real-world performance must be measured on labeled data from your own environment.

## Storage

SQLite in WAL mode with `busy_timeout`; schema versioned via `PRAGMA user_version` with automatic migration from the legacy v1 schema; bounded storage (default 100k rows per table, oldest evicted); short-cooldown content deduplication; risk metadata (risk_score, confidence, signals JSON) persisted; memory-bounded JSONL export.

## Safety & security

VesperGuard is defensive software: it does not generate spoofed ARP traffic, perform MITM, capture payloads, or recover credentials. Parsing is defensive (validated MAC/IPv4, no tracebacks on malformed packets); messages are built only from normalized values; SQLite uses parameterized queries; the only subprocess is a read-only `arp -a` executed via argv (no shell); privileges are requested only for packet capture.

## Team

Free2Wins — Yusuf Selim Kök, Abdullah Enes Gülerli, Yağız Efe İplikçioğlu.
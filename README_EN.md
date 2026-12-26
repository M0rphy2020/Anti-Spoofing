<div align="center">

# 🛡️ VesperGuard

**Endpoint security tool for detecting indicators of ARP spoofing on local networks**

`passive ARP observation` · `explainable risk scoring` · `16 detection signals` · `synthetic scenario framework` · `zero attack mechanics`

[![CI](https://github.com/M0rphy2020/Anti-Spoofing/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/M0rphy2020/Anti-Spoofing/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Scapy](https://img.shields.io/badge/scapy-%E2%89%A52.6-blueviolet)
![Tests](https://img.shields.io/badge/tests-105%20passing-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)
![Defense only](https://img.shields.io/badge/defense--only-%E2%9C%94-success)

</div>

> [!IMPORTANT]
> **Terminology discipline:** VesperGuard does not claim "spoofing detected". Output must be read as *an ARP anomaly / spoofing indicator requiring review*. An ARP observation alone does not prove that traffic was captured. VesperGuard is not an attack tool: it never sends spoofed ARP, never performs MITM, never collects payloads.

---

## 🚀 Quick start

```bash
git clone https://github.com/M0rphy2020/Anti-Spoofing.git
cd Anti-Spoofing
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt && pip install -e ".[dev]"

# Try the engine without touching the network:
python -m vesperguard demo          # offline synthetic demo with risk scores
python -m vesperguard lab           # 14 scenarios through the real pipeline
python -m vesperguard benchmark     # synthetic TP/TN/FP/FN + threshold sweep

# Monitor a real network (requires packet-capture privileges):
python -m vesperguard info          # environment check
sudo python -m vesperguard monitor --expected-gateway-mac 02:11:22:33:44:55
```

> [!TIP]
> Verify `--expected-gateway-mac` from an **independent source** (router UI, device label, network admin). A value copied from the potentially poisoned ARP cache is not a trust anchor.

## 📊 How it works

```mermaid
flowchart TB
    ARP["🛰️ ARP Sensor<br/>IP→MAC observation<br/>opcode · gratuitous · Ether≠ARP"]
    LAT["⏱️ Latency Sensor<br/>median + MAD threshold<br/>trend tracking"]
    SIG["🧮 Signal Build-up<br/>16 signals · bounded state<br/>stable in long runs"]
    SCORE["⚖️ Risk Scoring<br/>risk 0-100 · confidence 0-1<br/>explainable signal list"]
    SEV["🚦 Severity<br/>INFO → CRITICAL"]
    CORR["🔗 Correlation<br/>30s window · scope-aware<br/>correlated_sensors +15"]
    DB[("💾 SQLite<br/>WAL · migration · bounded")]
    TERM["🖥️ Live Panel / JSON"]
    EXP["📄 JSONL Export"]

    ARP --> SIG
    LAT --> CORR
    SIG --> SCORE
    SCORE --> SEV
    SCORE --> CORR
    CORR --> DB
    CORR --> TERM
    DB --> EXP
```

| ✅ Detects (indicators) | ❌ Cannot prove |
|---|---|
| IP→MAC mapping changes | That a change was attacker-caused |
| Gateway MAC change + contradiction with operator's trusted reference | That traffic was actually intercepted |
| Duplicate IP claims · one MAC claiming many IPs | That content was accessed |
| Rapid MAC flapping · gratuitous ARP · unsolicited replies | |
| ARP rate/burst anomalies · latency anomalies + ARP/latency correlation | |
| Ethernet source MAC and ARP sender MAC mismatch | That this inconsistency was attacker-caused |

## ⚖️ Explainable risk model

Events are scored as a **weighted sum of named signals** — not a binary claim:

```json
{
  "severity": "critical",
  "risk_score": 100,
  "confidence": 0.9,
  "sufficient_baseline": true,
  "signals": [
    {"name": "trusted_gateway_mismatch", "weight": 45},
    {"name": "gateway_mac_change",       "weight": 35},
    {"name": "unsolicited_arp_reply",    "weight": 20}
  ]
}
```

| Severity | Risk | Meaning |
|:---:|:---:|---|
| ![INFO](https://img.shields.io/badge/INFO-0--19-informational) | 0-19 | No anomaly |
| ![LOW](https://img.shields.io/badge/LOW-20--39-success) | 20-39 | Plausibly benign change |
| ![MEDIUM](https://img.shields.io/badge/MEDIUM-40--59-warning) | 40-59 | Needs review; unverified gateway changes live here |
| ![HIGH](https://img.shields.io/badge/HIGH-60--79-important) | 60-79 | Trust contradiction or multi-signal build-up |
| ![CRITICAL](https://img.shields.io/badge/CRITICAL-80--100-critical) | 80-100 | Trusted-reference contradiction / strong multi-signal correlation |

> [!NOTE]
> `confidence` (0.0–1.0) is a **heuristic evidence-sufficiency indicator, not an attack probability**. Per-signal `Signal.confidence` values contribute to the calculation. Without a trusted reference, learned-gateway and insufficient-baseline factors reduce it; trusted-mapping assessments do not receive those learned-baseline penalties. The first-seen MAC is never treated as verified truth.

<details>
<summary><b>📋 Signal catalog & trust model</b></summary>

Signals (weights): `trusted_gateway_mismatch` +45 · `duplicate_ip_claim` +40 · `trusted_mapping_mismatch` +40 · `gateway_mac_change` +35 · `rapid_mac_flapping` +25..45 · `mac_claiming_multiple_ips` +25 · `ether_arp_source_mismatch` +25 · `mac_change` +20 · `gratuitous_arp` +20 · `unsolicited_arp_reply` +20 · `latency_anomaly` +20 · `correlated_sensors` +15 · `arp_rate_anomaly` +15 · `latency_trend` +12 · `insufficient_baseline` +10 · `transient_change` **−20** (benign revert dampener).

Trust layers: **trusted mapping** (operator-supplied `--expected-gateway-mac`, highest confidence) · **learned baseline** (first observed MAC, `insufficient_baseline` + reduced confidence) · **observed mapping** (live IP→MAC table). All weights/thresholds live in [`vesperguard/config.py`](vesperguard/config.py).

**Benign causes (false positives):** DHCP/interface changes, VM/container network changes, router reboot/failover, load balancers/proxies — hence a lone MAC change is LOW/MEDIUM. **False negatives:** poisoning before monitoring start (without a trusted anchor), unicast replies invisible across switches, attacks that never change the gateway MAC.

The unsolicited-reply warm-up clock starts at the first valid ARP observation. The `transient_change` dampener applies only when the previous observation of the same MAC falls within the configured 45-second revert window. An Ethernet/ARP source-MAC mismatch is an additional +25 indicator; repeated packets from the same unresolved mismatch do not emit duplicate transition events.

</details>

## 📖 Commands

| Command | Purpose | Privilege |
|---|---|:---:|
| `vesperguard info [--json]` | Interface/gateway discovery; observed MAC labeled "not independently verified" | 🟢 |
| `vesperguard demo` | Offline synthetic demo with risk scores | 🟢 |
| `vesperguard lab [--json]` | 14 scenarios through the real pipeline | 🟢 |
| `vesperguard benchmark [--thresholds]` | Synthetic TP/TN/FP/FN + threshold sweep | 🟢 |
| `vesperguard export --database … --output …` | Time-ordered streaming JSONL | 🟢 |
| `vesperguard monitor [options]` | Live ARP + latency monitoring | 🔴 root/admin |
| `vesperguard lab-server / lab-client` | Safe two-computer Lab Mode | 🟢 |

<details>
<summary><b>⚙️ monitor options</b></summary>

```bash
sudo python -m vesperguard monitor \
  --interface eth0 --database data/vesperguard.db \
  --latency-target 1.1.1.1 --latency-interval 5 --correlation-window 30 \
  --expected-gateway-mac 02:11:22:33:44:55 --risk-threshold 40 \
  --max-events 100000 --no-latency --diagnostic --verbose --quiet --json
```

- `--risk-threshold N` — minimum risk for console alerting; **all events are still stored**
- `--json` — one JSON object per event (SIEM-friendly, panel off)
- `--quiet` / `--verbose` / `--max-events` — noise control & bounded storage

Exit codes: `0` success · `1` controlled runtime failure · `2` usage/permission · `130` interrupted.

On Windows, ARP capture requires [Npcap](https://npcap.com/#download) (leave WinPcap compatibility mode disabled during install; run the terminal as Administrator afterwards). Layer-3 ICMP latency falls back to a native raw socket, but that does not replace Layer-2 ARP monitoring.

</details>

## 🧪 Scenarios (Lab Mode)

`vesperguard/scenarios.py` runs **14 deterministic synthetic timelines** through the real detection pipeline — no packets are generated, no network configuration is changed, no payloads are collected. Each scenario defines an expected severity band, required signals and a confidence range, so the framework proves the engine actually works.

<details>
<summary><b>📋 Scenario matrix & expectations</b></summary>

| Scenario | Label | Expectation |
|---|:---:|---|
| `NORMAL_NETWORK` | 🟢 negative | no events, INFO |
| `GATEWAY_MAC_CHANGE` | 🔴 positive | MEDIUM · `gateway_mac_change` + `insufficient_baseline` · confidence ≈0.43 |
| `NON_GATEWAY_MAC_CHANGE` | 🟢 negative | LOW · `mac_change` only |
| `RAPID_MAC_FLAPPING` | 🔴 positive | HIGH · `rapid_mac_flapping` |
| `GRATUITOUS_ARP_ANOMALY` | 🔴 positive | HIGH..CRITICAL · `gratuitous_arp` |
| `ARP_BURST` | 🔴 positive | HIGH..CRITICAL · `arp_rate_anomaly` |
| `DUPLICATE_IP` | 🔴 positive | HIGH..CRITICAL · `duplicate_ip_claim` |
| `LATENCY_SPIKE` | 🟢 negative | no ARP indicator (separate sensor channel) |
| `ARP_PLUS_LATENCY_CORRELATION` | 🔴 positive | CRITICAL · `correlated_sensors` |
| `BENIGN_NETWORK_RECONFIGURATION` | 🟢 negative | no events |
| `ROUTER_RESTART` | 🟢 negative | no events (returns with same MAC) |
| `NOISY_WIFI` | 🟢 negative | adaptive threshold avoids false alarms |
| `INSUFFICIENT_BASELINE` | 🟢 negative | MEDIUM but low confidence (no trusted reference) |
| `MULTIPLE_SIMULTANEOUS_ANOMALIES` | 🔴 positive | CRITICAL · ≥6 signals · confidence ≥0.85 |

</details>

The two-computer Lab Mode (`lab-server` / `lab-client`) runs the same suite over TCP with payload-size (8 KiB), socket-timeout and client-cap (8) protections — PC-2 never generates ARP poisoning or MITM traffic.

## 📈 Benchmark (synthetic)

```text
thresh |  TP  TN  FP  FN |   prec recall     F1    FPR    FNR
---------------------------------------------------------------
    40 |   7   6   1   0 |  0.875  1.000  0.933  0.143  0.000
    50 |   6   7   0   1 |  1.000  0.857  0.923  0.000  0.143
    60 |   6   7   0   1 |  1.000  0.857  0.923  0.000  0.143
    70 |   5   7   0   2 |  1.000  0.714  0.833  0.000  0.286
    80 |   5   7   0   2 |  1.000  0.714  0.833  0.000  0.286
```

> [!WARNING]
> **These numbers do NOT represent real-world accuracy.** The dataset is fully synthetic and deterministic (14 scenarios; 7 positive / 7 negative). The table only demonstrates **threshold behaviour**: threshold 40 catches every positive but counts an unverified gateway change as a false positive; thresholds 50-60 eliminate FPs but the trusted-reference-free gateway change becomes an FN. That is the quantitative rationale for `--expected-gateway-mac`. Measure real-world performance on labeled data from your own environment.

## 💾 Storage & error handling

- **SQLite (WAL)**: `busy_timeout`, schema versioned via `PRAGMA user_version` with automatic v1→v2 migration, bounded storage per table (oldest evicted), short-cooldown content deduplication, persisted risk metadata, memory-bounded streaming JSONL export.
- **Error handling**: no tracebacks — missing interface, unresolvable gateway, missing privileges, Scapy/corrupt-DB errors, invalid CLI arguments, network drops, latency probe failures (the sensor keeps running) → controlled message + exit code. On Windows, a missing Npcap gets an actionable step-by-step hint.

## 🧰 Testing

```bash
pytest                                  # 105 tests — network-independent, deterministic, fast
python -m compileall vesperguard tests  # syntax check
python -m vesperguard lab               # 14-scenario local suite
python -m vesperguard benchmark         # synthetic benchmark
```

Network-dependent operations (gateway discovery, packet capture) are mocked and kept separate from unit tests. Coverage: all signals, scoring thresholds, correlation window/cooldown/bounds, DB migration/bounds/dedupe/WAL, scenario expectations, benchmark metrics, CLI argument handling.

## 📄 License & Team

MIT License · Free2Wins — Yusuf Selim Kök, Abdullah Enes Gülerli, Yağız Efe İplikçioğlu
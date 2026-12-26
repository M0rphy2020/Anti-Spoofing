<div align="center">

# 🛡️ VesperGuard

**Yerel ağda ARP sahteciliği (spoofing) göstergelerini tespit eden uç nokta güvenlik aracı**

`pasif ARP gözlemi` · `açıklanabilir risk skoru` · `16 tespit sinyali` · `sentetik senaryo framework` · `sıfır saldırı mekanizması`

[![CI](https://github.com/M0rphy2020/Anti-Spoofing/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/M0rphy2020/Anti-Spoofing/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Scapy](https://img.shields.io/badge/scapy-%E2%89%A52.6-blueviolet)
![Tests](https://img.shields.io/badge/tests-105%20passing-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)
![Defense only](https://img.shields.io/badge/defense--only-%E2%9C%94-success)

</div>

> [!IMPORTANT]
> **Dil disiplini:** VesperGuard "spoofing tespit edildi" diye kesin iddiada bulunmaz. Çıktı, **inceleme gerektiren ARP anomalisi / spoofing göstergesi** olarak yorumlanmalıdır. ARP gözlemi tek başına trafiğin yakalandığının kanıtı değildir. Ayrıca VesperGuard saldırı aracı değildir: sahte ARP üretmez, MITM yapmaz, payload toplamaz.

---

## 🚀 Hızlı Başlangıç

```bash
git clone https://github.com/M0rphy2020/Anti-Spoofing.git
cd Anti-Spoofing
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt && pip install -e ".[dev]"

# Ağa dokunmadan motoru dene:
python -m vesperguard demo          # sentetik demo (risk skorlarıyla)
python -m vesperguard lab           # 14 senaryo → gerçek tespit hattı
python -m vesperguard benchmark     # sentetik TP/TN/FP/FN + eşik süpürme

# Gerçek ağda izle (paket yakalama yetkisi gerekir):
python -m vesperguard info          # ortam kontrolü
sudo python -m vesperguard monitor --expected-gateway-mac 02:11:22:33:44:55
```

> [!TIP]
> `--expected-gateway-mac` değerini yönlendirici arayüzü/cihaz etiketi gibi **bağımsız bir kaynaktan** doğrulayın. Şüpheli ARP önbelleğinden kopyalamak güven referansı oluşturmaz.

## 📊 Nasıl çalışır?

```mermaid
flowchart TB
    ARP["🛰️ ARP Sensörü<br/>IP→MAC gözlemi<br/>opcode · gratuitous · Ether≠ARP"]
    LAT["⏱️ Gecikme Sensörü<br/>medyan + MAD eşiği<br/>trend takibi"]
    SIG["🧮 Sinyal Birikimi<br/>16 sinyal · sınırlı durum<br/>uzun süreli çalışmada stabil"]
    SCORE["⚖️ Risk Skorlama<br/>risk 0-100 · güven 0-1<br/>açıklanabilir sinyal listesi"]
    SEV["🚦 Önem Seviyesi<br/>INFO → CRITICAL"]
    CORR["🔗 Korelasyon<br/>30sn pencere · kapsam farkındalıklı<br/>correlated_sensors +15"]
    DB[("💾 SQLite<br/>WAL · migration · sınırlı")]
    TERM["🖥️ Canlı Panel / JSON"]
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

Demo'nun gerçek çıktısı — tek başına değişim ORTA, bağımsız sensör anlaşmasında KRİTİK:

```text
[GECİKME] 25.0 ms -> medium (tek başına kritik değil)
[ARP] gateway MAC değişimi -> medium (risk=45, güven=0.43)
  sinyaller: gateway_mac_change, insufficient_baseline
  not: güvenilir referans verilmediği için düşük güven raporlanır;
  KRİTİK için ek sinyal/korelasyon gerekir.
[KORELASYON] gateway MAC değişimi + gecikme anomalisi -> critical (risk=80, güven=0.65)
```

## 🎯 Neyi tespit eder, neyi kanıtlayamaz?

| ✅ Tespit eder (göstergeler) | ❌ Kanıtlayamaz |
|---|---|
| IP→MAC eşlemesi değişimi | Değişimin saldırgan kaynaklı olduğunu |
| Gateway MAC değişimi + operatörün güvenilir referansıyla çelişki | Trafiğin gerçekten ele geçirildiğini |
| Aynı IP'yi birden fazla MAC'in aktif duyurması (duplicate claim) | Saldırganın içerik erişimini |
| Tek MAC'in olağandışı sayıda IP alması | |
| Hızlı MAC flapping · gratuitous ARP · isteği olmayan yanıt | |
| ARP hacim/paket patlaması (rate/burst) | |
| Gecikme anomalisi + ARP/gecikme zaman korelasyonu | |
| Ethernet kaynak MAC'i ile ARP kaynak MAC'i uyuşmazlığı | Bu tutarsızlığın saldırı kaynaklı olduğunu |

<details>
<summary><b>⚠️ Yanlış pozitif / yanlış negatif kaynakları</b></summary>

**Yanlış pozitif (meşru sebepler):** DHCP/interface değişimi, VM/container ağ değişimi, router reboot/failover, load balancer/proxy, cihaz değişimi. Bu yüzden tek seferlik MAC değişimi **DÜŞÜK/ORTA** seviyededir; KRİTİK yalnızca güven-çelişkisi veya çoklu sinyal birikiminde verilir. Eski MAC hızla geri dönerse `transient_change` (−20) zayıflatıcısı devreye girer.

**Yanlış negatif:** izleme başlamadan önce yapılmış poisoning (güvenilir referans verilmedikçe tespit edilemez), unicast ARP yanıtlarının switch üzerinden görünmemesi, ağ geçidi MAC'ini hiç değiştirmeyen saldırı varyantları.

Warm-up süresi ilk geçerli ARP gözleminden itibaren hesaplanır. `transient_change` zayıflatıcısı, önceki aynı-MAC gözlemi yapılandırılmış 45 saniyelik geri dönüş penceresindeyse uygulanır. Ethernet/ARP kaynak MAC uyuşmazlığı ayrı bir +25 sinyaldir; aynı uyuşmazlık devam ederken tekrar eden paketler yeni olay üretmez.

</details>

## ⚖️ Açıklanabilir risk modeli

Her olay; sayı, renk veya rastgele eşikle değil, **adlandırılmış sinyallerin ağırlık toplamıyla** skorlanır:

```json
{
  "severity": "critical",
  "risk_score": 100,
  "confidence": 0.9,
  "sufficient_baseline": true,
  "signals": [
    {"name": "trusted_gateway_mismatch", "weight": 45, "detail": "Güvenilir referansla çelişki: ..."},
    {"name": "gateway_mac_change",       "weight": 35, "detail": "Ağ geçidi MAC değişimi: ..."},
    {"name": "unsolicited_arp_reply",    "weight": 20, "detail": "İstek kaydında karşılığı olmayan yanıt"}
  ]
}
```

| Önem | Risk aralığı | Anlamı |
|:---:|:---:|---|
| ![INFO](https://img.shields.io/badge/INFO-0--19-informational) | 0-19 | Anomali yok / bilgilendirme |
| ![LOW](https://img.shields.io/badge/LOW-20--39-success) | 20-39 | Tek başına meşru olabilecek değişim |
| ![MEDIUM](https://img.shields.io/badge/MEDIUM-40--59-warning) | 40-59 | İncelenmeli; doğrulanmamış gateway değişimi buradadır |
| ![HIGH](https://img.shields.io/badge/HIGH-60--79-important) | 60-79 | Güven-çelişkisi veya çoklu sinyal birikimi |
| ![CRITICAL](https://img.shields.io/badge/CRITICAL-80--100-critical) | 80-100 | Güvenilir referans çelişkisi / güçlü çoklu-sinyal korelasyonu |

> [!NOTE]
> `confidence` 0.0-1.0 arası **sezgisel bir kanıt yeterliliği göstergesidir; saldırı olasılığı değildir**. Pozitif sinyallerin `Signal.confidence` değerleri bu hesaba katkı verir. Güvenilir referans bulunmadığında `learned_gateway` ve `insufficient_baseline` çarpanları uygulanır. Güvenilir mapping'e dayanan değerlendirmelerde bu öğrenilmiş-baseline cezaları uygulanmaz. "İlk görülen MAC kesin doğrudur" varsayımı yoktur.

<details>
<summary><b>📋 Sinyal kataloğu (ağırlıklar)</b></summary>

| Sinyal | Ağırlık | Anlamı |
|---|:---:|---|
| `trusted_gateway_mismatch` | +45 | Gateway MAC'i operatörün güvenilir referansıyla çelişiyor (en güçlü tek sinyal) |
| `trusted_mapping_mismatch` | +40 | Herhangi bir IP'nin güvenilir eşlemesi çelişiyor |
| `duplicate_ip_claim` | +40 | Aynı IP aktif olarak iki MAC tarafından duyuruluyor |
| `gateway_mac_change` | +35 | Ağ geçidi MAC'i değişti |
| `rapid_mac_flapping` | +25..45 | Aynı IP kısa sürede çok fazla MAC arasında dönüyor |
| `mac_claiming_multiple_ips` | +25 | Bir MAC olağandışı sayıda IP alıyor |
| `ether_arp_source_mismatch` | +25 | Ethernet kaynak MAC'i, ARP içindeki kaynak MAC ile uyuşmuyor |
| `mac_change` | +20 | Genel IP-MAC değişimi |
| `gratuitous_arp` | +20 | Değişim gratuitous ARP duyurusuyla geldi |
| `unsolicited_arp_reply` | +20 | İsteği olmayan ARP yanıtı (warmup sonrası) |
| `latency_anomaly` | +20 | Korelasyona giren gecikme anomalisi |
| `correlated_sensors` | +15 | ARP ve gecikme sensörleri aynı pencerede anlaştı |
| `arp_rate_anomaly` | +15 | ARP hacim/paket patlaması |
| `latency_trend` | +12 | Ardışık gecikme anomalileri (trend) |
| `insufficient_baseline` | +10 | Güvenilir referans yok (güven de düşürülür) |
| `transient_change` | **−20** | Eski MAC hızla geri döndü (reboot/failover olasılığı) |

Tüm ağırlık, eşik ve kapasite değerleri [`vesperguard/config.py`](vesperguard/config.py) içinde — kod değişikliği olmadan ayarlanabilir.

</details>

## 🔐 Güven modeli

| Katman | Kaynak | Sonuç |
|---|---|---|
| **trusted mapping** | Operatörün bağımsız kaynaktan doğruladığı `--expected-gateway-mac` | En yüksek tespit güveni |
| **learned baseline** | İzleme başladıktan sonra ilk görülen MAC | `insufficient_baseline` + düşük güven |
| **observed mapping** | Çalışma anındaki canlı IP→MAC tablosu | Değişimler buradan yakalanır |

## 📖 Komutlar

| Komut | Ne yapar? | Yetki |
|---|---|:---:|
| `vesperguard info [--json]` | Arayüz/gateway keşfi; MAC "gözlenen (bağımsız doğrulanmamış)" etiketiyle | 🟢 |
| `vesperguard demo` | Ağa dokunmayan sentetik demo, risk skorlu | 🟢 |
| `vesperguard lab [--json]` | 14 senaryo → gerçek tespit hattı | 🟢 |
| `vesperguard benchmark [--thresholds]` | Sentetik TP/TN/FP/FN + eşik süpürme | 🟢 |
| `vesperguard export --database … --output …` | Zaman sıralı streaming JSONL | 🟢 |
| `vesperguard monitor [seçenekler]` | Canlı ARP+gecikme izleme | 🔴 root/admin |
| `vesperguard lab-server / lab-client` | İki bilgisayarlı güvenli Lab Mode | 🟢 |

<details>
<summary><b>⚙️ monitor seçenekleri</b></summary>

```bash
sudo python -m vesperguard monitor \
  --interface eth0 \
  --database data/vesperguard.db \
  --latency-target 1.1.1.1 \
  --latency-interval 5 \
  --correlation-window 30 \
  --expected-gateway-mac 02:11:22:33:44:55 \
  --risk-threshold 40 \
  --max-events 100000 \
  --no-latency --diagnostic --verbose --quiet --json
```

- `--risk-threshold N` — konsol uyarısı için minimum risk; **tüm olaylar yine veritabanına yazılır**
- `--json` — olaylar tek satır JSON (SIEM/parse için, panel kapanır)
- `--quiet` — yalnızca eşiği geçen olaylar ve hatalar
- `--verbose` — olay başına sinyal listesi
- `--max-events` — tablo başına olay sınırı (varsayılan 100.000, eskiler silinir)

Çıkış kodları: `0` başarılı · `1` kontrollü çalıştırma hatası · `2` kullanım/yetki hatası · `130` kullanıcı kesmesi

</details>

## 🧪 Senaryolar (Lab Mode)

`vesperguard/scenarios.py`, **14 deterministik sentetik zaman çizelgesini** gerçek tespit hattından geçirir. Gerçek paket gönderilmez, ağ yapılandırması değiştirilmez, payload toplanmaz. Her senaryonun beklenen önem bandı, zorunlu sinyalleri ve güven aralığı tanımlıdır — framework tespit motorunun gerçekten işe yaradığını kanıtlar.

<details>
<summary><b>📋 14 senaryo ve beklentileri</b></summary>

| Senaryo | Etiket | Beklenti |
|---|:---:|---|
| `NORMAL_NETWORK` | 🟢 negatif | olay yok, INFO |
| `GATEWAY_MAC_CHANGE` | 🔴 pozitif | MEDIUM · `gateway_mac_change` + `insufficient_baseline` · güven ≈0.44 |
| `NON_GATEWAY_MAC_CHANGE` | 🟢 negatif | LOW · yalnız `mac_change` |
| `RAPID_MAC_FLAPPING` | 🔴 pozitif | HIGH · `rapid_mac_flapping` |
| `GRATUITOUS_ARP_ANOMALY` | 🔴 pozitif | HIGH..CRITICAL · `gratuitous_arp` |
| `ARP_BURST` | 🔴 pozitif | HIGH..CRITICAL · `arp_rate_anomaly` |
| `DUPLICATE_IP` | 🔴 pozitif | HIGH..CRITICAL · `duplicate_ip_claim` |
| `LATENCY_SPIKE` | 🟢 negatif | ARP göstergesi yok (ayrı sensör kanalı) |
| `ARP_PLUS_LATENCY_CORRELATION` | 🔴 pozitif | CRITICAL · `correlated_sensors` |
| `BENIGN_NETWORK_RECONFIGURATION` | 🟢 negatif | olay yok |
| `ROUTER_RESTART` | 🟢 negatif | olay yok (aynı MAC ile dönüş) |
| `NOISY_WIFI` | 🟢 negatif | adaptif eşik sayesinde yanlış alarm yok |
| `INSUFFICIENT_BASELINE` | 🟢 negatif | MEDIUM ama düşük güven (güvenilir referans yok) |
| `MULTIPLE_SIMULTANEOUS_ANOMALIES` | 🔴 pozitif | CRITICAL · ≥6 sinyal · güven ≥0.85 |

</details>

<details>
<summary><b>🖥️ İki bilgisayarlı güvenli Lab Mode</b></summary>

PC-2 gerçek ARP zehirleme/MITM trafiği üretmez; yalnızca önceden tanımlı sentetik olayları TCP üzerinden gönderir. İstekler 8 KiB boyut sınırı, soket zaman aşımı ve eşzamanlı istemci sınırıyla (8) korunur.

```text
PC-2 — Lab Client  ── kontrollü JSON olayları ──>  PC-1 — Lab Server
                                                        │
                                                        ├── 14 senaryo / tespit hattı
                                                        └── lab_report.json
```

```powershell
# PC-1
python -m vesperguard lab-server [--port 8765] [--output data/lab_report.json]

# PC-2
python -m vesperguard lab-client --server 192.168.1.100 [--port 8765]
```

</details>

## 📈 Benchmark (sentetik)

```text
eşik |  TP  TN  FP  FN |   prec recall     F1    FPR    FNR
--------------------------------------------------------------
  40 |   7   6   1   0 |  0.875  1.000  0.933  0.143  0.000
  50 |   6   7   0   1 |  1.000  0.857  0.923  0.000  0.143
  60 |   6   7   0   1 |  1.000  0.857  0.923  0.000  0.143
  70 |   5   7   0   2 |  1.000  0.714  0.833  0.000  0.286
  80 |   5   7   0   2 |  1.000  0.714  0.833  0.000  0.286
```

> [!WARNING]
> **Bu sayılar gerçek dünya doğruluğu TEMSİL ETMEZ.** Veri kümesi tamamen sentetik ve deterministiktir (14 senaryo; 7 pozitif / 7 negatif). Tablo yalnızca **eşik davranışını** gösterir: düşük eşik tüm pozitifleri yakalar ama doğrulanmamış gateway değişimini FP sayar; eşik 50-60 FP'yi sıfırlar fakat güvenilir referanssız gateway değişimini kaçırır (FN). Bu, `--expected-gateway-mac` önerisinin nicel karşılığıdır. Gerçek performans, kendi ağınızda etiketlenmiş veriyle ölçülmelidir.

## 💾 Depolama & 🧯 Hata yönetimi

- **SQLite (WAL)**: `busy_timeout`, `PRAGMA user_version` ile şema sürümü ve v1→v2 otomatik migration, tablo başına sınırlı depolama (eskiler silinir), soğutmalı içerik dedupe, risk metadata (skor/güven/sinyaller), bellek-sınırlı streaming JSONL export.
- **Hata yönetimi**: traceback yok — arayüz yok, gateway çözülememe, yetki yok, Scapy/bozuk-DB hataları, geçersiz CLI argümanı, ağ kopması, gecikme ölçüm hataları (sensör çalışmayı sürdürür) → kontrollü mesaj + çıkış kodu. Windows'ta Npcap eksikse adım adım çözüm önerilir.

<details>
<summary><b>🔒 Uygulama güvenliği notları</b></summary>

- Paket ayrıştırma savunmacı: tip/`haslayer` kontrolleri, regex MAC, `ipaddress` IPv4; ayrıştırma istisnaları sessiz filtrelenir.
- Olay mesajları yalnızca normalize edilmiş MAC/IP'den kurulur (log-injection girdi yüzeyi dar).
- SQLite parametreli sorgular (injection yok); tek alt sistem çağrısı salt-okunur `arp -a`, argv listesiyle (shell yok).
- Tüm durum kapasiteleri sınırlı (takip tabloları, korelasyon geçmişi, DB satır sayısı) — kaynak tükenmesi/sınırsız kuyruk yok.
- Yetki yalnızca `monitor` paket yakalaması için istenir.

</details>

## 🧰 Test & Geliştirme

```bash
pytest                                  # 105 test — ağdan bağımsız, deterministik, hızlı
python -m compileall vesperguard tests  # sözdizimi kontrolü
python -m vesperguard lab               # 14 senaryoluk yerel suite
python -m vesperguard benchmark         # sentetik benchmark
```

Ağ bağımlı işlemler (gateway keşfi, paket yakalama) mock'lanır; birim testlerden ayrı tutulur. Kapsam: tüm sinyaller, skorlama eşikleri, korelasyon pencere/soğutma/sınırı, DB migration/sınır/dedupe/WAL, senaryo beklentileri, benchmark metrikleri, CLI argüman doğrulama.

<details>
<summary><b>🗂️ Proje yapısı</b></summary>

```text
Anti-Spoofing/
├── vesperguard/
│   ├── benchmark.py        # sentetik benchmark metrikleri
│   ├── cli.py              # komutlar, panel, hata yönetimi
│   ├── config.py           # tüm eşik/ağırlık/kapasite ayarları
│   ├── correlation.py      # kapsam-farkındalıklı olay korelasyonu
│   ├── database.py         # SQLite (WAL, migration, sınırlı depolama, dedupe)
│   ├── demo.py             # ağa dokunmayan sentetik demo
│   ├── detector.py         # ARP tespit motoru + sinyal üretimi
│   ├── lab.py              # Lab Mode (yerel suite + sunucu/istemci)
│   ├── latency.py          # adaptif gecikme sensörü + trend
│   ├── models.py           # Severity, Signal, RiskAssessment, olay modelleri
│   ├── network.py          # arayüz/gateway keşfi, güvenli ARP ayrıştırma
│   ├── privileges.py       # yetki tespiti
│   ├── scenarios.py        # 14 sentetik senaryo + beklenti çerçevesi
│   ├── scoring.py          # açıklanabilir risk skorlama motoru
│   └── validation.py       # MAC/IPv4 doğrulama
└── tests/
    ├── synthetic/test_detection_pipeline.py
    ├── test_benchmark.py  · test_cli.py        · test_correlation.py
    ├── test_database.py   · test_detector.py   · test_detector_signals.py
    ├── test_lab.py        · test_network.py    · test_scenarios.py
    ├── test_scoring.py    · test_validation.py
```

</details>

## 📄 Lisans & Ekip

MIT Lisansı · Free2Wins — Yusuf Selim Kök, Abdullah Enes Gülerli, Yağız Efe İplikçioğlu
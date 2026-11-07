# VesperGuard

[![CI](https://github.com/M0rphy2020/Anti-Spoofing/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/M0rphy2020/Anti-Spoofing/actions/workflows/ci.yml)

**VesperGuard**, yerel ağda ARP tabanlı sahtecilik (spoofing/poisoning) **göstergelerini** pasif paket gözlemi, opsiyonel güvenli doğrulama ve gecikme (latency) sensörüyle tespit eden uç nokta güvenlik aracıdır.

> **Dil disiplini:** VesperGuard "spoofing tespit edildi" diye kesin iddiada bulunmaz. Çıktı, **inceleme gerektiren ARP anomalisi / spoofing göstergesi** olarak yorumlanmalıdır. ARP gözlemi tek başına trafiğin yakalandığının kanıtı değildir.

## Neyi tespit eder, neyi kanıtlayamaz

| Tespit eder (göstergeler) | Kanıtlayamaz |
|---|---|
| IP→MAC eşlemesi değişimi | Değişimin saldırgan kaynaklı olduğunu |
| Gateway MAC değişimi ve operatörün güvenilir referansıyla çelişki | Trafiğin gerçekten ele geçirildiğini |
| Aynı IP'yi kısa sürede birden fazla MAC'in duyurması (duplicate claim) | Saldırganın trafik içeriğine eriştiğini |
| Aynı MAC'in olağandışı sayıda IP ile ilişkilendirilmesi | |
| Hızlı MAC flapping (aynı IP için çok MAC dönüşümü) | |
| Gratuitous ARP ve isteği olmayan ARP yanıtı | |
| ARP hacim/paket patlaması (rate/burst) | |
| Gecikme anomalisi ve ARP+gecikme zaman korelasyonu | |

**Yanlış pozitif kaynakları** (meşru sebepler): DHCP/interface değişimi, VM/container ağ değişimi, router reboot/failover, load balancer/proxy, cihaz değişimi. Bu yüzden tek seferlik MAC değişimi **DÜŞÜK/ORTA** seviyededir; KRİTİK yalnızca güven-çelişkisi veya çoklu sinyal birikiminde verilir.

**Yanlış negatif kaynakları:** izleme başlamadan önce yapılmış poisoning (güvenilir referans verilmedikçe tespit edilemez), unicast ARP yanıtlarının switch üzerinden görünmemesi, ağ geçidi MAC'inin hiç değişmediği saldırı varyantları.

## Teknik mimari

```text
                    VESPERGUARD
                          │
              ┌───────────┴───────────┐
              │                       │
        ARP SENSÖRÜ             GECİKME SENSÖRÜ
              │                       │
   IP→MAC gözlem + metadata   Periyodik ICMP ölçümü
   (op, gratuitous, Ether≠ARP)        │
              │                 Medyan + MAD eşiği
              ▼                       │
      SIGNAL BİRİKİMİ          GECİKME ANOMALİSİ
   (değişim, flapping, dup,          │
    gratuitous, unsolicited,         │
    rate/burst, trusted mismatch)    │
              │                       │
              ▼                       ▼
        RISK SKORLAMA  ◄──── OLAY KORELASYONU
   risk_score 0-100, güven 0-1,   (correlated_sensors artışı)
   sinyal listesi                       │
              │                  ┌──────┴──────┐
              ▼                  ▼             ▼
        ÖNEM SEVİYESİ        SQLite (WAL)   Terminal
        INFO..CRITICAL            │
                                  ▼
                               JSONL
```

## Risk skoru ve açıklanabilirlik

Her ARP olayı şu yapıyla üretilir:

```json
{
  "severity": "high",
  "risk_score": 87,
  "confidence": 0.9,
  "signals": [
    {"name": "trusted_gateway_mismatch", "weight": 45, "detail": "..."},
    {"name": "gateway_mac_change", "weight": 35, "detail": "..."},
    {"name": "unsolicited_arp_reply", "weight": 20, "detail": "..."}
  ],
  "sufficient_baseline": true
}
```

- `risk_score`: sinyal ağırlıklarının toplamı (0-100, negatif zayıflatıcılar dahil).
- `confidence`: sinyal sayısı, güvenilir referans varlığı ve temel bilgi yeterliliğinden türetilen 0.0-1.0 arası güven. **Güvenilir referans yoksa güven düşürülür ve `insufficient_baseline` sinyali eklenir.**
- Önem seviyesi eşikleri: `<20 INFO`, `<40 LOW`, `<60 MEDIUM`, `<80 HIGH`, `≥80 CRITICAL`.

### Sinyal kataloğu

| Sinyal | Ağırlık | Anlamı |
|---|---|---|
| `trusted_gateway_mismatch` | +45 | Gateway MAC'i operatörün verdiği güvenilir referansla çelişiyor (en güçlü tek sinyal) |
| `trusted_mapping_mismatch` | +40 | Herhangi bir IP'nin güvenilir eşlemesi çelişiyor |
| `gateway_mac_change` | +35 | Ağ geçidi MAC'i değişti |
| `duplicate_ip_claim` | +40 | Aynı IP aktif olarak iki MAC tarafından duyuruluyor |
| `rapid_mac_flapping` | +25..45 | Aynı IP kısa sürede çok fazla MAC arasında dönüyor |
| `gratuitous_arp` | +20 | Değişim gratuitous ARP duyurusuyla geldi |
| `unsolicited_arp_reply` | +20 | İsteği olmayan ARP yanıtı (warmup sonrası) |
| `mac_claiming_multiple_ips` | +25 | Bir MAC olağandışı sayıda IP alıyor |
| `arp_rate_anomaly` | +15 | ARP hacim patlaması |
| `latency_anomaly` | +20 | Korelasyona giren gecikme anomalisi |
| `latency_trend` | +12 | Ardışık gecikme anomalileri (trend) |
| `correlated_sensors` | +15 | ARP ve gecikme sensörleri aynı pencerede anlaştı |
| `insufficient_baseline` | +10 | Güvenilir referans yok (güven de düşürülür) |
| `transient_change` | −20 | Eski MAC hızla geri döndü (reboot/failover olasılığı) |

Ağırlıklar `vesperguard/config.py` içinde toplanır; kod değişikliği olmadan ayarlanabilir.

## Güven modeli

Güç, üç ayrı katmanla açıkça tanımlanır:

1. **trusted mapping (güvenilir eşleme):** Yalnızca operatörün bağımsız bir kaynaktan (yönlendirici arayüzü, cihaz etiketi, ağ yöneticisi) doğruladığı `--expected-gateway-mac` değeri. Şüpheli ARP önbelleğinden kopyalanamaz. En yüksek tespit güveni bu katmanda üretilir.
2. **learned baseline (öğrenilmiş temel):** İzleme başladıktan sonra ilk görülen MAC. **"İlk görülen MAC kesin doğrudur" varsayımı yoktur**: bu katmandan üretilen gateway değerlendirmeleri `insufficient_baseline` sinyali taşır ve güven çarpanla düşürülür.
3. **observed mapping (gözlenen eşleme):** Çalışma anındaki mevcut IP→MAC tablosu; değişimler bu tablo üzerinden yakalanır.

Güvenilir referans verilmeden izlemeye başlanırsa: izleme sırasındaki gateway MAC değişimleri yakalanabilir, fakat (a) izleme öncesi poisoning kaçar, (b) risk skorları ORTA ile sınırlı kalır ve güven düşük raporlanır.

## Sensörler ve korelasyon

### ARP sensörü

Yalnızca ARP paketleri dinlenir (`filter="arp"`, `store=False` — bellekte paket birikmez). Her paketten doğrulanmış gönderici eşlemesi ve davranışsal metadata çıkarılır (`network.extract_arp_details`):

- Geçerli IPv4 sender-IP ve unicast MAC zorunludur; probe (0.0.0.0/8), multicast/broadcast MAC, loopback ve IPv6 metinleri elenir.
- Opcode (istek/yanıt), gratuitous ARP işareti (`psrc == pdst`) ve Ethernet kaynağı ile ARP `hwsrc` çelişkisi sinyal üretimine taşınır.
- Durum sınırlıdır (varsayılan 10.000 IP, MAC başına 64 geçmiş kaydı); uzun süreli monitörde bellek büyümez.

### Gecikme sensörü

Sabit eşik yerine medyan + MAD tabanlı adaptif eşik kullanılır:

```text
eşik = baseline + max(3 × MAD, baseline'ın %75'i, 15 ms)
```

Tekil sıçramalar baseline'ı kirletmez; **ardışık anomaliler** `latency_trend` sinyaliyle korelatöre taşınır. Gecikme ölçümü ICMP echo + gerekiyorsa ARP komşu çözümlemesi ile yapılır; bu pasif izlemeye göre tek aktif adımdır ve ağ durumunu değiştirmez.

### Korelasyon

`EventCorrelator`, olayları yalnızca ağ kapsamı ilişkili olduğunda (aynı IP veya gateway'in yönlendirdiği hedef) varsayılan 30 saniyelik pencerede eşleştirir. Bağımsız sensör anlaşması `correlated_sensors` (+15) sinyaliyle skora yansır; aynı kapsam için 30 saniyelik soğutma süresi alarm yağmurunu önler. Korelasyon olayları ayrı tabloya yazılır ve `--correlation-window` ile ayarlanır.

## Önem seviyeleri

| Seviye | Anlam |
|---|---|
| `INFO` (BİLGİ) | Anomali yok / bilgilendirme |
| `LOW` (DÜŞÜK) | Tek başına meşru olabilecek değişim |
| `MEDIUM` (ORTA) | İncelenmesi gereken anomali; doğrulanmamış gateway değişimi bu banttır |
| `HIGH` (YÜKSEK) | Güven-çelişkisi veya çoklu sinyal birikimi |
| `CRITICAL` (KRİTİK) | Güvenilir referansla çelişki veya güçlü çoklu-sinyal korelasyonu |

Önem seviyesi saldırının kesin gerçekleştiği anlamına gelmez; sinyal birikiminin risk seviyesini belirtir.

## Proje yapısı

```text
Anti-Spoofing/
├── README.md
├── README_EN.md
├── LICENSE
├── pyproject.toml
├── requirements.txt
├── .github/workflows/ci.yml
├── vesperguard/
│   ├── __init__.py
│   ├── __main__.py
│   ├── benchmark.py        # sentetik benchmark (TP/TN/FP/FN, F1, FPR/FNR)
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
    ├── test_benchmark.py
    ├── test_cli.py
    ├── test_correlation.py
    ├── test_database.py
    ├── test_detector.py
    ├── test_detector_signals.py
    ├── test_lab.py
    ├── test_network.py
    ├── test_scenarios.py
    ├── test_scoring.py
    └── test_validation.py
```

## Gereksinimler

- Python 3.10+
- Scapy
## Gereksinimler

- Python 3.10+
- Scapy
- Paket dinleme yetkisi (yalnızca `monitor` için; root/admin gerektiren tek işlem paket yakalamadır)
- Linux/macOS veya Windows'ta ARP paketlerini yakalamak için Npcap gereklidir
- SQLite Python standart kütüphanesindedir; ayrı sunucu kurulmaz.

## Kurulum

```bash
git clone https://github.com/M0rphy2020/Anti-Spoofing.git
cd Anti-Spoofing

python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -e ".[dev]"
```

Windows:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -e ".[dev]"
```

**Windows ARP izleme gereksinimi:** Scapy'nin ARP paketlerini dinleyebilmesi için [Npcap](https://npcap.com/#download) kurulu olmalıdır. Scapy'nin kurulum belgesi, Npcap kurulumunda WinPcap compatibility mode seçeneğinin kapalı bırakılmasını önerir. Kurulumdan sonra yeni bir terminal açın ve VesperGuard'ı yönetici olarak çalıştırın. Npcap yoksa ARP izleme başlayamaz; yalnızca Layer-3 gecikme ölçümüne geri dönmek tam izleme yerine geçmez.

## Kullanım

Tüm komutlar `python -m vesperguard <komut>` veya kurulduysa `vesperguard <komut>` biçiminde çalışır. Çıkış kodları: `0` başarılı, `1` kontrollü çalıştırma hatası, `2` kullanım/yetki hatası, `130` kullanıcı kesmesi.

### Ortam bilgisi

```bash
python -m vesperguard info [--interface eth0] [--json]
```

Arayüz, yerel IP, ağ geçidi ve gateway MAC'ini gösterir. MAC çıktısı **"gözlenen (bağımsız doğrulanmamış)"** olarak etiketlenir — güven referansı değildir.

### Ağa dokunmayan demo

```bash
python -m vesperguard demo
```

Normal gecikme örnekleri, gecikme sıçraması ve gateway MAC değişimini risk skoru/sinyal listesiyle gösterir. Paket gönderilmez, dinlenmez.

### Yerel senaryo suite'i (Lab)

```bash
python -m vesperguard lab [--json] [--output data/lab_report.json]
```

14 sentetik senaryoyu gerçek tespit hattından geçirir ve beklentilerle karşılaştırır (bkz. [Senaryolar](#senaryolar)).

### Gerçek ağ izleme

```bash
# Ortam kontrolü
python -m vesperguard info

# Temiz izleme (paket dinleme yetkisi gerekir)
sudo python -m vesperguard monitor

# Güvenilir referansla (önerilen): MAC'i bağımsız bir kaynaktan doğrulayıp verin
sudo python -m vesperguard monitor --expected-gateway-mac 02:11:22:33:44:55

# Yaygın seçenekler
sudo python -m vesperguard monitor \
  --interface eth0 \
  --database data/vesperguard.db \
  --latency-target 1.1.1.1 \
  --latency-interval 5 \
  --correlation-window 30 \
  --no-latency \
  --risk-threshold 40 \
  --max-events 100000 \
  --diagnostic \
  --verbose \
  --quiet \
  --json
```

- `--risk-threshold N`: konsol uyarısı için minimum risk skoru. **Tüm olaylar yine veritabanına yazılır.**
- `--quiet`: yalnızca eşiği geçen olaylar ve hatalar.
- `--json`: olaylar tek satır JSON olarak yazdırılır (panel kapanır); SIEM/parse senaryoları için.
- `--verbose`: olay başına sinyal listesi stderr'e yazılır.
- `--max-events`: tablo başına saklanan olay sınırı (varsayılan 100.000; eskiler silinir).

Panelde canlı sayaçlar (ARP paketleri, eşleşmeler, anomaliler, korelasyonlar, son risk skoru) görünür. Paket sayısı artıyor ama eşleşme/anomali yoksa dinleme çalışıyor ancak trafik MAC değişimi üretmiyor demektir; paket sayısı sıfırsa arayüz/yetki/Npcap yapılandırması incelenmelidir.

### Olay dışa aktarma

```bash
python -m vesperguard export --database data/vesperguard.db --output olaylar.jsonl
```

Zaman sıralı JSONL yazar; veritabanı belleğe yüklenmeden akıtılır.

### Benchmark

```bash
python -m vesperguard benchmark [--thresholds 40,50,60,70,80] [--json] [--output data/benchmark.json]
```

## Senaryolar

Sentetik zaman çizelgeleri gerçek tespit hattından geçirilir (`vesperguard/scenarios.py`). Gerçek paket gönderilmez; ağa dokunulmaz.

| Senaryo | Etiket | Beklenti |
|---|---|---|
| NORMAL_NETWORK | negatif | olay yok, INFO |
| GATEWAY_MAC_CHANGE | pozitif | MEDIUM, `gateway_mac_change` + `insufficient_baseline`, güven ≈0.44 |
| NON_GATEWAY_MAC_CHANGE | negatif | LOW, yalnız `mac_change` |
| RAPID_MAC_FLAPPING | pozitif | HIGH, `rapid_mac_flapping` |
| GRATUITOUS_ARP_ANOMALY | pozitif | HIGH..CRITICAL, `gratuitous_arp` |
| ARP_BURST | pozitif | HIGH..CRITICAL, `arp_rate_anomaly` |
| DUPLICATE_IP | pozitif | HIGH..CRITICAL, `duplicate_ip_claim` |
| LATENCY_SPIKE | negatif | ARP göstergesi yok (ayrı sensör kanalı) |
| ARP_PLUS_LATENCY_CORRELATION | pozitif | CRITICAL, `correlated_sensors` |
| BENIGN_NETWORK_RECONFIGURATION | negatif | olay yok |
| ROUTER_RESTART | negatif | olay yok (aynı MAC ile dönüş) |
| NOISY_WIFI | negatif | adaptif eşik sayesinde yanlış alarm yok |
| INSUFFICIENT_BASELINE | negatif | MEDIUM ama düşük güven (güvenilir referans yok) |
| MULTIPLE_SIMULTANEOUS_ANOMALIES | pozitif | CRITICAL, ≥6 sinyal, güven ≥0.85 |

## Benchmark sonuçlarının yorumlanması

`vesperguard benchmark` **tamamen sentetik** bir veri kümesi kullanır. Çıktı şuna benzer:

```text
eşik |  TP  TN  FP  FN |   prec recall     F1    FPR    FNR
------------------------------------------------------------------
  40 |   7   6   1   0 |  0.875  1.000  0.933  0.143  0.000
  50 |   6   7   0   1 |  1.000  0.857  0.923  0.000  0.143
  60 |   6   7   0   1 |  1.000  0.857  0.923  0.000  0.143
  70 |   5   7   0   2 |  1.000  0.714  0.833  0.000  0.286
  80 |   5   7   0   2 |  1.000  0.714  0.833  0.000  0.286
```

**Bu sayılar gerçek dünya doğruluğu TEMSİL ETMEZ.** Yalnızca iki şeyi gösterir:

1. **Eşik davranışı:** düşük eşik (40) tüm pozitifleri yakalar ama doğrulanmamış gateway değişimini (negatif etiketli) yanlış pozitif sayar; yüksek eşik (50-60) yanlış pozitifi sıfırlar ama güvenilir referanssız gateway değişimini gözden kaçırır (FN). Bu, güvenilir referansın (`--expected-gateway-mac`) neden önerildiğinin nicel karşılığıdır.
2. **Sınıf dengesi ve determinizm:** küme 14 senaryodur (7P/7N), rastgelelik içermez; eşik değişiminin etkisi tekrarlanabilir biçimde ölçülür.

Gerçek dünya performansı için kendi ağ ortamınızda etiketlenmiş olay verisiyle değerlendirme yapılmalıdır.

## İki bilgisayarlı güvenli Lab Mode

Lab Mode, tespit/korelasyon hattını iki bilgisayar üzerinden doğrular. PC-2 gerçek ARP zehirleme veya MITM trafiği üretmez; yalnızca önceden tanımlı, sentetik olay senaryolarını TCP üzerinden gönderir.

```text
PC-2 — Lab Client  ── kontrollü JSON olayları ──>  PC-1 — Lab Server
                                                        │
                                                        ├── 14 senaryo / tespit hattı
                                                        └── lab_report.json
```

PC-1:

```powershell
python -m vesperguard lab-server [--port 8765] [--output data/lab_report.json]
```

PC-2:

```powershell
python -m vesperguard lab-client --server 192.168.1.100 [--port 8765]
```

İstekler boyut sınırıyla (8 KiB), soket zaman aşımı ve eşzamanlı istemci sınırıyla (8) korunur. Tek bilgisayarda aynı suite `python -m vesperguard lab` ile çalışır.

## Savunma sınırları ve güvenlik

VesperGuard **ARP spoofing saldırısı gerçekleştirmez**, sahte ARP paketi üretmez, MITM başlatmaz, kullanıcı trafiğinin payload'ını kaydetmez ve kimlik bilgisi toplamaz. Görevi gözlemlemek, anomalileri açıklanabilir riskle sınıflandırmak ve kayıt altına almaktır.

Uygulama güvenliği notları:

- Paket ayrıştırma savunmacıdır: `haslayer`/tip kontrolleri, regex ile MAC doğrulama, `ipaddress` ile IPv4 doğrulama; ayrıştırma istisnaları sessizce filtrelenir (traceback yok).
- Olay mesajları yalnızca normalize edilmiş MAC/IP değerlerinden kurulur (log-injection girdi yüzeyi dardır).
- SQLite erişimi parametreli sorgularla yapılır (injection yok); alt sistem çağrısı yalnızca `arp -a` okumasıdır ve argv listesiyle çalışır (shell yok).
- Tüm durum kapasiteleri sınırlıdır (IP/MAC takip tabloları, korelasyon geçmişi, DB satır sayısı) — kaynak tükenmesi ve sınırsız kuyruk yok.
- Yetki yalnızca `monitor` paket yakalama için gerektiğinde istenir; `info`, `demo`, `lab`, `benchmark`, `export` yetki gerektirmez.

## Hata yönetimi

Program beklenmedik durumlarda traceback basıp ölmez; kontrollü mesaj ve çıkış kodu üretir: arayüz yok, gateway çözülememe, yetki yok, Scapy/veritabanı hataları (bozuk DB dahil), geçersiz CLI argümanları, ağ kopması, gecikme ölçüm hataları (sensör çalışmayı sürdürür), zaman aşımları.

## Test

```bash
pytest                                  # tüm suite (ağdan bağımsız)
python -m compileall vesperguard tests  # sözdizimi kontrolü
python -m vesperguard lab               # 14 senaryoluk yerel suite
python -m vesperguard benchmark         # sentetik benchmark
```

Testler deterministik, izole ve hızlıdır; ağ bağımlı işlemler (gateway keşfi, paket yakalama) mock'lanır ve birim testlerden ayrı tutulur. Kapsam: baseline/MAC davranışı, tüm sinyaller, skorlama eşikleri, korelasyon penceresi/soğutma/sınırı, DB migration/sınır/dedupe/WAL, senaryo beklentileri, benchmark metrikleri, CLI argüman doğrulama.

## Lisans

MIT Lisansı.
```
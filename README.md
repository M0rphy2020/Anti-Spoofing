# VesperGuard

**VesperGuard**, yerel ağlarda gerçekleşebilen aktif sniffing ve ARP tabanlı sahte yönlendirme/anomali risklerine karşı son kullanıcı cihazında çalışan, altyapıdan bağımsız bir uç nokta güvenlik sensörüdür.


## Teknik mimari

```text
                    VESPERGUARD
                         │
              ┌──────────┴──────────┐
              │                     │
         ARP SENSÖRÜ            GECİKME SENSÖRÜ
              │                     │
       IP → MAC gözlemi       Periyodik ICMP ölçümü
              │                     │
       MAC değişimi?          Baseline oluştur
              │                     │
              ▼               İstatistiksel eşik
       ARP ANOMALİSİ                │
              │               GECİKME ANOMALİSİ
              └──────────┬──────────┘
                         │
                  OLAY KORELASYONU
                         │
                 ┌───────┴────────┐
                 │                │
              SQLite          Terminal
                 │
                 ▼
              JSONL
```

### 1. Ağ keşfi

Başlangıçta Scapy üzerinden aktif ağ arayüzü, yerel IP ve varsayılan ağ geçidi belirlenir. Ağ geçidinin mevcut MAC adresi ayrıca ARP sorgusuyla alınarak başlangıç güven profiline dahil edilir.

### 2. ARP gözlemleme

Sensör yalnızca ARP paketlerini dinler. Her gözlem IP adresi, MAC adresi, arayüz ve zaman damgasıyla işlenir.

Aynı IP daha önce başka bir MAC ile görülmüşse olay oluşturulur. Özellikle ağ geçidi eşleşmesinin değişmesi kritik seviyede işaretlenir.

Bu, ARP spoofing/poisoning davranışının güçlü bir göstergesidir; ancak tek başına gerçek trafik yakalandığının matematiksel kanıtı olarak yorumlanmaz.

### 3. Gecikme sensörü

Sensör sabit bir eşik kullanmak yerine önce normal ağ davranışını öğrenir. Baseline için medyan, dağılım için medyan mutlak sapma (MAD) kullanılır.

Anomali eşiği:

```text
baseline + max(3 × MAD, baseline'ın %75'i, 15 ms)
```

şeklinde belirlenir. Böylece tekil yüksek gecikmeler baseline'ı kolayca bozmaz.

### 4. Eşzamanlı çalışma

ARP dinleme ve gecikme ölçümü birbirini bloklamaz. Python `threading` kullanılarak ARP paket sensörü ve gecikme sensörü eşzamanlı çalıştırılır.

### 5. Olay kayıt sistemi

ARP ve gecikme olayları SQLite'a kalıcı olarak yazılır. Her olay zaman damgası, önem seviyesi ve tespit bağlamıyla saklanır. JSONL dışa aktarma ile olaylar daha sonra analiz edilebilir.

## Önem seviyesi

| Seviye | Anlam |
|---|---|
| `BİLGİ` | Normal durum veya bilgilendirici olay |
| `UYARI` | İncelenmesi gereken ARP/gecikme anomalisi |
| `KRİTİK` | Ağ geçidi MAC değişimi veya çok yüksek gecikme sıçraması gibi güçlü sinyal |

Önem seviyesi saldırının kesin olarak gerçekleştiği anlamına gelmez; sensörün elde ettiği sinyalin risk seviyesini belirtir.

## Proje yapısı

```text
Anti-Spoofing/
├── README.md
├── README_EN.md
├── LICENSE
├── pyproject.toml
├── requirements.txt
├── .gitignore
├── vesperguard/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py
│   ├── config.py
│   ├── database.py
│   ├── demo.py
│   ├── detector.py
│   ├── latency.py
│   ├── models.py
│   └── network.py
└── tests/
    ├── test_database.py
    └── test_detector.py
```

## Gereksinimler

- Python 3.10+
- Scapy
- Paket dinleme yetkisi
- Linux/macOS veya uygun Windows ağ sürücüsü
- Windows'ta gerektiğinde Npcap

SQLite Python standart kütüphanesinin parçasıdır; ayrıca veritabanı sunucusu kurulması gerekmez.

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

## Kullanım

### Gerçek ağ kullanmadan demo

Üç bilgisayarınız olmasına gerek yok. Tespit motorunu tek bilgisayarda, gerçek ARP trafiğine müdahale etmeden sentetik verilerle deneyebilirsiniz:

~~~bash
python -m vesperguard demo
~~~

Demo; normal gecikme örnekleri, gecikme sıçraması ve ağ geçidi MAC değişimi senaryolarını çalıştırır. Gerçek paket göndermez, ARP zehirleme yapmaz ve ağ trafiğini değiştirmez.

### Gerçek ağ izleme

Önce ağ ortamını kontrol edin:

```bash
python -m vesperguard info
```

İzleme:

```bash
sudo python -m vesperguard monitor
```

Belirli arayüz:

```bash
sudo python -m vesperguard monitor --interface eth0
```

Varsayılan olarak gecikme sensörü ağ geçidini hedef alır ve 5 saniyelik aralıklarla çalışır.

Özel hedef:

```bash
sudo python -m vesperguard monitor --latency-target 1.1.1.1
```

Ölçüm aralığını değiştirme:

```bash
sudo python -m vesperguard monitor --latency-interval 3
```

Yalnızca ARP izleme:

```bash
sudo python -m vesperguard monitor --no-latency
```

Olay dışa aktarma:

```bash
python -m vesperguard export --database data/vesperguard.db --output olaylar.jsonl
```

## Korelasyon motoru

ARP ve gecikme sensörleri artık yalnızca ayrı alarm üretmez. `EventCorrelator`, olayları varsayılan 30 saniyelik zaman penceresinde eşleştirir. Ağ geçidi MAC değişimi gibi kritik bir ARP anomalisi ile gecikme anomalisi aynı pencerede görülürse birleşik `KRİTİK` korelasyon olayı oluşturulur. Tekrarlayan aynı sinyallerin alarm yağmuruna dönüşmesini önlemek için korelasyon soğutma süresi uygulanır.

Korelasyon olayları SQLite'taki ayrı `correlation_events` tablosuna yazılır ve JSONL dışa aktarmaya dahil edilir. Pencere `--correlation-window` ile değiştirilebilir.

~~~bash
sudo python -m vesperguard monitor --correlation-window 30
~~~

Korelasyon, sniffing gerçekleştiğinin kesin kanıtı değildir; bağımsız sinyallerin birlikte görülmesini daha güçlü bir güvenlik anomalisi olarak sınıflandırır.

## Tespit mantığının önemli sınırı

VesperGuard'ın amacı sniffing riskini **tespit etmeye yardımcı olmaktır**; ağ üzerinden veri yakalandığını tek başına kanıtlamak değildir.

Doğal ağ yoğunluğu, Wi-Fi koşulları, ağ geçidinin yeniden başlaması veya meşru ARP değişimleri de anomaliler üretebilir. Bu nedenle çıktı **inceleme gerektiren güvenlik anomalisi** olarak değerlendirilmelidir.

Özellikle ağ geçidi MAC değişimi ile aynı zaman aralığında yüksek gecikme görülmesi, tek başına gecikme artışından daha anlamlı bir olay korelasyonu oluşturur.

## Savunma sınırları

VesperGuard ARP spoofing saldırısı gerçekleştirmez, sahte ARP paketi üretmez, MITM saldırısı başlatmaz, kullanıcı trafiğinin payload içeriğini kaydetmez ve kimlik bilgisi toplamaya çalışmaz.

Programın görevi **gözlemlemek, anomalileri sınıflandırmak ve kayıt altına almaktır.**

## Test

```bash
pytest
```

Python sözdizimi kontrolü:

```bash
python -m compileall vesperguard tests
```

Testler ARP baseline'ını, MAC değişimini, gateway değişimini, gecikme baseline'ını, gecikme sıçramasını, korelasyon penceresini ve korelasyon dışı olayları kapsar.

## Lisans

MIT Lisansı.
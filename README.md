# VesperGuard

**VesperGuard**, yerel ağlarda gerçekleşebilen aktif sniffing ve ARP tabanlı sahte yönlendirme/anomali risklerine karşı son kullanıcı cihazında çalışan, altyapıdan bağımsız bir uç nokta güvenlik sensörüdür.

Proje, **Free2Wins – 2026 Takımlar Dönemi Ön Değerlendirme Raporu (ÖDR)**'de tanımlanan fikir temel alınarak geliştirilmiştir. ÖDR'nin temel yaklaşımı; aktif sniffing riskini ağ gecikmelerindeki anormallikler ve saldırgan makineden gözlemlenen ARP verileri üzerinden belirlemek, kurumsal switch güvenlik mekanizmalarına ihtiyaç duymadan korumayı doğrudan endpoint'e taşımaktır.

## Projenin amacı

Sniffing, ağ üzerinden geçen veri trafiğinin yazılım veya donanım kullanılarak izlenmesi ve kopyalanmasıdır. ÖDR'de problem aktif ve pasif sniffing olarak ele alınmış ve VesperGuard'ın özellikle **aktif sniffing riskini internet/ağ gecikmelerindeki değişimleri ve ARP yönlendirme anomalilerini inceleyerek tespit etmesi** hedeflenmiştir.

VesperGuard bu fikri tek bir ölçüme bağlı bırakmaz. İki bağımsız sensör aynı anda çalışır:

1. **ARP sensörü:** IP → MAC eşleşmelerindeki beklenmeyen değişimleri, özellikle varsayılan ağ geçidinin MAC değişimini takip eder.
2. **Gecikme sensörü:** ağ geçidine veya seçilen hedefe düzenli ICMP ölçümleri yapar, cihazın kendi ağ koşullarına göre baseline oluşturur ve istatistiksel olarak anlamlı gecikme sıçramalarını işaretler.

Bu iki sinyal aynı olay günlüğünde zaman damgasıyla tutulur. Böylece tek bir anlık gecikme veya tek bir ARP paketi yerine, zaman içindeki davranış incelenebilir.

## ÖDR'deki problem ve VesperGuard yaklaşımı

ÖDR'de vurgulanan temel problem, kullanıcının cihazındaki veri akışının başka bir kişi tarafından izlenmesi/kopyalanmasıdır. Rapor, ARP'nin kimlik doğrulama mekanizması olmayan eski bir protokol olmasından kaynaklanan yerel ağ güvenliği zafiyetini ve kurumsal ağlarda DHCP Snooping + DAI gibi merkezi mekanizmaların kullanılabildiğini; ancak ev ağları, ortak Wi-Fi ortamları ve düşük bütçeli KOBİ altyapılarında aynı korumanın her zaman bulunmadığını belirtmektedir.

VesperGuard'ın mimari tercihi bu nedenle **altyapı bağımsız endpoint güvenliğidir**. Ağın güvenilir olduğu varsayılmaz; istemci kendi bulunduğu ağdaki ARP ve gecikme davranışını gözlemleyerek anomali üretir.

ÖDR'de ayrıca S-ARP gibi kriptografik ARP alternatiflerinin düşük kapasiteli/legacy cihazlarda oluşturabileceği işlem yükü ve geriye dönük uyumluluk problemlerine değinilmiştir. VesperGuard bu protokolü değiştirmek yerine mevcut ARP altyapısını izleyen hafif bir savunma katmanı oluşturur.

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

ÖDR'deki gecikme tabanlı tespit fikri doğrudan çekirdek mimariye dahil edilmiştir.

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

Testler ilk ARP baseline'ı, MAC değişimini, gateway değişimini, gecikme baseline'ını, gecikme sıçramasını, SQLite kalıcılığını ve JSONL dışa aktarmayı kapsar.

## ÖDR ile teknik uyum

Bu uygulama, Free2Wins ÖDR'sinde tanımlanan temel proje yaklaşımını doğrudan yazılıma taşır:

- **Problem:** Sniffing nedeniyle ağ üzerinden geçen verilerin izlenmesi/kopyalanması riski.
- **Ana hedef:** Aktif sniffing riskini ağ gecikmelerindeki değişimler üzerinden fark edebilmek.
- **Yerel ağ sinyali:** Saldırgan makineden elde edilen ARP verileriyle sahte yönlendirme davranışını belirlemek.
- **Mimari:** Güvenlik mekanizmasını ağ cihazlarından endpoint'e taşımak.
- **Maliyet yaklaşımı:** Özel güvenlik donanımı yerine yazılım tabanlı ve hafif bir sensör.
- **Teknoloji:** Python, Scapy, threading ve SQLite merkezli uygulama.

ÖDR'nin uygulanabilirlik bölümünde Scapy, threading, ctypes, os, sqlite, datetime, sys ve time kütüphaneleri belirtilmiştir. Bu sürümde ağ gözlemleme, eşzamanlı çalışma, zaman ölçümü, SQLite kayıt katmanı ve platforma göre yönetici/root yetkisi kontrolü gerçek kod olarak uygulanmıştır.

## Takım

**Free2Wins**

- Yusuf Selim Kök
- Abdullah Enes Gülerli
- Yağız Efe İplikçioğlu

## Lisans

MIT Lisansı.
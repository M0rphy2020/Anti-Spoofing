# VesperGuard

[![CI](https://github.com/M0rphy2020/Anti-Spoofing/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/M0rphy2020/Anti-Spoofing/actions/workflows/ci.yml)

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

Başlangıçta Scapy üzerinden ağ arayüzü, yerel IP ve ağ geçidi belirlenir. İşletim sisteminin ARP önbelleğinden alınan MAC yalnızca gözlenen başlangıç referansıdır; bağımsız olarak doğrulanmış bir güven kaynağı sayılmaz. Güvenilir bir MAC adresini yönlendirici yönetim arayüzü, cihaz etiketi veya ağ yöneticisi gibi ayrı bir kaynaktan doğrulayabiliyorsanız `--expected-gateway-mac` ile sağlayabilirsiniz.

### 2. ARP gözlemleme

Sensör yalnızca ARP paketlerini dinler. Her gözlem IP adresi, MAC adresi, arayüz ve zaman damgasıyla işlenir.

Geçerli bir IPv4 sender-IP ve unicast MAC içeren ARP isteği/yanıtı işlenir. Problar (0.0.0.0) ve geçersiz/multicast MAC eşleşmeleri tespit tablosuna alınmaz. Aynı IP farklı MAC ile görülürse olay oluşturulur. Operatör tarafından doğrulanmış eşleşmeler, ilk paket geldiğinde dahi karşılaştırılır; ağ geçidi uyuşmazlığı kritik işaretlenir.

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
│   ├── correlation.py
│   ├── database.py
│   ├── demo.py
│   ├── detector.py
│   ├── lab.py
│   ├── latency.py
│   ├── models.py
│   ├── network.py
│   ├── privileges.py
│   └── validation.py
└── tests/
    ├── synthetic/
    │   └── test_detection_pipeline.py
    ├── test_cli.py
    ├── test_database.py
    ├── test_detector.py
    ├── test_lab.py
    └── test_network.py
```

## Gereksinimler

- Python 3.10+
- Scapy
- Paket dinleme yetkisi
- Linux/macOS veya uygun Windows ağ sürücüsü
- Windows'ta ARP paketlerini yakalamak için Npcap gereklidir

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

**Windows ARP izleme gereksinimi:** Scapy'nin ARP paketlerini dinleyebilmesi için [Npcap](https://npcap.com/#download) kurulu olmalıdır. Scapy'nin kurulum belgesi, Npcap kurulumunda WinPcap compatibility mode seçeneğinin kapalı bırakılmasını önerir. Kurulumdan sonra yeni bir terminal açın ve VesperGuard'ı yönetici olarak çalıştırın. Npcap yoksa ARP izleme başlayamaz; yalnızca Layer-3 gecikme ölçümüne geri dönmek tam izleme yerine geçmez.

## Kullanım

### Gerçek ağ kullanmadan demo

Üç bilgisayarınız olmasına gerek yok. Tespit motorunu tek bilgisayarda, gerçek ARP trafiğine müdahale etmeden sentetik verilerle deneyebilirsiniz:

~~~bash
python -m vesperguard demo
~~~

Demo; normal gecikme örnekleri, gecikme sıçraması ve ağ geçidi MAC değişimi senaryolarını çalıştırır. Gerçek paket göndermez, ARP zehirleme yapmaz ve ağ trafiğini değiştirmez.


### Tanılama modu

Gerçek ağ izleme sırasında uyarı gelmediğinde, sistemin gerçekten ARP paketlerini görüp görmediğini ve tespit hattının hangi aşamada olduğunu kontrol etmek için tanılama panelini kullanın:

```bash
python -m vesperguard monitor --diagnostic
```

Panelde ayrıca **ARP paketleri**, **ARP eşleşmeleri**, **latency ölçüm sayısı**, **baseline**, **anomaliler** ve **korelasyonlar** görünür. Örneğin ARP paket sayısı artıyor ancak ARP eşleşmesi/anomalisi oluşmuyorsa, dinleme çalışıyor fakat mevcut trafik bir MAC değişimi üretmiyor demektir. Paket sayısı da sıfırsa arayüz, yetki veya paket yakalama yapılandırması incelenmelidir.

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

Güvenilir başka bir kaynaktan doğrulanmış ağ geçidi MAC adresiyle izleme:

```bash
sudo python -m vesperguard monitor --expected-gateway-mac 02:11:22:33:44:55
```

Örnek MAC'i kendi ağındaki doğrulanmış değerle değiştir. Aynı şüpheli ARP önbelleğinden kopyalanan değer bağımsız bir güven referansı oluşturmaz. Bu seçenek, saldırgan eşleşmeyi izleme başlamadan önce değiştirmiş olsa bile farklı MAC gözlemini yakalamaya yardımcı olur.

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


## İki bilgisayarlı güvenli Lab Mode

Lab Mode, VesperGuard'ın ARP + gecikme korelasyonunu iki bilgisayar üzerinden doğrulamak için tasarlanmıştır. PC-1 üzerinde **Lab Server**, PC-2 üzerinde **Lab Client** çalışır. PC-2, gerçek ARP zehirleme veya MITM trafiği üretmez; yalnızca önceden tanımlı, sentetik güvenlik olaylarını TCP üzerinden PC-1'e gönderir. PC-1 bu olayları gerçek tespit/korelasyon mantığından geçirir ve otomatik JSON raporu üretir.

\`\`\`text
PC-2 — Lab Client  ── kontrollü JSON olayları ──>  PC-1 — Lab Server
                                                       │
                                                       ├── EventCorrelator
                                                       └── lab_report.json
\`\`\`

### PC-1: Lab Server

PC-1'de:

\`\`\`powershell
python -m vesperguard lab-server
\`\`\`

Varsayılan TCP portu \`8765\`'tir. Farklı port kullanmak için:

\`\`\`powershell
python -m vesperguard lab-server --port 8765 --output data/lab_report.json
\`\`\`

Windows Güvenlik Duvarı seçilen TCP portunda PC-2 bağlantısını engelliyorsa, yalnızca bu test için ilgili portu yerel laboratuvar ağında erişilebilir hale getirin.

### PC-2: Lab Client

PC-1'in yerel ağ adresini kullanarak:

\`\`\`powershell
python -m vesperguard lab-client --server 192.168.1.100
\`\`\`

Port farklıysa:

\`\`\`powershell
python -m vesperguard lab-client --server 192.168.1.100 --port 8765 --output data/lab_client_report.json
\`\`\`

İstemci test paketini gönderir, sunucunun oluşturduğu sonucu alır ve kendi tarafında JSON raporu saklar.

### Otomatik Lab senaryoları

| Senaryo | Beklenen sonuç |
|---|---|
| Tek başına latency anomalisi | Korelasyon yok |
| Normal istemci MAC değişimi + latency | \`UYARI\` |
| Gateway MAC değişimi + latency | \`KRİTİK\` |
| Korelasyon penceresi dışında olay | Korelasyon yok |

Rapor \`passed\`, \`passed_count\`, \`total_count\` ve her senaryonun beklenen/gerçek sonucunu içerir. Lab Mode gerçek ARP paketi göndermez, ağ yapılandırmasını değiştirmez ve uygulama payload'ı toplamaz.

### Tek bilgisayarda Lab Suite

İki bilgisayar gerektirmeden aynı senaryoları doğrulamak için:

\`\`\`powershell
python -m pytest tests/test_lab.py
\`\`\`

veya:

\`\`\`powershell
python tests/synthetic/test_detection_pipeline.py
\`\`\`

## Korelasyon motoru

ARP ve gecikme sensörleri artık yalnızca ayrı alarm üretmez. `EventCorrelator`, olayları varsayılan 30 saniyelik zaman penceresinde eşleştirir. Ağ geçidi MAC değişimi gibi kritik bir ARP anomalisi ile gecikme anomalisi aynı pencerede görülürse birleşik `KRİTİK` korelasyon olayı oluşturulur. Tekrarlayan aynı sinyallerin alarm yağmuruna dönüşmesini önlemek için korelasyon soğutma süresi uygulanır.

Korelasyon olayları SQLite'taki ayrı `correlation_events` tablosuna yazılır ve JSONL dışa aktarmaya dahil edilir. Pencere `--correlation-window` ile değiştirilebilir.

~~~bash
sudo python -m vesperguard monitor --correlation-window 30
~~~

Korelasyon yalnızca aynı IP'nin ARP değişimi ile o hedefin gecikme anomalisi arasında veya bilinen ağ geçidi değişimi ile yönlendirilmiş hedefin gecikme anomalisi arasında kurulur. Yalnızca zamansal yakınlıkla ilgisiz cihaz olaylarını birleştirmez. Bu yine de saldırının kanıtı değildir; yalnızca ilişkili sinyalleri öne çıkarır.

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
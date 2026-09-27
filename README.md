# VesperGuard

**VesperGuard**, yerel ağlarda ARP tabanlı yönlendirme sahteciliğini (ARP spoofing / ARP poisoning) uç noktada tespit etmeyi amaçlayan, Python ve Scapy tabanlı bir savunma aracıdır.

> Proje, Free2Wins takımının 2026 ÖDR raporundaki VesperGuard yaklaşımını yazılım düzeyinde çalışan, test edilebilir ve geliştirilebilir bir proje iskeletine dönüştürür. ÖDR'de projenin amacı aktif sniffing riskini ağ gecikmeleri ve ARP verileri üzerinden tespit etmek; uygulanabilirlik kısmında ise Scapy, threading, ctypes, os, sqlite, datetime, sys ve time kütüphanelerinden yararlanmak olarak açıklanmıştır.

## Özellikler

- Yerel ağ arayüzünü ve varsayılan ağ geçidini otomatik belirleme
- ARP trafiğini Scapy ile pasif olarak izleme
- Aynı IP adresi için farklı MAC adresleri görülmesini tespit etme
- Ağ geçidi için başlangıç güvenlik profili oluşturma
- Şüpheli ARP değişikliklerini olay olarak kaydetme
- SQLite ile kalıcı olay günlüğü
- İsteğe bağlı gecikme (latency) ölçümü
- JSONL biçiminde olay dışa aktarma
- Komut satırı arayüzü
- Ağ erişimi gerektirmeyen birim testleri
- Savunma amaçlı tasarım: paket üretmez, ARP zehirleme gerçekleştirmez

## Önemli teknik sınır

ARP protokolü tek başına bir cihazın kesin olarak "sniffing yaptığını" kanıtlamaz. VesperGuard'ın güvenilir biçimde tespit ettiği olay, aynı IP için beklenmeyen MAC değişimi gibi **ARP anomalileridir**. Bu nedenle proje çıktıları "şüpheli ARP sahteciliği" olarak değerlendirilmelidir; tek başına adli kanıt kabul edilmemelidir.

ÖDR'deki özgünlük yaklaşımı, güvenlik mekanizmasını ağ cihazlarından son kullanıcı uç noktasına taşımayı ve düşük maliyetli bir yazılım çözümü sunmayı hedeflemektedir. Bu repo bu yaklaşımı uç nokta sensörü biçiminde uygular.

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
│   ├── network.py
│   ├── models.py
│   └── latency.py
└── tests/
    ├── test_detector.py
    └── test_database.py
```

## Gereksinimler

- Python 3.10 veya üzeri
- Yönetici/root yetkisi (yerel ağ arayüzünü dinlemek için)
- Scapy
- Linux, macOS veya Windows üzerinde uygun ağ sürücüsü/yetkileri

Windows'ta paket yakalama için Npcap gerekebilir.

## Kurulum

### 1. Depoyu klonlayın

```bash
git clone https://github.com/M0rphy2020/Anti-Spoofing.git
cd Anti-Spoofing
```

### 2. Sanal ortam oluşturun

Linux/macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Windows:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
```

### 3. Bağımlılıkları kurun

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Geliştirme bağımlılıklarıyla:

```bash
pip install -e ".[dev]"
```

## Kullanım

Arayüz ve ağ geçidi bilgisini görmek:

```bash
python -m vesperguard info
```

Dinlemeyi başlatmak:

Linux/macOS:

```bash
sudo python -m vesperguard monitor
```

Windows yönetici terminali:

```powershell
python -m vesperguard monitor
```

Belirli bir arayüz seçmek:

```bash
sudo python -m vesperguard monitor --interface eth0
```

Veritabanı yolunu değiştirmek:

```bash
sudo python -m vesperguard monitor --database data/vesperguard.db
```

Gecikme ölçümünü açmak:

```bash
sudo python -m vesperguard monitor --latency
```

Olayları JSONL olarak dışa aktarmak:

```bash
python -m vesperguard export --database data/vesperguard.db --output olaylar.jsonl
```

## Nasıl çalışır?

1. VesperGuard yerel arayüzü ve varsayılan ağ geçidini belirler.
2. Başlangıçta mevcut ARP komşuluk bilgisi mümkün olduğunca alınır.
3. Ağ arayüzündeki ARP paketleri izlenir.
4. Bir IP için daha önce görülmemiş bir MAC adresi ortaya çıktığında olay oluşturulur.
5. Aynı IP'nin özellikle ağ geçidi rolündeki MAC adresi değişirse olay önem seviyesi yükseltilir.
6. Olay SQLite veritabanına kaydedilir.
7. İstenirse bağımsız latency ölçümleri olay bağlamına eklenebilir.

### Neden doğrudan "sniffing tespit edildi" demiyoruz?

Bir ağ kartının paketleri gözlemlemesi ile saldırganın trafik yakalaması aynı şey değildir. ARP spoofing, trafiğin yanlış cihaza yönlendirilmesini sağlayabilecek bir ağ manipülasyonudur; ancak paket yakalamanın kendisini kanıtlamaz. Bu nedenle yazılımın çıktısı teknik olarak **ARP anomalisine dayalı risk uyarısıdır**.

## Güvenlik modeli

VesperGuard aşağıdaki davranışları hedefler:

- Ağ geçidinin IP→MAC eşleşmesini izlemek
- IP→MAC eşleşmesindeki değişimleri zaman damgasıyla kaydetmek
- Aynı IP'nin birden fazla MAC tarafından ilan edilmesini görünür hale getirmek
- Kullanıcıya inceleme gerektiren olay üretmek

VesperGuard aşağıdaki davranışları gerçekleştirmez:

- ARP zehirleme yapmaz
- Sahte ARP paketleri göndermez
- Trafik yönlendirme veya MITM gerçekleştirmez
- Şifre kırma yapmaz
- Kullanıcı trafiğinin içeriğini kaydetmez

## Veritabanı

SQLite veritabanında olaylar tutulur. Temel olay alanları:

- zaman damgası
- IP adresi
- eski MAC adresi
- yeni MAC adresi
- arayüz
- olay türü
- önem seviyesi
- açıklama

Bu kayıt yapısı daha sonra grafik arayüz, raporlama veya merkezi log sistemleriyle genişletilebilir.

## Testler

Ağ erişimi gerektirmeyen testleri çalıştırmak için:

```bash
pytest
```

Statik kontrol:

```bash
python -m compileall vesperguard tests
```

## Geliştirme yol haritası

- [x] ARP anomali modeli
- [x] SQLite olay günlüğü
- [x] Scapy tabanlı sensör
- [x] Komut satırı arayüzü
- [x] Birim testleri
- [ ] Daha gelişmiş komşuluk doğrulama
- [ ] Sistem bildirimleri
- [ ] Web tabanlı izleme paneli
- [ ] Makine öğrenmesi destekli anomali sınıflandırması
- [ ] Kurumsal merkezi log/SIEM entegrasyonu

## ÖDR ile ilişki

ÖDR raporunda takım adı **Free2Wins**, proje adı ise sniffing problemine karşı önlem alma olarak verilmiştir. Rapor, VesperGuard'ın altyapıdan bağımsız bir uç nokta yaklaşımıyla ARP tabanlı anomalileri tespit etmesini ve kurumsal ağ cihazlarına bağımlı olmamasını özgünlük unsuru olarak açıklamaktadır. fileciteturn0file0L34-L38 fileciteturn0file0L53-L86

Raporda uygulanabilirlik için Scapy ve SQLite dahil çeşitli Python kütüphanelerinin kullanıldığı, saldırgan makineden elde edilen ARP kodları üzerinden tespit yapılmasının hedeflendiği belirtilmiştir. Projenin ilk testlere başladığı ve geliştirme aşamasında olduğu da raporda yer almaktadır. fileciteturn0file0L93-L105

## Takım

**Free2Wins**

- Yusuf Selim Kök
- Abdullah Enes Gülerli
- Yağız Efe İplikçioğlu

## Lisans

MIT Lisansı. Ayrıntılar için `LICENSE` dosyasına bakın.

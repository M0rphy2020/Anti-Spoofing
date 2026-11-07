# VesperGuard Güvenli Sentetik Testler

Bu klasör yalnızca VesperGuard'ın tespit ve korelasyon mantığını test etmek içindir.

Bu testler gerçek ağ trafiği üretmez. ARP paketi göndermez, paket enjeksiyonu yapmaz ve ağ yapılandırmasını değiştirmez. Tüm olaylar Python nesneleri olarak bellekte oluşturulur.

Çalıştırmak için proje kök dizininden:

```
python tests/synthetic/test_detection_pipeline.py
```

Beklenen sonuçlar:

- Tek başına gecikme anomalisi: ORTA (ayrı sensör kanalı; ARP göstergesi değildir)
- Normal cihazın MAC değişimi: DÜŞÜK
- Cihaz MAC değişimi + gecikme korelasyonu: ORTA
- Gateway MAC değişimi (öğrenilmiş baseline, güvenilir referans yok): ORTA + `insufficient_baseline` (düşük güven)
- Gateway MAC değişimi + gecikme korelasyonu: KRİTİK
- Korelasyon penceresi dışındaki olaylar: korelasyon yok

Daha kapsamlı 14 senaryoluk suite için: `python -m vesperguard lab` (bkz. `vesperguard/scenarios.py`).

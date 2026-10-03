# VesperGuard Güvenli Sentetik Testler

Bu klasör yalnızca VesperGuard'ın tespit ve korelasyon mantığını test etmek içindir.

Bu testler gerçek ağ trafiği üretmez. ARP paketi göndermez, paket enjeksiyonu yapmaz ve ağ yapılandırmasını değiştirmez. Tüm olaylar Python nesneleri olarak bellekte oluşturulur.

Çalıştırmak için proje kök dizininden:

python tests/synthetic/test_detection_pipeline.py

Beklenen sonuçlar:

- Tek başına latency anomalisi: UYARI
- Normal cihazın MAC değişimi + latency: UYARI
- Gateway MAC değişimi + latency: KRİTİK
- Korelasyon penceresi dışındaki olaylar: korelasyon yok

"""VesperGuard için tamamen güvenli, ağdan bağımsız sentetik uçtan uca test.

Bu dosya gerçek ARP paketleri üretmez ve herhangi bir ağ arayüzüne erişmez.
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

# Dosya doğrudan `python tests/synthetic/test_detection_pipeline.py` ile
# çalıştırıldığında proje kökünü Python import yoluna ekle.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from vesperguard.correlation import EventCorrelator
from vesperguard.detector import ArpDetector
from vesperguard.latency import LatencyDetector
from vesperguard.models import ArpObservation, LatencyEvent, LatencySample, Severity

GATEWAY = "192.168.1.1"
CLIENT = "192.168.1.10"


def observation(ip: str, mac: str, timestamp: datetime) -> ArpObservation:
    return ArpObservation(ip, mac, "synthetic-test", timestamp)


def run() -> int:
    base = datetime.now(timezone.utc)

    print("=" * 64)
    print("VESPERGUARD - GÜVENLİ SENTETİK TEST")
    print("=" * 64)
    print("Gerçek ağ kullanılmıyor.")
    print("ARP paketi gönderilmiyor.")
    print("Hiçbir ağ ayarı değiştirilmiyor.")
    print()

    latency_detector = LatencyDetector(GATEWAY, window=10, warmup=5)
    for value in (10.0, 10.2, 9.8, 10.1, 10.0):
        latency_detector.observe(LatencySample(GATEWAY, value, base))

    latency_event = latency_detector.observe(
        LatencySample(GATEWAY, 40.0, base + timedelta(seconds=1))
    )
    assert latency_event is not None
    assert latency_event.severity == Severity.UYARI
    print("[1/4] Tek başına latency spike       -> UYARI")

    arp_detector = ArpDetector()
    arp_detector.observe(observation(CLIENT, "aa:bb:cc:dd:ee:ff", base))
    client_arp = arp_detector.observe(
        observation(CLIENT, "12:22:33:44:55:66", base + timedelta(seconds=2))
    )
    assert client_arp is not None

    correlator = EventCorrelator(window_seconds=30)
    correlator.observe_arp(client_arp)
    client_combined = correlator.observe_latency(
        LatencyEvent(
            GATEWAY, 40.0, 10.0, 25.0, Severity.UYARI,
            "sentetik latency spike",
            base + timedelta(seconds=3),
        )
    )
    assert client_combined is not None
    assert client_combined.severity == Severity.UYARI
    print("[2/4] Normal cihaz ARP + latency    -> UYARI")

    gateway_detector = ArpDetector(gateway_ip=GATEWAY)
    gateway_detector.observe(
        observation(GATEWAY, "aa:bb:cc:dd:ee:ff", base)
    )
    gateway_arp = gateway_detector.observe(
        observation(GATEWAY, "12:22:33:44:55:66", base + timedelta(seconds=4))
    )
    assert gateway_arp is not None
    assert gateway_arp.severity == Severity.KRITIK

    gateway_correlator = EventCorrelator(window_seconds=30)
    gateway_correlator.observe_arp(gateway_arp)
    gateway_combined = gateway_correlator.observe_latency(
        LatencyEvent(
            GATEWAY, 40.0, 10.0, 25.0, Severity.UYARI,
            "sentetik gateway latency spike",
            base + timedelta(seconds=5),
        )
    )
    assert gateway_combined is not None
    assert gateway_combined.severity == Severity.KRITIK
    print("[3/4] Gateway ARP + latency          -> KRİTİK")

    late_correlator = EventCorrelator(window_seconds=30)
    late_correlator.observe_arp(gateway_arp)
    outside = late_correlator.observe_latency(
        LatencyEvent(
            GATEWAY, 40.0, 10.0, 25.0, Severity.UYARI,
            "gecikmiş sentetik olay",
            base + timedelta(seconds=40),
        )
    )
    assert outside is None
    print("[4/4] Korelasyon penceresi dışında   -> KORELASYON YOK")

    print()
    print("TÜM GÜVENLİ SENTETİK TESTLER BAŞARILI.")
    return 0


if __name__ == "__main__":
    raise SystemExit(run())

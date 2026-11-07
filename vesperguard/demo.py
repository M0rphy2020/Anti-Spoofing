from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from .correlation import EventCorrelator
from .detector import ArpDetector
from .latency import LatencyDetector
from .models import ArpObservation, LatencyEvent, LatencySample


def run_demo() -> int:
    """Gerçek ağ trafiğine dokunmadan tespit mantığını gösterir."""
    arp = ArpDetector(gateway_ip="192.168.1.1")
    latency = LatencyDetector("192.168.1.1", warmup=5)
    correlator = EventCorrelator(window_seconds=30)

    print("VesperGuard tek bilgisayar demo modu")
    print("Gerçek ARP paketi gönderilmez veya dinlenmez. Sentetik olaylar işlenir.\n")

    for value in (2.1, 2.3, 2.0, 2.4, 2.2, 2.5):
        event = latency.observe(LatencySample("192.168.1.1", value, datetime.now(timezone.utc)))
        print(f"[GECİKME] {value:.1f} ms -> {'normal' if event is None else event.severity.value}")
        time.sleep(0.1)

    latency_event = latency.observe(
        LatencySample("192.168.1.1", 25.0, datetime.now(timezone.utc))
    )
    print(
        f"[GECİKME] 25.0 ms -> "
        f"{latency_event.severity.value if latency_event else 'normal'} "
        "(tek başına kritik değil)"
    )

    base = datetime.now(timezone.utc)
    arp.observe(ArpObservation(
        ip="192.168.1.1", mac="aa:bb:cc:dd:ee:ff", interface="demo", timestamp=base,
    ))
    arp_event = arp.observe(ArpObservation(
        ip="192.168.1.1", mac="12:22:33:44:55:66", interface="demo",
        timestamp=base + timedelta(seconds=1),
    ))
    if arp_event:
        print(
            f"[ARP] gateway MAC değişimi -> {arp_event.severity.value} "
            f"(risk={arp_event.risk_score}, güven={arp_event.confidence:.2f})"
        )
        print(
            "  sinyaller: " + ", ".join(arp_event.signal_names)
        )
        print(
            "  not: güvenilir referans verilmediği için düşük güven raporlanır; "
            "KRİTİK için ek sinyal/korelasyon gerekir."
        )

    if arp_event and latency_event:
        synthetic_latency = LatencyEvent(
            latency_event.target, latency_event.milliseconds,
            latency_event.baseline_milliseconds, latency_event.threshold_milliseconds,
            latency_event.severity, latency_event.message, base + timedelta(seconds=2),
        )
        correlation = correlator.observe_arp(arp_event)
        if correlation is None:
            correlation = correlator.observe_latency(synthetic_latency)
        if correlation:
            print(
                f"[KORELASYON] gateway MAC değişimi + gecikme anomalisi -> "
                f"{correlation.severity.value} (risk={correlation.risk_score}, "
                f"güven={correlation.confidence:.2f})"
            )
        else:
            print("[KORELASYON] oluşmadı")

    print("\nDemo tamamlandı. Gerçek ağ testi için 'vesperguard monitor' kullanılır.")
    return 0

from __future__ import annotations

import time
from datetime import datetime, timezone

from .detector import ArpDetector
from .latency import LatencyDetector
from .models import ArpObservation, LatencySample


def run_demo() -> int:
    """Gerçek ağ trafiğine dokunmadan tespit mantığını gösterir."""
    arp = ArpDetector(gateway_ip="192.168.1.1")
    latency = LatencyDetector("192.168.1.1", warmup=5)

    print("VesperGuard tek bilgisayar demo modu")
    print("Gerçek ARP paketi gönderilmez veya dinlenmez. Sentetik olaylar işlenir.\n")

    for value in (2.1, 2.3, 2.0, 2.4, 2.2, 2.5):
        event = latency.observe(
            LatencySample("192.168.1.1", value, datetime.now(timezone.utc))
        )
        print(f"[GECİKME] {value:.1f} ms -> {'normal' if event is None else event.severity.value}")
        time.sleep(0.1)

    event = latency.observe(
        LatencySample("192.168.1.1", 25.0, datetime.now(timezone.utc))
    )
    print(f"[GECİKME] 25.0 ms -> {event.severity.value if event else 'normal'}")

    arp.observe(ArpObservation(
        ip="192.168.1.1", mac="aa:bb:cc:dd:ee:ff", interface="demo",
        timestamp=datetime.now(timezone.utc),
    ))
    event = arp.observe(ArpObservation(
        ip="192.168.1.1", mac="11:22:33:44:55:66", interface="demo",
        timestamp=datetime.now(timezone.utc),
    ))
    print(f"[ARP] gateway MAC değişimi -> {event.severity.value if event else 'normal'}")
    print("\nDemo tamamlandı. Gerçek ağ testi için 'vesperguard monitor' kullanılır.")
    return 0

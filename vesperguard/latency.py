from __future__ import annotations

import statistics
import time
from collections import deque
from datetime import datetime, timezone

from scapy.all import Ether, conf, sr1, srp1
from scapy.error import Scapy_Exception
from scapy.layers.inet import ICMP, IP

from . import config
from .network import resolve_mac
from .models import LatencyEvent, LatencySample, Severity


def _next_hop_ip(target: str) -> str:
    try:
        route = conf.route.route(target)
        gateway = route[2]
        return target if not gateway or gateway == "0.0.0.0" else str(gateway)
    except Exception:
        return target


def measure_latency(target: str, timeout: float = 2.0, interface: str | None = None) -> LatencySample:
    next_hop = _next_hop_ip(target)
    try:
        mac = resolve_mac(next_hop, interface=interface, timeout=min(timeout, 1.0))
    except (OSError, RuntimeError, Scapy_Exception):
        # Without a usable Layer-2 capture provider on Windows, neighbour
        # discovery may fail even though a Layer-3 ICMP probe can still work.
        mac = None

    # Neighbour discovery is setup work, not part of the ICMP round-trip time.
    started = time.perf_counter()
    if mac:
        try:
            response = srp1(
                Ether(dst=mac) / IP(dst=target) / ICMP(),
                iface=interface,
                timeout=timeout,
                verbose=False,
            )
        except (OSError, RuntimeError, Scapy_Exception):
            # Fall back to the operating system's Layer-3 raw socket. This
            # keeps latency measurement usable, but does not replace ARP capture.
            response = sr1(IP(dst=target) / ICMP(), timeout=timeout, verbose=False)
    else:
        response = sr1(IP(dst=target) / ICMP(), timeout=timeout, verbose=False)

    elapsed = None if response is None else (time.perf_counter() - started) * 1000
    return LatencySample(target, elapsed, datetime.now(timezone.utc))


class LatencyDetector:
    """Adaptive latency anomaly detector with trend tracking.

    Baseline için medyan, dağılım için MAD kullanılır; tekil sıçramalar
    baseline'ı kirletmez. Ardışık anomaliler ``consecutive_anomalies``
    üzerinden korelatöre trend sinyali olarak taşınır.
    """

    def __init__(
        self,
        target: str,
        window: int = config.LATENCY_WINDOW,
        warmup: int = config.LATENCY_WARMUP,
        mad_factor: float = config.LATENCY_MAD_FACTOR,
        relative_factor: float = config.LATENCY_RELATIVE_FACTOR,
        floor_milliseconds: float = config.LATENCY_MIN_FLOOR_MS,
    ) -> None:
        if window < 1:
            raise ValueError("window en az 1 olmalıdır.")
        if warmup < 1 or warmup > window:
            raise ValueError("warmup 1 ile window arasında olmalıdır.")
        self.target = target
        self.samples: deque[float] = deque(maxlen=window)
        self.warmup = warmup
        self.mad_factor = mad_factor
        self.relative_factor = relative_factor
        self.floor_milliseconds = floor_milliseconds
        self.consecutive_anomalies = 0

    @property
    def baseline(self) -> float | None:
        if len(self.samples) < self.warmup:
            return None
        return statistics.median(self.samples)

    def observe(self, sample: LatencySample) -> LatencyEvent | None:
        value = sample.milliseconds
        if value is None:
            return None

        baseline = self.baseline
        if baseline is None:
            self.samples.append(value)
            return None

        deviations = [abs(x - baseline) for x in self.samples]
        mad = statistics.median(deviations) if deviations else 0.0
        threshold = baseline + max(
            self.mad_factor * mad,
            baseline * self.relative_factor,
            self.floor_milliseconds,
        )
        if value <= threshold:
            self.samples.append(value)
            self.consecutive_anomalies = 0
            return None

        # Exclude outliers from the rolling baseline so one spike cannot poison it.
        self.consecutive_anomalies += 1
        trend_note = ""
        if self.consecutive_anomalies >= config.LATENCY_TREND_CONSECUTIVE:
            trend_note = (
                f" Üstelik {self.consecutive_anomalies} ardışık anomali: gecikme "
                "trendi kötüleşiyor."
            )
        return LatencyEvent(
            target=self.target,
            milliseconds=value,
            baseline_milliseconds=baseline,
            threshold_milliseconds=threshold,
            severity=Severity.MEDIUM,
            message=(
                f"{self.target} gecikmesi {value:.2f} ms; "
                f"normal taban {baseline:.2f} ms, eşik {threshold:.2f} ms. "
                f"Tek başına ağ saldırısı göstergesi değildir.{trend_note}"
            ),
            timestamp=sample.timestamp,
            consecutive_anomalies=self.consecutive_anomalies,
        )

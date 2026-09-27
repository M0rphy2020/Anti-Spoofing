from __future__ import annotations

import statistics
import time
from collections import deque
from datetime import datetime, timezone

from scapy.all import sr1
from scapy.layers.inet import ICMP, IP

from .models import LatencyEvent, LatencySample, Severity


def measure_latency(target: str, timeout: float = 2.0) -> LatencySample:
    started = time.perf_counter()
    response = sr1(IP(dst=target) / ICMP(), timeout=timeout, verbose=False)
    elapsed = None if response is None else (time.perf_counter() - started) * 1000
    return LatencySample(target, elapsed, datetime.now(timezone.utc))


class LatencyDetector:
    def __init__(self, target: str, window: int = 30, warmup: int = 5) -> None:
        self.target = target
        self.samples: deque[float] = deque(maxlen=window)
        self.warmup = warmup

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
        threshold = baseline + max(3.0 * mad, baseline * 0.75, 15.0)
        self.samples.append(value)

        if value <= threshold:
            return None

        ratio = value / baseline if baseline else 0.0
        severity = Severity.KRITIK if ratio >= 3.0 else Severity.UYARI
        return LatencyEvent.now(
            target=self.target, milliseconds=value,
            baseline_milliseconds=baseline, threshold_milliseconds=threshold,
            severity=severity,
            message=(
                f"{self.target} gecikmesi {value:.2f} ms; "
                f"normal taban {baseline:.2f} ms, eşik {threshold:.2f} ms."
            ),
        )

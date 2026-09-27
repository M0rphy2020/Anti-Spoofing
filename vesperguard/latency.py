from __future__ import annotations

import time
from dataclasses import dataclass

from scapy.all import sr1
from scapy.layers.inet import IP, ICMP


@dataclass(frozen=True)
class LatencySample:
    target: str
    milliseconds: float | None


def measure_latency(target: str, timeout: float = 2.0) -> LatencySample:
    started = time.perf_counter()
    response = sr1(IP(dst=target) / ICMP(), timeout=timeout, verbose=False)
    if response is None:
        return LatencySample(target, None)
    return LatencySample(target, (time.perf_counter() - started) * 1000)

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta

from .models import ArpEvent, LatencyEvent, Severity


@dataclass(frozen=True)
class CorrelationEvent:
    timestamp: datetime
    severity: Severity
    arp_event_type: str
    target: str
    window_seconds: float
    message: str


class EventCorrelator:
    """ARP ve gecikme anomalilerini zaman penceresinde ilişkilendirir."""

    def __init__(self, window_seconds: float = 30.0, cooldown_seconds: float = 30.0) -> None:
        self.window = timedelta(seconds=window_seconds)
        self.cooldown = timedelta(seconds=cooldown_seconds)
        self.arp_events: deque[ArpEvent] = deque()
        self.latency_events: deque[LatencyEvent] = deque()
        self._last_emitted: dict[str, datetime] = {}
        self.window_seconds = window_seconds

    def _prune(self, now: datetime) -> None:
        cutoff = now - self.window
        while self.arp_events and self.arp_events[0].timestamp < cutoff:
            self.arp_events.popleft()
        while self.latency_events and self.latency_events[0].timestamp < cutoff:
            self.latency_events.popleft()

    def _allowed(self, key: str, now: datetime) -> bool:
        previous = self._last_emitted.get(key)
        if previous is not None and now - previous < self.cooldown:
            return False
        self._last_emitted[key] = now
        return True

    def observe_arp(self, event: ArpEvent) -> CorrelationEvent | None:
        self.arp_events.append(event)
        self._prune(event.timestamp)
        return self._match_arp(event)

    def observe_latency(self, event: LatencyEvent) -> CorrelationEvent | None:
        self.latency_events.append(event)
        self._prune(event.timestamp)
        return self._match_latency(event)

    def _match_arp(self, arp: ArpEvent) -> CorrelationEvent | None:
        candidates = [e for e in self.latency_events if abs(e.timestamp - arp.timestamp) <= self.window]
        if not candidates:
            return None
        latency = min(candidates, key=lambda e: abs(e.timestamp - arp.timestamp))
        key = f"{arp.ip}:{latency.target}"
        if not self._allowed(key, arp.timestamp):
            return None
        severity = Severity.KRITIK if arp.severity == Severity.KRITIK else Severity.UYARI
        return CorrelationEvent(
            timestamp=max(arp.timestamp, latency.timestamp), severity=severity,
            arp_event_type=arp.event_type, target=latency.target,
            window_seconds=self.window_seconds,
            message=(f"ARP anomalisi ile gecikme anomalisi {self.window_seconds:.0f} saniyelik "
                     f"pencerede birlikte görüldü: {arp.message} | {latency.message}"),
        )

    def _match_latency(self, latency: LatencyEvent) -> CorrelationEvent | None:
        candidates = [e for e in self.arp_events if abs(e.timestamp - latency.timestamp) <= self.window]
        if not candidates:
            return None
        arp = min(candidates, key=lambda e: abs(e.timestamp - latency.timestamp))
        key = f"{arp.ip}:{latency.target}"
        if not self._allowed(key, latency.timestamp):
            return None
        severity = Severity.KRITIK if arp.severity == Severity.KRITIK else Severity.UYARI
        return CorrelationEvent(
            timestamp=max(arp.timestamp, latency.timestamp), severity=severity,
            arp_event_type=arp.event_type, target=latency.target,
            window_seconds=self.window_seconds,
            message=(f"ARP anomalisi ile gecikme anomalisi {self.window_seconds:.0f} saniyelik "
                     f"pencerede birlikte görüldü: {arp.message} | {latency.message}"),
        )

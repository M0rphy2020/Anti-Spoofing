from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from threading import Lock

from .models import ArpEvent, LatencyEvent, Severity
from .validation import normalize_ipv4


@dataclass(frozen=True)
class CorrelationEvent:
    timestamp: datetime
    severity: Severity
    arp_event_type: str
    target: str
    window_seconds: float
    message: str


class EventCorrelator:
    """Correlate temporally close events only when their network scope is related."""

    def __init__(
        self,
        window_seconds: float = 30.0,
        cooldown_seconds: float = 30.0,
        gateway_ip: str | None = None,
        gateway_routed_targets: set[str] | None = None,
    ) -> None:
        if window_seconds <= 0:
            raise ValueError("Korelasyon penceresi sıfırdan büyük olmalıdır.")
        if cooldown_seconds < 0:
            raise ValueError("Soğutma süresi negatif olamaz.")
        self.window = timedelta(seconds=window_seconds)
        self.cooldown = timedelta(seconds=cooldown_seconds)
        self.gateway_ip = normalize_ipv4(gateway_ip) if gateway_ip else None
        self.gateway_routed_targets = {
            normalized
            for target in (gateway_routed_targets or set())
            if (normalized := normalize_ipv4(target)) is not None
        }
        self.arp_events: deque[ArpEvent] = deque()
        self.latency_events: deque[LatencyEvent] = deque()
        self._last_emitted: dict[str, datetime] = {}
        self._lock = Lock()
        self.window_seconds = window_seconds

    def _prune(self, now: datetime) -> None:
        latest = max([now] + [event.timestamp for event in self.arp_events] + [event.timestamp for event in self.latency_events])
        cutoff = latest - self.window
        self.arp_events = deque(event for event in self.arp_events if event.timestamp >= cutoff)
        self.latency_events = deque(event for event in self.latency_events if event.timestamp >= cutoff)

    def _allowed(self, key: str, now: datetime) -> bool:
        previous = self._last_emitted.get(key)
        if previous is not None and now - previous < self.cooldown:
            return False
        self._last_emitted[key] = now
        return True

    def _related(self, arp: ArpEvent, latency: LatencyEvent) -> bool:
        # Gateway changes can affect routed targets; other ARP changes only
        # correlate with latency measured for that same IP.
        return arp.ip == latency.target or (
            self.gateway_ip is not None
            and arp.ip == self.gateway_ip
            and latency.target in self.gateway_routed_targets
        )

    def observe_arp(self, event: ArpEvent) -> CorrelationEvent | None:
        with self._lock:
            self.arp_events.append(event)
            self._prune(event.timestamp)
            return self._match_arp(event)

    def observe_latency(self, event: LatencyEvent) -> CorrelationEvent | None:
        with self._lock:
            self.latency_events.append(event)
            self._prune(event.timestamp)
            return self._match_latency(event)

    def _build_event(self, arp: ArpEvent, latency: LatencyEvent) -> CorrelationEvent | None:
        if not self._related(arp, latency):
            return None
        key = f"{arp.ip}:{latency.target}:{arp.event_type}"
        timestamp = max(arp.timestamp, latency.timestamp)
        if not self._allowed(key, timestamp):
            return None
        severity = Severity.KRITIK if arp.severity == Severity.KRITIK else Severity.UYARI
        return CorrelationEvent(
            timestamp=timestamp,
            severity=severity,
            arp_event_type=arp.event_type,
            target=latency.target,
            window_seconds=self.window_seconds,
            message=(
                f"İlişkili ARP ve gecikme anomalileri {self.window_seconds:.0f} saniyelik "
                f"pencerede görüldü: {arp.message} | {latency.message}"
            ),
        )

    def _match_arp(self, arp: ArpEvent) -> CorrelationEvent | None:
        candidates = [event for event in self.latency_events if abs(event.timestamp - arp.timestamp) <= self.window and self._related(arp, event)]
        if not candidates:
            return None
        latency = min(candidates, key=lambda event: abs(event.timestamp - arp.timestamp))
        return self._build_event(arp, latency)

    def _match_latency(self, latency: LatencyEvent) -> CorrelationEvent | None:
        candidates = [event for event in self.arp_events if abs(event.timestamp - latency.timestamp) <= self.window and self._related(event, latency)]
        if not candidates:
            return None
        arp = min(candidates, key=lambda event: abs(event.timestamp - latency.timestamp))
        return self._build_event(arp, latency)

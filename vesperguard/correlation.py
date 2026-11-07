from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from threading import Lock

from . import config
from . import scoring as sc
from .models import ArpEvent, LatencyEvent, Severity, Signal
from .validation import normalize_ipv4


@dataclass(frozen=True)
class CorrelationEvent:
    timestamp: datetime
    severity: Severity
    arp_event_type: str
    target: str
    window_seconds: float
    message: str
    risk_score: int = 0
    confidence: float = 0.0
    signals: tuple[Signal, ...] = ()

    @property
    def signal_names(self) -> tuple[str, ...]:
        return tuple(signal.name for signal in self.signals)

    def to_dict(self) -> dict[str, object]:
        return {
            "timestamp": self.timestamp.isoformat(),
            "severity": self.severity.value,
            "arp_event_type": self.arp_event_type,
            "target": self.target,
            "window_seconds": self.window_seconds,
            "message": self.message,
            "risk_score": self.risk_score,
            "confidence": round(self.confidence, 3),
            "signals": [signal.to_dict() for signal in self.signals],
        }


class EventCorrelator:
    """Correlate temporally close events only when their network scope is related.

    Korelasyon bağımsız sensör anlaşmasını (ARP + gecikme) risk skoruna
    ``correlated_sensors`` sinyali ile yansıtır; ARP olayının mevcut sinyal
    ağırlıkları korunur ve gecikme sinyalleri eklenir.
    """

    def __init__(
        self,
        window_seconds: float = config.CORRELATION_WINDOW_SECONDS,
        cooldown_seconds: float = config.CORRELATION_COOLDOWN_SECONDS,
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
        self.arp_events: deque[ArpEvent] = deque(maxlen=config.CORRELATION_MAX_TRACKED_KEYS)
        self.latency_events: deque[LatencyEvent] = deque(maxlen=config.CORRELATION_MAX_TRACKED_KEYS)
        self._last_emitted: OrderedDict[str, datetime] = OrderedDict()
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
        while len(self._last_emitted) >= config.CORRELATION_MAX_TRACKED_KEYS:
            self._last_emitted.popitem(last=False)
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

        # Bağımsız sensör anlaşması: ARP sinyalleri korunur, gecikme
        # sinyalleri ve korelasyon artışı eklenir.
        signals: list[Signal] = list(arp.signals)
        signals.append(
            sc.signal(
                sc.SIGNAL_LATENCY_ANOMALY,
                config.WEIGHT_LATENCY_ANOMALY,
                0.7,
                f"Gecikme anomalisi: {latency.message}",
            )
        )
        if latency.consecutive_anomalies >= config.LATENCY_TREND_CONSECUTIVE:
            signals.append(
                sc.signal(
                    sc.SIGNAL_LATENCY_TREND,
                    config.WEIGHT_LATENCY_TREND,
                    0.7,
                    f"{latency.consecutive_anomalies} ardışık gecikme anomalisi.",
                )
            )
        signals.append(
            sc.signal(
                sc.SIGNAL_CORRELATED_SENSORS,
                config.WEIGHT_CORRELATED_SENSORS,
                1.0,
                "ARP ve gecikme sensörleri aynı pencerede anlaştı.",
            )
        )

        score = sc.compute_risk_score(signals)
        severity = sc.severity_for_score(score)
        confidence = min(0.95, max(arp.confidence, 0.55) + 0.10)
        message = (
            f"İlişkili ARP ve gecikme anomalileri {self.window_seconds:.0f} sn "
            f"pencerede (risk={score}, güven={confidence:.2f}): "
            f"{arp.message} | {latency.message}"
        )
        return CorrelationEvent(
            timestamp=timestamp,
            severity=severity,
            arp_event_type=arp.event_type,
            target=latency.target,
            window_seconds=self.window_seconds,
            message=message,
            risk_score=score,
            confidence=confidence,
            signals=tuple(signals),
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

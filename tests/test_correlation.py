"""Korelatörün sınırları ve risk entegrasyonu testleri."""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from vesperguard.correlation import EventCorrelator
from vesperguard.models import ArpEvent, LatencyEvent, Severity, Signal

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def arp_event(ip="192.168.1.1", offset=0, **kwargs):
    defaults = dict(
        ip=ip,
        old_mac="aa:bb:cc:00:00:01",
        new_mac="12:22:33:00:00:99",
        interface="test0",
        event_type="gateway_mac_change",
        severity=Severity.MEDIUM,
        message="MAC değişti",
        timestamp=BASE + timedelta(seconds=offset),
        risk_score=45,
        confidence=0.5,
        signals=(Signal("gateway_mac_change", 45, 0.9),),
    )
    defaults.update(kwargs)
    return ArpEvent(**defaults)


def latency_event(target="192.168.1.1", offset=2, consecutive=1):
    return LatencyEvent(
        target=target,
        milliseconds=40.0,
        baseline_milliseconds=10.0,
        threshold_milliseconds=25.0,
        severity=Severity.MEDIUM,
        message="gecikme sıçraması",
        timestamp=BASE + timedelta(seconds=offset),
        consecutive_anomalies=consecutive,
    )


def test_correlation_carries_risk_and_correlated_sensors_signal():
    correlator = EventCorrelator(window_seconds=30)
    correlator.observe_arp(arp_event())
    combined = correlator.observe_latency(latency_event())
    assert combined is not None
    assert combined.risk_score >= 45
    assert "correlated_sensors" in combined.signal_names
    assert "latency_anomaly" in combined.signal_names


def test_latency_trend_adds_trend_signal():
    correlator = EventCorrelator(window_seconds=30)
    correlator.observe_arp(arp_event())
    combined = correlator.observe_latency(latency_event(consecutive=3))
    assert combined is not None
    assert "latency_trend" in combined.signal_names


def test_cooldown_suppresses_repeated_correlation_for_same_scope():
    correlator = EventCorrelator(window_seconds=120, cooldown_seconds=30)
    correlator.observe_arp(arp_event())
    assert correlator.observe_latency(latency_event(offset=1)) is not None
    # Aynı kapsam için soğutma süresi içinde tekrar korelasyon bastırılır.
    correlator.observe_arp(arp_event(offset=5))
    assert correlator.observe_latency(latency_event(offset=6)) is None
    # Soğutma süresi dolduğunda yeni korelasyon üretilir (ARP tarafı, pencere
    # içindeki önceki gecikme olayıyla eşleşir).
    assert correlator.observe_arp(arp_event(offset=60)) is not None


def test_last_emitted_map_is_bounded():
    with patch("vesperguard.correlation.config.CORRELATION_MAX_TRACKED_KEYS", 8):
        correlator = EventCorrelator(window_seconds=300, cooldown_seconds=0)
        for index in range(40):
            target = f"10.0.{index // 256}.{index % 256}"
            correlator.observe_arp(arp_event(ip=target, offset=index * 2))
            correlator.observe_latency(latency_event(target=target, offset=index * 2 + 1))
        assert len(correlator._last_emitted) <= 8


def test_window_boundaries_are_respected():
    correlator = EventCorrelator(window_seconds=30)
    correlator.observe_arp(arp_event(offset=0))
    assert correlator.observe_latency(latency_event(offset=29)) is not None
    correlator2 = EventCorrelator(window_seconds=30)
    correlator2.observe_arp(arp_event(offset=0))
    assert correlator2.observe_latency(latency_event(offset=31)) is None


def test_correlation_severity_follows_combined_score():
    low_arp = arp_event(
        risk_score=20, severity=Severity.LOW, event_type="ip_mac_change",
        ip="192.168.1.10",
        signals=(Signal("mac_change", 20, 0.9),),
    )
    correlator = EventCorrelator(window_seconds=30)
    correlator.observe_arp(low_arp)
    combined = correlator.observe_latency(latency_event(target="192.168.1.10"))
    assert combined is not None
    # 20 (mac_change) + 20 (latency) + 15 (correlated) = 55 → MEDIUM
    assert combined.severity == Severity.MEDIUM
    high_arp = arp_event(
        risk_score=80, severity=Severity.CRITICAL,
        ip="192.168.1.10", event_type="trusted_ip_mac_mismatch",
        signals=(Signal("trusted_mapping_mismatch", 40, 0.9), Signal("mac_change", 40, 0.9)),
    )
    correlator2 = EventCorrelator(window_seconds=30, cooldown_seconds=0)
    correlator2.observe_arp(high_arp)
    combined_high = correlator2.observe_latency(latency_event(target="192.168.1.10", offset=5))
    assert combined_high is not None
    # 80 + 20 + 15 = 115 → cap 100 → CRITICAL
    assert combined_high.risk_score == 100
    assert combined_high.severity == Severity.CRITICAL
from datetime import datetime, timedelta, timezone

from vesperguard.correlation import EventCorrelator
from vesperguard.detector import ArpDetector
from vesperguard.latency import LatencyDetector
from vesperguard.models import ArpObservation, LatencyEvent, LatencySample, Severity


def obs(ip, mac, timestamp=None):
    return ArpObservation(ip, mac, "test0", timestamp or datetime.now(timezone.utc))


def sample(value, timestamp=None):
    return LatencySample("192.168.1.1", value, timestamp or datetime.now(timezone.utc))


def test_first_observation_is_baseline():
    assert ArpDetector().observe(obs("192.168.1.1", "aa:bb:cc:dd:ee:ff")) is None


def test_same_mac_is_ignored():
    detector = ArpDetector()
    detector.observe(obs("192.168.1.10", "aa:bb:cc:dd:ee:ff"))
    assert detector.observe(obs("192.168.1.10", "aa:bb:cc:dd:ee:ff")) is None


def test_mac_change_creates_warning():
    detector = ArpDetector()
    detector.observe(obs("192.168.1.10", "aa:bb:cc:dd:ee:ff"))
    event = detector.observe(obs("192.168.1.10", "11:22:33:44:55:66"))
    assert event and event.severity == Severity.UYARI


def test_gateway_change_is_critical():
    detector = ArpDetector(gateway_ip="192.168.1.1")
    detector.observe(obs("192.168.1.1", "aa:bb:cc:dd:ee:ff"))
    event = detector.observe(obs("192.168.1.1", "11:22:33:44:55:66"))
    assert event and event.severity == Severity.KRITIK


def test_latency_detector_warms_up_before_alerting():
    detector = LatencyDetector("192.168.1.1", window=10, warmup=5)
    for _ in range(5):
        assert detector.observe(sample(10.0)) is None
    assert detector.baseline == 10.0


def test_latency_detector_flags_large_spike_as_warning():
    detector = LatencyDetector("192.168.1.1", window=10, warmup=5)
    for _ in range(5):
        detector.observe(sample(10.0))
    event = detector.observe(sample(40.0))
    assert event is not None
    assert event.severity == Severity.UYARI
    assert event.milliseconds == 40.0


def test_detector_preserves_observation_timestamp():
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    detector = ArpDetector(gateway_ip="192.168.1.1")
    detector.observe(obs("192.168.1.1", "aa:bb:cc:dd:ee:ff", base))
    changed_at = base + timedelta(seconds=7)
    event = detector.observe(obs("192.168.1.1", "11:22:33:44:55:66", changed_at))
    assert event is not None
    assert event.timestamp == changed_at


def test_latency_outlier_does_not_contaminate_baseline():
    detector = LatencyDetector("192.168.1.1", window=10, warmup=5)
    for value in (10.0, 10.2, 9.8, 10.1, 10.0):
        detector.observe(sample(value))
    event = detector.observe(sample(100.0))
    assert event is not None
    assert 100.0 not in detector.samples
    assert detector.baseline is not None
    assert detector.baseline < 20.0


def test_gateway_arp_and_latency_are_critical_when_correlated():
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    arp_detector = ArpDetector(gateway_ip="192.168.1.1")
    arp_detector.observe(obs("192.168.1.1", "aa:bb:cc:dd:ee:ff", base))
    arp_event = arp_detector.observe(obs("192.168.1.1", "11:22:33:44:55:66", base + timedelta(seconds=5)))
    latency_event = LatencyEvent(
        "192.168.1.1", 40.0, 10.0, 25.0, Severity.UYARI,
        "gecikme sıçraması", base + timedelta(seconds=8)
    )
    correlator = EventCorrelator(window_seconds=30)
    correlator.observe_arp(arp_event)
    combined = correlator.observe_latency(latency_event)
    assert combined is not None
    assert combined.severity == Severity.KRITIK


def test_non_gateway_arp_and_latency_correlation_stays_warning():
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    arp_detector = ArpDetector()
    arp_detector.observe(obs("192.168.1.10", "aa:bb:cc:dd:ee:ff", base))
    arp_event = arp_detector.observe(obs("192.168.1.10", "11:22:33:44:55:66", base + timedelta(seconds=5)))
    latency_event = LatencyEvent(
        "192.168.1.1", 40.0, 10.0, 25.0, Severity.UYARI,
        "gecikme sıçraması", base + timedelta(seconds=8)
    )
    correlator = EventCorrelator(window_seconds=30)
    correlator.observe_arp(arp_event)
    combined = correlator.observe_latency(latency_event)
    assert combined is not None
    assert combined.severity == Severity.UYARI


def test_events_outside_correlation_window_are_not_combined():
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    arp_detector = ArpDetector(gateway_ip="192.168.1.1")
    arp_detector.observe(obs("192.168.1.1", "aa:bb:cc:dd:ee:ff", base))
    arp_event = arp_detector.observe(obs("192.168.1.1", "11:22:33:44:55:66", base + timedelta(seconds=1)))
    latency_event = LatencyEvent(
        "192.168.1.1", 40.0, 10.0, 25.0, Severity.UYARI,
        "gecikme sıçraması", base + timedelta(seconds=40)
    )
    correlator = EventCorrelator(window_seconds=30)
    correlator.observe_arp(arp_event)
    assert correlator.observe_latency(latency_event) is None

from datetime import datetime, timezone

from vesperguard.detector import ArpDetector
from vesperguard.latency import LatencyDetector
from vesperguard.models import ArpObservation, LatencySample, Severity


def obs(ip, mac):
    return ArpObservation(ip, mac, "test0", datetime.now(timezone.utc))


def sample(value):
    return LatencySample("192.168.1.1", value, datetime.now(timezone.utc))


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


def test_latency_detector_flags_large_spike():
    detector = LatencyDetector("192.168.1.1", window=10, warmup=5)
    for _ in range(5):
        detector.observe(sample(10.0))
    event = detector.observe(sample(40.0))
    assert event is not None
    assert event.severity == Severity.KRITIK
    assert event.milliseconds == 40.0

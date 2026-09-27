from datetime import datetime, timezone

from vesperguard.latency import LatencyDetector
from vesperguard.models import LatencySample, Severity


def sample(value):
    return LatencySample("192.168.1.1", value, datetime.now(timezone.utc))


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

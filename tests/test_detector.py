from datetime import datetime, timedelta, timezone

from vesperguard.correlation import EventCorrelator
from vesperguard.detector import ArpDetector
from vesperguard.latency import LatencyDetector, measure_latency
from vesperguard import latency as latency_module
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


def test_mac_change_creates_low_risk_event():
    """Davranış değişikliği: tek başına istemci MAC değişimi artık LOW.

    Eski davranış (UYARI) meşru sebeplerle (DHCP, interface değişimi, VM
    yeniden yapılandırma) saldırı şüphesini aynı seviyeye koyuyordu. Risk,
    ek sinyaller (flapping, duplicate claim, trusted çelişki, korelasyon)
    biriktiğinde yükselir.
    """
    detector = ArpDetector()
    detector.observe(obs("192.168.1.10", "aa:bb:cc:dd:ee:ff"))
    event = detector.observe(obs("192.168.1.10", "12:22:33:44:55:66"))
    assert event and event.severity == Severity.LOW
    assert event.risk_score == 20


def test_gateway_change_with_learned_baseline_is_medium():
    """Davranış değişikliği: öğrenilmiş baseline ile tek gateway MAC değişimi MEDIUM.

    İlk görülen MAC bağımsız doğrulanmamışsa KRITIK iddiası dayanaksızdır;
    KRITIK artık güven-çelişkisi veya çoklu sinyal korelasyonu gerektirir.
    """
    detector = ArpDetector(gateway_ip="192.168.1.1")
    detector.observe(obs("192.168.1.1", "aa:bb:cc:dd:ee:ff"))
    event = detector.observe(obs("192.168.1.1", "12:22:33:44:55:66"))
    assert event and event.severity == Severity.MEDIUM
    assert "insufficient_baseline" in event.signal_names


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
    event = detector.observe(obs("192.168.1.1", "12:22:33:44:55:66", changed_at))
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


def test_trusted_gateway_mapping_detects_a_poisoned_first_observation():
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    detector = ArpDetector(
        gateway_ip="192.168.1.1",
        trusted_mappings={"192.168.1.1": "aa:bb:cc:dd:ee:ff"},
    )
    event = detector.observe(obs("192.168.1.1", "12:22:33:44:55:66", base))
    assert event is not None
    assert event.severity == Severity.KRITIK
    assert event.event_type == "trusted_gateway_mac_mismatch"
    assert event.old_mac == "aa:bb:cc:dd:ee:ff"


def test_trusted_gateway_mapping_deduplicates_repeated_observations_and_recovers():
    detector = ArpDetector(
        gateway_ip="192.168.1.1",
        trusted_mappings={"192.168.1.1": "aa:bb:cc:dd:ee:ff"},
    )
    first = detector.observe(obs("192.168.1.1", "12:22:33:44:55:66"))
    repeated = detector.observe(obs("192.168.1.1", "12:22:33:44:55:66"))
    recovered = detector.observe(obs("192.168.1.1", "aa:bb:cc:dd:ee:ff"))
    assert first is not None
    assert repeated is None
    assert recovered is None
    assert detector.observe(obs("192.168.1.1", "12:22:33:44:55:66")) is not None


def test_detector_ignores_invalid_ip_and_non_unicast_mac():
    detector = ArpDetector()
    assert detector.observe(obs("0.0.0.0", "aa:bb:cc:dd:ee:ff")) is None
    assert detector.observe(obs("192.168.1.2", "01:00:5e:00:00:01")) is None


def test_gateway_arp_and_latency_are_critical_when_correlated():
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    arp_detector = ArpDetector(gateway_ip="192.168.1.1")
    arp_detector.observe(obs("192.168.1.1", "aa:bb:cc:dd:ee:ff", base))
    arp_event = arp_detector.observe(obs("192.168.1.1", "12:22:33:44:55:66", base + timedelta(seconds=5)))
    latency_event = LatencyEvent(
        "192.168.1.1", 40.0, 10.0, 25.0, Severity.UYARI,
        "gecikme sıçraması", base + timedelta(seconds=8)
    )
    correlator = EventCorrelator(window_seconds=30)
    correlator.observe_arp(arp_event)
    combined = correlator.observe_latency(latency_event)
    assert combined is not None
    assert combined.severity == Severity.KRITIK


def test_unrelated_client_arp_and_gateway_latency_are_not_correlated():
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    arp_detector = ArpDetector()
    arp_detector.observe(obs("192.168.1.10", "aa:bb:cc:dd:ee:ff", base))
    arp_event = arp_detector.observe(obs("192.168.1.10", "12:22:33:44:55:66", base + timedelta(seconds=5)))
    latency_event = LatencyEvent(
        "192.168.1.1", 40.0, 10.0, 25.0, Severity.UYARI,
        "gecikme sıçraması", base + timedelta(seconds=8)
    )
    correlator = EventCorrelator(window_seconds=30, gateway_ip="192.168.1.1")
    correlator.observe_arp(arp_event)
    assert correlator.observe_latency(latency_event) is None


def test_gateway_arp_can_correlate_with_a_routed_target():
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    arp_detector = ArpDetector(gateway_ip="192.168.1.1")
    arp_detector.observe(obs("192.168.1.1", "aa:bb:cc:dd:ee:ff", base))
    arp_event = arp_detector.observe(obs("192.168.1.1", "12:22:33:44:55:66", base + timedelta(seconds=5)))
    latency_event = LatencyEvent(
        "1.1.1.1", 40.0, 10.0, 25.0, Severity.UYARI,
        "gecikme sıçraması", base + timedelta(seconds=8)
    )
    correlator = EventCorrelator(
        window_seconds=30,
        gateway_ip="192.168.1.1",
        gateway_routed_targets={"1.1.1.1"},
    )
    correlator.observe_arp(arp_event)
    combined = correlator.observe_latency(latency_event)
    assert combined is not None
    assert combined.severity == Severity.KRITIK


def test_related_non_gateway_arp_and_target_latency_are_correlated_as_warning():
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    arp_detector = ArpDetector()
    arp_detector.observe(obs("192.168.1.10", "aa:bb:cc:dd:ee:ff", base))
    arp_event = arp_detector.observe(obs("192.168.1.10", "12:22:33:44:55:66", base + timedelta(seconds=5)))
    latency_event = LatencyEvent(
        "192.168.1.10", 40.0, 10.0, 25.0, Severity.UYARI,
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
    arp_event = arp_detector.observe(obs("192.168.1.1", "12:22:33:44:55:66", base + timedelta(seconds=1)))
    latency_event = LatencyEvent(
        "192.168.1.1", 40.0, 10.0, 25.0, Severity.UYARI,
        "gecikme sıçraması", base + timedelta(seconds=40)
    )
    correlator = EventCorrelator(window_seconds=30)
    correlator.observe_arp(arp_event)
    assert correlator.observe_latency(latency_event) is None


def test_latency_detector_preserves_sample_timestamp():
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    detector = LatencyDetector("192.168.1.1", window=10, warmup=5)
    for index, value in enumerate((10.0, 10.2, 9.8, 10.1, 10.0)):
        detector.observe(sample(value, base + timedelta(seconds=index)))

    spike_time = base + timedelta(seconds=12)
    event = detector.observe(sample(40.0, spike_time))

    assert event is not None
    assert event.timestamp == spike_time



def test_latency_falls_back_to_l3_when_layer2_probe_fails(monkeypatch):
    monkeypatch.setattr(
        latency_module,
        "resolve_mac",
        lambda *args, **kwargs: "aa:bb:cc:dd:ee:ff",
    )

    def fail_layer2(*args, **kwargs):
        raise RuntimeError("Sniffing and sending packets is not available at layer 2")

    monkeypatch.setattr(latency_module, "srp1", fail_layer2)
    monkeypatch.setattr(latency_module, "sr1", lambda *args, **kwargs: object())

    measured = measure_latency("192.168.1.1", interface="test0")
    assert measured.milliseconds is not None


def test_latency_falls_back_to_l3_when_mac_resolution_needs_layer2(monkeypatch):
    def fail_mac_resolution(*args, **kwargs):
        raise RuntimeError("winpcap is not installed")

    monkeypatch.setattr(latency_module, "resolve_mac", fail_mac_resolution)
    monkeypatch.setattr(latency_module, "sr1", lambda *args, **kwargs: object())

    measured = measure_latency("192.168.1.1", interface="test0")
    assert measured.milliseconds is not None

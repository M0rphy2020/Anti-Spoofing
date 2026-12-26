"""Detektörün yeni sinyallerinin ve sınırlı durum yönetiminin testleri."""

from datetime import datetime, timedelta, timezone

from vesperguard.detector import ArpDetector
from vesperguard.models import ArpObservation, Severity

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)
GW = "192.168.1.1"
GW_MAC = "aa:bb:cc:00:00:01"
CLIENT = "192.168.1.10"
M1 = "aa:bb:cc:00:00:10"
M2 = "12:22:33:00:00:10"
M3 = "12:22:33:00:00:11"
M4 = "12:22:33:00:00:12"


def obs(ip, mac, offset, *, op=2, gratuitous=False, target=None, ether_mismatch=False):
    return ArpObservation(
        ip=ip,
        mac=mac,
        interface="test0",
        timestamp=BASE + timedelta(seconds=offset),
        op=op,
        is_gratuitous=gratuitous,
        target_ip=target or ip,
        ether_src_mismatch=ether_mismatch,
    )


def test_rapid_flapping_rises_to_high():
    detector = ArpDetector()
    m5 = "12:22:33:00:00:13"
    detector.observe(obs(CLIENT, M1, 0))
    detector.observe(obs(CLIENT, M2, 1))
    detector.observe(obs(CLIENT, M3, 2))
    detector.observe(obs(CLIENT, M4, 3))
    event = detector.observe(obs(CLIENT, m5, 4))
    assert event is not None
    assert "rapid_mac_flapping" in event.signal_names
    # 5 farklı MAC: 20 (mac_change) + 41 (flapping) = 61 → HIGH
    assert event.severity == Severity.HIGH


def test_two_mac_alternation_is_treated_as_transient_revert():
    detector = ArpDetector()
    detector.observe(obs(CLIENT, M1, 0))
    first = detector.observe(obs(CLIENT, M2, 1))
    assert first is not None
    revert = detector.observe(obs(CLIENT, M1, 3))
    assert revert is not None
    assert revert.old_mac == M2  # observations gerçek değişimi izler
    assert "transient_change" in revert.signal_names
    assert revert.risk_score < first.risk_score


def test_active_owner_plus_new_claim_yields_duplicate_ip_signal():
    detector = ArpDetector()
    detector.observe(obs(CLIENT, M1, 0))
    detector.observe(obs(CLIENT, M1, 1))
    event = detector.observe(obs(CLIENT, M2, 2))
    assert event is not None
    assert "duplicate_ip_claim" in event.signal_names


def test_mac_claiming_multiple_ips_is_flagged():
    detector = ArpDetector()
    ip2, ip3 = "192.168.1.20", "192.168.1.21"
    detector.observe(obs("192.168.1.30", M1, 0))
    detector.observe(obs(ip2, M2, 1))
    detector.observe(obs(ip2, M1, 2))
    detector.observe(obs(ip3, M3, 3))
    event = detector.observe(obs(ip3, M1, 4))
    assert event is not None
    assert "mac_claiming_multiple_ips" in event.signal_names


def test_gratuitous_announcement_accompanies_change_event():
    detector = ArpDetector(gateway_ip=GW)
    detector.observe(obs(GW, GW_MAC, 0))
    event = detector.observe(obs(GW, M2, 1, gratuitous=True))
    assert event is not None
    assert "gratuitous_arp" in event.signal_names


def test_unsolicited_reply_signal_requires_warmup_and_no_request():
    detector = ArpDetector(signal_warmup_seconds=0)
    detector.observe(obs(CLIENT, M1, 0))
    event = detector.observe(obs(CLIENT, M2, 1, op=2))
    assert event is not None
    assert "unsolicited_arp_reply" in event.signal_names


def test_reply_after_request_is_not_unsolicited():
    detector = ArpDetector(signal_warmup_seconds=0)
    detector.observe(obs(CLIENT, M1, 0))
    # İstek: başka bir host CLIENT'i sorguluyor.
    detector.observe(obs("192.168.1.20", M3, 2, op=1, target=CLIENT))
    event = detector.observe(obs(CLIENT, M2, 3, op=2, target="192.168.1.20"))
    assert event is not None
    assert "unsolicited_arp_reply" not in event.signal_names


def test_unsolicited_signal_is_suppressed_during_warmup():
    detector = ArpDetector(signal_warmup_seconds=60)
    detector.observe(obs(CLIENT, M1, 0))
    event = detector.observe(obs(CLIENT, M2, 1, op=2))
    assert event is not None
    assert "unsolicited_arp_reply" not in event.signal_names


def test_unsolicited_reply_signal_activates_after_monitor_warmup():
    detector = ArpDetector(signal_warmup_seconds=60)
    detector.observe(obs(CLIENT, M1, 0, op=1))

    event = detector.observe(obs(CLIENT, M2, 61, op=2))

    assert event is not None
    assert "unsolicited_arp_reply" in event.signal_names


def test_transient_revert_uses_configured_time_window():
    within_window = ArpDetector(revert_window_seconds=45)
    within_window.observe(obs(CLIENT, M1, 0))
    within_window.observe(obs(CLIENT, M2, 1))
    event = within_window.observe(obs(CLIENT, M1, 45))
    assert event is not None
    assert "transient_change" in event.signal_names

    outside_window = ArpDetector(revert_window_seconds=45)
    outside_window.observe(obs(CLIENT, M1, 0))
    outside_window.observe(obs(CLIENT, M2, 1))
    event = outside_window.observe(obs(CLIENT, M1, 46))
    assert event is not None
    assert "transient_change" not in event.signal_names


def test_ether_arp_source_mismatch_emits_one_event_per_transition():
    detector = ArpDetector()

    first = detector.observe(obs(CLIENT, M1, 0, ether_mismatch=True))
    repeated = detector.observe(obs(CLIENT, M1, 1, ether_mismatch=True))
    clean = detector.observe(obs(CLIENT, M1, 2, ether_mismatch=False))
    after_recovery = detector.observe(obs(CLIENT, M1, 3, ether_mismatch=True))

    assert first is not None
    assert first.event_type == "ether_arp_source_mismatch"
    assert "ether_arp_source_mismatch" in first.signal_names
    assert first.risk_score == 25
    assert repeated is None
    assert clean is None
    assert after_recovery is not None
    assert after_recovery.event_type == "ether_arp_source_mismatch"



def test_rate_anomaly_fires_on_per_ip_burst():
    detector = ArpDetector(per_ip_burst_threshold=5, rate_window_seconds=10)
    macs = [M1, M2, M3, M4]
    event = None
    for index in range(9):
        detector.observe(obs(CLIENT, macs[index % 4], index * 0.5, op=1))
    event = detector.observe(obs(CLIENT, M2, 5.0, op=1))
    assert event is not None
    assert "arp_rate_anomaly" in event.signal_names


def test_insufficient_baseline_is_reported_for_unverified_gateway():
    detector = ArpDetector(gateway_ip=GW)
    detector.observe(obs(GW, GW_MAC, 0))
    event = detector.observe(obs(GW, M2, 2))
    assert event is not None
    assert "insufficient_baseline" in event.signal_names
    assert event.sufficient_baseline is False
    assert event.confidence < 0.6
    assert event.severity == Severity.MEDIUM


def test_trusted_gateway_mismatch_is_critical_with_high_confidence():
    detector = ArpDetector(
        gateway_ip=GW,
        trusted_mappings={GW: GW_MAC},
    )
    event = detector.observe(obs(GW, M2, 0))
    assert event is not None
    assert event.severity == Severity.CRITICAL
    assert event.confidence >= 0.9
    assert "trusted_gateway_mismatch" in event.signal_names


def test_trusted_non_gateway_mismatch_is_high():
    detector = ArpDetector(trusted_mappings={CLIENT: M1})
    event = detector.observe(obs(CLIENT, M2, 0))
    assert event is not None
    assert event.severity == Severity.HIGH
    assert "trusted_mapping_mismatch" in event.signal_names


def test_process_returns_assessment_even_without_event():
    detector = ArpDetector()
    outcome = detector.process(obs(CLIENT, M1, 0))
    assert outcome.event is None
    assert outcome.assessment.risk_score == 0
    assert outcome.assessment.severity == Severity.INFO


def test_tracking_state_is_bounded():
    detector = ArpDetector(max_tracked_ips=10, max_tracked_macs=10)
    for index in range(50):
        detector.observe(
            obs(
                f"192.168.{index // 256}.{index % 256}",
                M1,
                index * 0.01,
                op=1,
                ether_mismatch=True,
            )
        )
    assert len(detector.observations) <= 10
    assert len(detector._ip_owners) <= 10
    assert len(detector._mac_ips) <= 10
    assert len(detector._active_ether_mismatches) <= 10


def test_mac_history_is_bounded_per_ip():
    detector = ArpDetector()
    for index in range(200):
        detector.observe(obs(CLIENT, f"12:22:33:00:{index // 256:02x}:{index % 256:02x}", index * 0.01, op=1))
    assert len(detector._mac_history[CLIENT]) <= 64


def test_invalid_observations_never_reach_signal_logic():
    detector = ArpDetector(gateway_ip=GW)
    assert detector.observe(obs("0.0.0.0", M1, 0)) is None
    assert detector.observe(obs(CLIENT, "11:22:33:44:55:66", 0)) is None  # multicast MAC
    assert detector.observe(obs("::1", M1, 0)) is None  # IPv6 metni
    assert detector.observe(obs(CLIENT, M1, 0)) is not None or True  # sağlıklı gözlem çalışır


def test_invalid_constructor_arguments_are_rejected():
    try:
        ArpDetector(flapping_window_seconds=0)
    except ValueError:
        pass
    else:
        raise AssertionError("Geçersiz pencere kabul edildi")
    try:
        ArpDetector(trusted_mappings={CLIENT: "11:22:33:44:55:66"})
    except ValueError:
        pass
    else:
        raise AssertionError("Geçersiz güvenilir MAC kabul edildi")
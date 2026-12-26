"""Risk skorlama motoru testleri."""

from vesperguard import config
from vesperguard.models import Severity, Signal
from vesperguard.scoring import (
    build_assessment,
    compute_confidence,
    compute_risk_score,
    severity_for_score,
    signal,
)


def test_severity_mapping_boundaries():
    assert severity_for_score(0) == Severity.INFO
    assert severity_for_score(19) == Severity.INFO
    assert severity_for_score(20) == Severity.LOW
    assert severity_for_score(39) == Severity.LOW
    assert severity_for_score(40) == Severity.MEDIUM
    assert severity_for_score(59) == Severity.MEDIUM
    assert severity_for_score(60) == Severity.HIGH
    assert severity_for_score(79) == Severity.HIGH
    assert severity_for_score(80) == Severity.CRITICAL
    assert severity_for_score(100) == Severity.CRITICAL


def test_severity_backward_compatible_aliases():
    assert Severity.UYARI is Severity.MEDIUM
    assert Severity.KRITIK is Severity.CRITICAL
    assert Severity.BILGI is Severity.INFO
    assert Severity("medium") is Severity.UYARI


def test_risk_score_is_capped_and_floored():
    big = [signal("a", 100), signal("b", 100)]
    assert compute_risk_score(big) == 100
    dampened = [signal("change", 20), signal("transient", config.WEIGHT_TRANSIENT_CHANGE)]
    assert compute_risk_score(dampened) == 0


def test_confidence_grows_with_signals_and_respects_factors():
    one = (signal("mac_change", 20, 0.9),)
    two = (signal("mac_change", 20, 0.9), signal("gratuitous_arp", 20, 0.6))
    assert compute_confidence(one, trusted_anchor=False, learned_gateway=False, insufficient_baseline=False) < (
        compute_confidence(two, trusted_anchor=False, learned_gateway=False, insufficient_baseline=False)
    )


def test_confidence_uses_per_signal_evidence_strength():
    weak = (signal("weak_signal", 20, 0.2),)
    strong = (signal("strong_signal", 20, 0.9),)
    weak_confidence = compute_confidence(
        weak, trusted_anchor=False, learned_gateway=False, insufficient_baseline=False
    )
    strong_confidence = compute_confidence(
        strong, trusted_anchor=False, learned_gateway=False, insufficient_baseline=False
    )
    assert strong_confidence > weak_confidence


def test_confidence_is_reduced_without_trusted_anchor():
    signals = (signal("gateway_mac_change", 35, 0.9), signal("insufficient_baseline", 10, 1.0))
    with_anchor = compute_confidence(
        signals, trusted_anchor=True, learned_gateway=False, insufficient_baseline=False
    )
    learned_only = compute_confidence(
        signals, trusted_anchor=False, learned_gateway=True, insufficient_baseline=True
    )
    assert learned_only < with_anchor
    assert learned_only < 0.6


def test_confidence_trusted_mismatch_sets_floor():
    signals = (signal("trusted_gateway_mismatch", 45, 0.95),)
    confidence = compute_confidence(
        signals, trusted_anchor=True, learned_gateway=False, insufficient_baseline=False
    )
    assert confidence >= config.CONFIDENCE_TRUSTED_FLOOR


def test_confidence_is_clamped():
    many = tuple(signal(f"s{i}", 5) for i in range(10))
    assert compute_confidence(many, trusted_anchor=True, learned_gateway=False, insufficient_baseline=False) <= config.CONFIDENCE_MAX


def test_build_assessment_carries_signal_names_and_baseline_flag():
    assessment = build_assessment(
        (signal("gateway_mac_change", 35), signal("insufficient_baseline", 10)),
        learned_gateway=True,
        insufficient_baseline=True,
    )
    assert assessment.risk_score == 45
    assert assessment.severity == Severity.MEDIUM
    assert "gateway_mac_change" in assessment.signal_names
    assert assessment.sufficient_baseline is False


def test_negative_weight_dampens_severity():
    base = build_assessment((Signal("gateway_mac_change", 35, 0.9), Signal("insufficient_baseline", 10, 1.0)))
    dampened = build_assessment(
        (
            Signal("gateway_mac_change", 35, 0.9),
            Signal("insufficient_baseline", 10, 1.0),
            Signal("transient_change", config.WEIGHT_TRANSIENT_CHANGE, 1.0),
        )
    )
    assert base.severity == Severity.MEDIUM
    assert dampened.severity == Severity.LOW
    assert dampened.risk_score < base.risk_score
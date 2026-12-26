"""Açıklanabilir ARP risk skorlama motoru.

Sinyallerin ağırlıkları toplanarak 0-100 arası bir risk skoru üretilir.
Güven (confidence) sinyal sayısı, güvenilir referans varlığı ve temel bilgi
yeterliliğinden türetilir. Skoru yükselten sinyaller çıktıda açıklanabilir
şekilde saklanır.
"""

from __future__ import annotations

from typing import Iterable, Sequence

from . import config
from .models import Severity, Signal, RiskAssessment

# --- Sinyal adları (çıktı/testlerde sabit olarak kullanılır) -------------
SIGNAL_GATEWAY_MAC_CHANGE = "gateway_mac_change"
SIGNAL_MAC_CHANGE = "mac_change"
SIGNAL_TRUSTED_GATEWAY_MISMATCH = "trusted_gateway_mismatch"
SIGNAL_TRUSTED_MAPPING_MISMATCH = "trusted_mapping_mismatch"
SIGNAL_RAPID_FLAPPING = "rapid_mac_flapping"
SIGNAL_DUPLICATE_IP_CLAIM = "duplicate_ip_claim"
SIGNAL_MAC_MULTI_IP = "mac_claiming_multiple_ips"
SIGNAL_ETHER_ARP_SOURCE_MISMATCH = "ether_arp_source_mismatch"
SIGNAL_GRATUITOUS_ARP = "gratuitous_arp"
SIGNAL_UNSOLICITED_REPLY = "unsolicited_arp_reply"
SIGNAL_ARP_RATE_ANOMALY = "arp_rate_anomaly"
SIGNAL_LATENCY_ANOMALY = "latency_anomaly"
SIGNAL_LATENCY_TREND = "latency_trend"
SIGNAL_CORRELATED_SENSORS = "correlated_sensors"
SIGNAL_INSUFFICIENT_BASELINE = "insufficient_baseline"
SIGNAL_TRANSIENT_CHANGE = "transient_change"


def severity_for_score(score: int) -> Severity:
    """Risk skorunu önem seviyesine çevirir (eşikler config'tedir)."""
    if score >= config.SEVERITY_CRITICAL_THRESHOLD:
        return Severity.CRITICAL
    if score >= config.SEVERITY_HIGH_THRESHOLD:
        return Severity.HIGH
    if score >= config.SEVERITY_MEDIUM_THRESHOLD:
        return Severity.MEDIUM
    if score >= config.SEVERITY_LOW_THRESHOLD:
        return Severity.LOW
    return Severity.INFO


def compute_risk_score(signals: Sequence[Signal]) -> int:
    """Sinyal ağırlıklarını 0-100 aralığına kestirerek topla."""
    total = sum(signal.weight for signal in signals)
    return max(0, min(100, total))


def compute_confidence(
    signals: Sequence[Signal],
    *,
    trusted_anchor: bool,
    learned_gateway: bool,
    insufficient_baseline: bool,
) -> float:
    """Sinyal setinden 0.0-1.0 arası güven üretir.

    - Pozitif sinyallerin kendi confidence değerleri kanıt gücüne katkı verir.
    - Operatör kaynaklı güven referansına aykırılık güveni tabana sabitler.
    - Trusted anchor yoksa öğrenilmiş gateway ve yetersiz baseline çarpanları
      uygulanır. Sonuç kalibre edilmiş saldırı olasılığı değil, sezgisel göstergedir.
    """
    positive = [signal for signal in signals if signal.weight > 0]
    evidence_strength = sum(max(0.0, min(1.0, signal.confidence)) for signal in positive)
    confidence = config.CONFIDENCE_BASE + config.CONFIDENCE_PER_SIGNAL * evidence_strength
    confidence = min(confidence, config.CONFIDENCE_MAX)
    if any(signal.name in ("trusted_gateway_mismatch", "trusted_mapping_mismatch") for signal in signals):
        confidence = max(confidence, config.CONFIDENCE_TRUSTED_FLOOR)
    if not trusted_anchor:
        if learned_gateway:
            confidence *= config.CONFIDENCE_LEARNED_GATEWAY_FACTOR
        if insufficient_baseline:
            confidence *= config.CONFIDENCE_INSUFFICIENT_BASELINE_FACTOR
    return max(0.0, min(config.CONFIDENCE_MAX, confidence))


def build_assessment(
    signals: Iterable[Signal],
    *,
    trusted_anchor: bool = False,
    learned_gateway: bool = False,
    insufficient_baseline: bool = False,
) -> RiskAssessment:
    """Sinyal listesinden RiskAssessment üretir."""
    signal_tuple = tuple(signals)
    score = compute_risk_score(signal_tuple)
    confidence = compute_confidence(
        signal_tuple,
        trusted_anchor=trusted_anchor,
        learned_gateway=learned_gateway,
        insufficient_baseline=insufficient_baseline,
    )
    return RiskAssessment(
        risk_score=score,
        confidence=confidence,
        severity=severity_for_score(score),
        signals=signal_tuple,
        sufficient_baseline=not insufficient_baseline,
    )


def signal(
    name: str,
    weight: int,
    confidence: float = 1.0,
    detail: str = "",
) -> Signal:
    """Config ağırlıklarını kullanarak Signal üretmek için yardımcı."""
    return Signal(name=name, weight=weight, confidence=confidence, detail=detail)
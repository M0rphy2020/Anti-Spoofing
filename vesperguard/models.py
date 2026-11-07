"""VesperGuard ortak veri modelleri.

Geriye dönük uyumluluk: Severity.BILGI/UYARI/KRITIK takma ad olarak korunur
(BILGI≡INFO, UYARI≡MEDIUM, KRITIK≡CRITICAL). Olay sınıflarına eklenen risk
alanları varsayılanlı olduğundan mevcut konumsal yapılandırmalar çalışmayı
sürdürür.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Olay önem seviyesi (risk skorundan türetilir)."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    # Geriye dönük uyumluluk takma adları (aynı değere eşlenir).
    BILGI = "info"
    UYARI = "medium"
    KRITIK = "critical"

    @property
    def rank(self) -> int:
        """Sıralama/eşik karşılaştırmaları için 0-4 arası sayısal derece."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

# Türkçe panel/CLI etiketleri.
SEVERITY_LABELS: dict[str, str] = {
    "info": "BİLGİ",
    "low": "DÜŞÜK",
    "medium": "ORTA",
    "high": "YÜKSEK",
    "critical": "KRİTİK",
}


def severity_label(severity: Severity) -> str:
    return SEVERITY_LABELS.get(severity.value, severity.value.upper())


@dataclass(frozen=True)
class ArpObservation:
    ip: str
    mac: str
    interface: str
    timestamp: datetime
    # Aşağıdaki alanlar network.extract_arp_details tarafından doldurulur;
    # varsayılanlar eski kullanım şekliyle uyumludur.
    op: int | None = None
    is_gratuitous: bool = False
    target_ip: str | None = None
    ether_src_mismatch: bool = False


@dataclass(frozen=True)
class Signal:
    """Bir risk sinyalinin açıklanabilir katkısı."""

    name: str
    weight: int
    confidence: float
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "weight": self.weight,
            "confidence": round(self.confidence, 3),
            "detail": self.detail,
        }


@dataclass(frozen=True)
class RiskAssessment:
    """Açıklanabilir risk sonucu.

    risk_score  : 0-100 arası toplam sinyal ağırlığı
    confidence  : 0.0-1.0 arası güven; güvenilir referans eksikliği düşürür
    severity    : risk skorundan türetilen önem seviyesi
    signals     : skora katkı sağlayan sinyaller (negatif ağırlıklı
                  zayıflatıcılar dahil)
    """

    risk_score: int
    confidence: float
    severity: Severity
    signals: tuple[Signal, ...] = ()
    sufficient_baseline: bool = True

    @property
    def signal_names(self) -> tuple[str, ...]:
        return tuple(signal.name for signal in self.signals)

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk_score": self.risk_score,
            "confidence": round(self.confidence, 3),
            "severity": self.severity.value,
            "signals": [signal.to_dict() for signal in self.signals],
            "sufficient_baseline": self.sufficient_baseline,
        }


@dataclass(frozen=True)
class ArpEvent:
    ip: str
    old_mac: str | None
    new_mac: str
    interface: str
    event_type: str
    severity: Severity
    message: str
    timestamp: datetime
    risk_score: int = 0
    confidence: float = 0.0
    signals: tuple[Signal, ...] = ()
    sufficient_baseline: bool = True

    @classmethod
    def now(cls, *, ip, old_mac, new_mac, interface, event_type, severity, message):
        return cls(ip, old_mac, new_mac, interface, event_type, severity, message, datetime.now(timezone.utc))

    @property
    def signal_names(self) -> tuple[str, ...]:
        return tuple(signal.name for signal in self.signals)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ip": self.ip,
            "old_mac": self.old_mac,
            "new_mac": self.new_mac,
            "interface": self.interface,
            "event_type": self.event_type,
            "severity": self.severity.value,
            "message": self.message,
            "timestamp": self.timestamp.isoformat(),
            "risk_score": self.risk_score,
            "confidence": round(self.confidence, 3),
            "signals": [signal.to_dict() for signal in self.signals],
        }
        return payload


@dataclass(frozen=True)
class LatencySample:
    target: str
    milliseconds: float | None
    timestamp: datetime


@dataclass(frozen=True)
class LatencyEvent:
    target: str
    milliseconds: float
    baseline_milliseconds: float
    threshold_milliseconds: float
    severity: Severity
    message: str
    timestamp: datetime
    consecutive_anomalies: int = 1

    @classmethod
    def now(cls, *, target, milliseconds, baseline_milliseconds, threshold_milliseconds, severity, message):
        return cls(target, milliseconds, baseline_milliseconds, threshold_milliseconds, severity, message, datetime.now(timezone.utc))

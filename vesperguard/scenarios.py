"""Sentetik tespit senaryo çerçevesi.

Her senaryo; ARP gözlemleri ve gecikme örneklerinden oluşan deterministik
bir zaman çizelgesini gerçek tespit hattından (ArpDetector + LatencyDetector
+ EventCorrelator) geçirir. Gerçek paket gönderilmez, ağ arayüzüne
erişilmez; tüm olaylar bellekte üretilir.

Senaryolar iki amaçla kullanılır:
- Lab Mode / CLI: tespit hattının beklenen davranışı üretip üretmediğini
  göstermek (expected severity/signals/confidence ile karşılaştırma),
- Benchmark: etiketli (pozitif/negatif) sentetik veri kümesi olarak
  TP/TN/FP/FN metriklerini hesaplamak.

Etiket uyarısı: ``positive`` etiketi "ARP spoofing göstergesi beklenir"
anlamındadır; gerçek saldırı verisi DEĞİLDİR. Negatif senaryolar meşru
davranışlardır (router restart, gürültülü WiFi, benign yeniden yapılandırma).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from . import config
from .correlation import EventCorrelator
from .detector import ArpDetector
from .latency import LatencyDetector
from .models import ArpObservation, LatencySample, Severity

#: Deterministik referans zaman (teste özgü saat kaymalarını önler).
SCENARIO_EPOCH = datetime(2026, 1, 1, tzinfo=timezone.utc)

GATEWAY_IP = "192.168.1.1"
GATEWAY_MAC = "aa:bb:cc:00:00:01"
CLIENT_IP = "192.168.1.10"
CLIENT_MAC = "aa:bb:cc:00:00:10"
SECOND_CLIENT_IP = "192.168.1.11"
SECOND_CLIENT_MAC = "aa:bb:cc:00:00:11"
VICTIM_IP = "192.168.1.50"
VICTIM_MAC = "aa:bb:cc:00:00:50"
ATTACKER_MAC = "12:22:33:00:00:99"
ATTACKER_MAC_2 = "12:22:33:00:00:88"

BASE_LATENCY_MS = 10.0
SPIKE_LATENCY_MS = 40.0


@dataclass(frozen=True)
class Action:
    """Zaman çizelgesi adımı."""

    kind: str  # "arp" veya "latency"
    offset: float  # senaryo başlangıcından saniye
    ip: str = ""
    mac: str = ""
    op: int | None = None
    is_gratuitous: bool = False
    target_ip: str | None = None
    milliseconds: float | None = None

    @staticmethod
    def arp(offset: float, ip: str, mac: str, *, op: int = 2, is_gratuitous: bool = False, target_ip: str | None = None) -> "Action":
        return Action("arp", offset, ip=ip, mac=mac, op=op, is_gratuitous=is_gratuitous, target_ip=target_ip)

    @staticmethod
    def latency(offset: float, milliseconds: float) -> "Action":
        return Action("latency", offset, milliseconds=milliseconds)


@dataclass(frozen=True)
class ScenarioExpectation:
    """Senaryonun üretmesi beklenen tespit sonucu aralığı."""

    min_severity: Severity
    max_severity: Severity
    required_signals: tuple[str, ...] = ()
    forbidden_signals: tuple[str, ...] = ()
    min_confidence: float | None = None
    max_confidence: float | None = None


@dataclass(frozen=True)
class Scenario:
    name: str
    title: str
    description: str
    #: Benchmark etiketi: True → ARP spoofing göstergesi beklenir.
    positive: bool
    expectation: ScenarioExpectation
    actions: tuple[Action, ...]
    gateway_ip: str | None = GATEWAY_IP
    trusted_mappings: dict[str, str] = field(default_factory=dict)
    latency_target: str | None = GATEWAY_IP
    signal_warmup_seconds: float = 0.0


@dataclass(frozen=True)
class ScenarioResult:
    name: str
    title: str
    description: str
    positive: bool
    passed: bool
    failures: tuple[str, ...]
    peak_risk: int
    peak_severity: Severity
    confidence: float
    signals: tuple[str, ...]
    arp_event_count: int
    latency_event_count: int
    correlation_count: int

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "label": "positive" if self.positive else "negative",
            "passed": self.passed,
            "failures": list(self.failures),
            "peak_risk": self.peak_risk,
            "peak_severity": self.peak_severity.value,
            "confidence": round(self.confidence, 3),
            "signals": list(self.signals),
            "arp_event_count": self.arp_event_count,
            "latency_event_count": self.latency_event_count,
            "correlation_count": self.correlation_count,
        }


def run_scenario(scenario: "Scenario | str") -> ScenarioResult:
    """Senaryo zaman çizelgesini gerçek tespit hattından geçirir.

    ``scenario`` bir Scenario nesnesi veya senaryo adı olabilir.
    """
    if isinstance(scenario, str):
        scenario = get_scenario(scenario)
    detector = ArpDetector(
        gateway_ip=scenario.gateway_ip,
        trusted_mappings=dict(scenario.trusted_mappings),
        signal_warmup_seconds=scenario.signal_warmup_seconds,
    )
    latency_target = scenario.latency_target
    latency_detector = (
        LatencyDetector(latency_target, window=12, warmup=5)
        if latency_target and any(action.kind == "latency" for action in scenario.actions)
        else None
    )
    correlator = EventCorrelator(window_seconds=config.CORRELATION_WINDOW_SECONDS, gateway_ip=scenario.gateway_ip)

    arp_events = []
    latency_events = []
    correlations = []

    for action in sorted(scenario.actions, key=lambda item: (item.offset, item.kind)):
        timestamp = SCENARIO_EPOCH + timedelta(seconds=action.offset)
        if action.kind == "arp":
            outcome = detector.process(
                ArpObservation(
                    ip=action.ip,
                    mac=action.mac,
                    interface="scenario",
                    timestamp=timestamp,
                    op=action.op,
                    is_gratuitous=action.is_gratuitous,
                    target_ip=action.target_ip or action.ip,
                )
            )
            if outcome.event is not None:
                arp_events.append(outcome.event)
                correlated = correlator.observe_arp(outcome.event)
                if correlated is not None:
                    correlations.append(correlated)
        elif action.kind == "latency" and latency_detector is not None:
            event = latency_detector.observe(
                LatencySample(latency_target, action.milliseconds, timestamp)
            )
            if event is not None:
                latency_events.append(event)
                correlated = correlator.observe_latency(event)
                if correlated is not None:
                    correlations.append(correlated)

    # Spoofing göstergesi yalnızca ARP katmanı ve korelasyon olaylarıdır;
    # tek başına gecikme olayı ayrı bir sensör kanalıdır ve etikete girmez.
    indicator_events = [*arp_events, *correlations]
    peak_risk = max((event.risk_score for event in indicator_events), default=0)
    peak_severity = Severity.INFO
    for event in indicator_events:
        if event.severity.rank > peak_severity.rank:
            peak_severity = event.severity
    confidence = 0.0
    for event in indicator_events:
        if event.risk_score == peak_risk:
            confidence = max(confidence, event.confidence)
    signals: list[str] = []
    for event in indicator_events:
        for name in event.signal_names:
            if name not in signals:
                signals.append(name)

    expectation = scenario.expectation
    failures: list[str] = []
    if not (
        expectation.min_severity.rank <= peak_severity.rank <= expectation.max_severity.rank
    ):
        failures.append(
            f"beklenen önem aralığı {expectation.min_severity.value}.."
            f"{expectation.max_severity.value}, gerçek {peak_severity.value} (risk={peak_risk})"
        )
    missing = [name for name in expectation.required_signals if name not in signals]
    if missing:
        failures.append(f"beklenen sinyaller eksik: {', '.join(missing)}")
    forbidden = [name for name in expectation.forbidden_signals if name in signals]
    if forbidden:
        failures.append(f"yasak sinyaller üretildi: {', '.join(forbidden)}")
    if expectation.min_confidence is not None and confidence < expectation.min_confidence:
        failures.append(f"güven {confidence:.2f} < {expectation.min_confidence:.2f}")
    if expectation.max_confidence is not None and confidence > expectation.max_confidence:
        failures.append(f"güven {confidence:.2f} > {expectation.max_confidence:.2f}")

    return ScenarioResult(
        name=scenario.name,
        title=scenario.title,
        description=scenario.description,
        positive=scenario.positive,
        passed=not failures,
        failures=tuple(failures),
        peak_risk=peak_risk,
        peak_severity=peak_severity,
        confidence=confidence,
        signals=tuple(signals),
        arp_event_count=len(arp_events),
        latency_event_count=len(latency_events),
        correlation_count=len(correlations),
    )


def _latency_warmup(start: float, *, step: float = 0.5) -> tuple[Action, ...]:
    return tuple(
        Action.latency(start + index * step, BASE_LATENCY_MS) for index in range(5)
    )


SCENARIOS: tuple[Scenario, ...] = (
    Scenario(
        name="NORMAL_NETWORK",
        title="Normal ağ trafiği",
        description="Gateway ve istemciler aynı MAC'leri duyurmaya devam eder; latency normal.",
        positive=False,
        expectation=ScenarioExpectation(
            min_severity=Severity.INFO,
            max_severity=Severity.INFO,
            forbidden_signals=(
                "gateway_mac_change",
                "mac_change",
                "duplicate_ip_claim",
                "rapid_mac_flapping",
            ),
        ),
        actions=(
            Action.arp(0.0, GATEWAY_IP, GATEWAY_MAC, target_ip=CLIENT_IP),
            Action.arp(1.0, CLIENT_IP, CLIENT_MAC),
            Action.arp(2.0, SECOND_CLIENT_IP, SECOND_CLIENT_MAC),
            *_latency_warmup(3.0),
            Action.arp(5.0, GATEWAY_IP, GATEWAY_MAC, target_ip=CLIENT_IP),
            Action.latency(6.0, BASE_LATENCY_MS + 1.0),
            Action.latency(7.0, BASE_LATENCY_MS + 2.0),
        ),
    ),
    Scenario(
        name="GATEWAY_MAC_CHANGE",
        title="Gateway MAC değişimi (öğrenilmiş baseline)",
        description="Güvenilir referans olmadan gateway MAC'i değişir; orta risk ve düşük güven beklenir.",
        positive=True,
        expectation=ScenarioExpectation(
            min_severity=Severity.MEDIUM,
            max_severity=Severity.MEDIUM,
            required_signals=("gateway_mac_change", "insufficient_baseline"),
            min_confidence=0.30,
            max_confidence=0.60,
        ),
        actions=(
            Action.arp(0.0, CLIENT_IP, CLIENT_MAC, op=1, target_ip=GATEWAY_IP),
            Action.arp(0.1, GATEWAY_IP, GATEWAY_MAC, target_ip=CLIENT_IP),
            Action.arp(2.0, CLIENT_IP, CLIENT_MAC, op=1, target_ip=GATEWAY_IP),
            Action.arp(2.1, GATEWAY_IP, GATEWAY_MAC, target_ip=CLIENT_IP),
            # Önceki sahip 20 saniyelik duplicate penceresi dışına çıkar;
            # böylece tek başına MAC değişimi (meşru failover benzeri) izole edilir.
            Action.arp(24.9, CLIENT_IP, CLIENT_MAC, op=1, target_ip=GATEWAY_IP),
            Action.arp(25.0, GATEWAY_IP, ATTACKER_MAC, target_ip=CLIENT_IP),
        ),
    ),
    Scenario(
        name="NON_GATEWAY_MAC_CHANGE",
        title="Normal istemci MAC değişimi",
        description="İstemci cihazı (DHCP/interface/VM değişimi) tek seferde yeni MAC duyurur; düşük risk.",
        positive=False,
        expectation=ScenarioExpectation(
            min_severity=Severity.LOW,
            max_severity=Severity.LOW,
            required_signals=("mac_change",),
            forbidden_signals=("duplicate_ip_claim", "rapid_mac_flapping", "gateway_mac_change"),
        ),
        actions=(
            Action.arp(0.0, CLIENT_IP, CLIENT_MAC, op=1),
            Action.arp(5.0, CLIENT_IP, SECOND_CLIENT_MAC, op=1),
        ),
    ),
    Scenario(
        name="RAPID_MAC_FLAPPING",
        title="Hızlı MAC flapping",
        description="Aynı IP kısa sürede beş farklı MAC tarafından duyurulur.",
        positive=True,
        expectation=ScenarioExpectation(
            min_severity=Severity.HIGH,
            max_severity=Severity.CRITICAL,
            required_signals=("rapid_mac_flapping", "mac_change"),
            min_confidence=0.55,
            max_confidence=0.75,
        ),
        actions=(
            Action.arp(0.0, CLIENT_IP, CLIENT_MAC, op=1),
            Action.arp(1.0, CLIENT_IP, SECOND_CLIENT_MAC, op=1),
            Action.arp(2.0, CLIENT_IP, ATTACKER_MAC, op=1),
            Action.arp(3.0, CLIENT_IP, ATTACKER_MAC_2, op=1),
            Action.arp(4.0, CLIENT_IP, GATEWAY_MAC, op=1),
        ),
    ),
    Scenario(
        name="GRATUITOUS_ARP_ANOMALY",
        title="Gratuitous ARP anomalisi",
        description="Gateway IP'si gratuitous ARP ile saldırgan MAC'ince duyurulur.",
        positive=True,
        expectation=ScenarioExpectation(
            min_severity=Severity.HIGH,
            max_severity=Severity.CRITICAL,
            required_signals=("gateway_mac_change", "gratuitous_arp"),
            min_confidence=0.50,
            max_confidence=0.80,
        ),
        actions=(
            Action.arp(0.0, GATEWAY_IP, GATEWAY_MAC, target_ip=CLIENT_IP),
            Action.arp(
                5.0,
                GATEWAY_IP,
                ATTACKER_MAC,
                op=2,
                is_gratuitous=True,
                target_ip=GATEWAY_IP,
            ),
        ),
    ),
    Scenario(
        name="ARP_BURST",
        title="ARP paket patlaması",
        description="Tek IP için kısa sürede yoğun, MAC'ler değişen ARP gözlemi akışı.",
        positive=True,
        expectation=ScenarioExpectation(
            min_severity=Severity.HIGH,
            max_severity=Severity.CRITICAL,
            required_signals=("arp_rate_anomaly",),
            min_confidence=0.70,
            max_confidence=1.0,
        ),
        actions=tuple(
            Action.arp(
                index * 0.4,
                CLIENT_IP,
                (CLIENT_MAC, SECOND_CLIENT_MAC, ATTACKER_MAC)[index % 3],
                op=1,
            )
            for index in range(15)
        ),
    ),
    Scenario(
        name="DUPLICATE_IP",
        title="Duplicate IP talebi",
        description="Meşru sahip aktif duyurmaya devam ederken saldırgan gratuitous ARP ile aynı IP'yi alır.",
        positive=True,
        expectation=ScenarioExpectation(
            min_severity=Severity.HIGH,
            max_severity=Severity.CRITICAL,
            required_signals=("duplicate_ip_claim",),
            min_confidence=0.70,
            max_confidence=0.90,
        ),
        actions=(
            Action.arp(0.0, CLIENT_IP, CLIENT_MAC, op=1, target_ip=VICTIM_IP),
            Action.arp(0.1, VICTIM_IP, VICTIM_MAC, target_ip=CLIENT_IP),
            Action.arp(1.0, CLIENT_IP, CLIENT_MAC, op=1, target_ip=VICTIM_IP),
            Action.arp(1.1, VICTIM_IP, VICTIM_MAC, target_ip=CLIENT_IP),
            Action.arp(
                2.5,
                VICTIM_IP,
                ATTACKER_MAC,
                op=2,
                is_gratuitous=True,
                target_ip=VICTIM_IP,
            ),
            Action.arp(3.0, CLIENT_IP, CLIENT_MAC, op=1, target_ip=VICTIM_IP),
            Action.arp(3.1, VICTIM_IP, VICTIM_MAC, target_ip=CLIENT_IP),
            Action.arp(
                4.5,
                VICTIM_IP,
                ATTACKER_MAC,
                op=2,
                is_gratuitous=True,
                target_ip=VICTIM_IP,
            ),
            Action.arp(5.0, CLIENT_IP, CLIENT_MAC, op=1, target_ip=VICTIM_IP),
            Action.arp(5.1, VICTIM_IP, VICTIM_MAC, target_ip=CLIENT_IP),
        ),
    ),
    Scenario(
        name="LATENCY_SPIKE",
        title="Tek başına gecikme sıçraması",
        description="ARP değişimi olmadan tek gecikme sıçraması; ayrı sensör kanalı, spoofing göstergesi sayılmaz.",
        positive=False,
        expectation=ScenarioExpectation(
            min_severity=Severity.INFO,
            max_severity=Severity.INFO,
        ),
        actions=(
            *_latency_warmup(0.0),
            Action.latency(3.0, SPIKE_LATENCY_MS),
        ),
    ),
    Scenario(
        name="ARP_PLUS_LATENCY_CORRELATION",
        title="ARP + gecikme korelasyonu",
        description="Gateway MAC değişimi ile gecikme anomalisi aynı pencereye düşer; kritik korelasyon.",
        positive=True,
        expectation=ScenarioExpectation(
            min_severity=Severity.CRITICAL,
            max_severity=Severity.CRITICAL,
            required_signals=("gateway_mac_change", "latency_anomaly", "correlated_sensors"),
            min_confidence=0.55,
            max_confidence=0.75,
        ),
        actions=(
            Action.arp(0.0, CLIENT_IP, CLIENT_MAC, op=1, target_ip=GATEWAY_IP),
            Action.arp(0.1, GATEWAY_IP, GATEWAY_MAC, target_ip=CLIENT_IP),
            *_latency_warmup(1.0),
            Action.arp(4.9, CLIENT_IP, CLIENT_MAC, op=1, target_ip=GATEWAY_IP),
            Action.arp(5.0, GATEWAY_IP, ATTACKER_MAC, target_ip=CLIENT_IP),
            Action.latency(7.0, SPIKE_LATENCY_MS),
        ),
    ),
    Scenario(
        name="BENIGN_NETWORK_RECONFIGURATION",
        title="Meşru ağ yeniden yapılandırma",
        description="Yeni cihazlar ağa katılır, mevcut cihazlar aynı MAC'leri yeniden duyurur; olay üretilmemeli.",
        positive=False,
        expectation=ScenarioExpectation(
            min_severity=Severity.INFO,
            max_severity=Severity.INFO,
            forbidden_signals=("mac_change", "gateway_mac_change", "duplicate_ip_claim"),
        ),
        actions=(
            Action.arp(0.0, GATEWAY_IP, GATEWAY_MAC, target_ip=CLIENT_IP),
            Action.arp(1.0, CLIENT_IP, CLIENT_MAC),
            Action.arp(2.0, SECOND_CLIENT_IP, SECOND_CLIENT_MAC),
            Action.arp(3.5, "192.168.1.20", "aa:bb:cc:00:00:20"),
            Action.arp(4.0, GATEWAY_IP, GATEWAY_MAC, target_ip=CLIENT_IP),
            Action.arp(4.5, CLIENT_IP, CLIENT_MAC),
        ),
    ),
    Scenario(
        name="ROUTER_RESTART",
        title="Router yeniden başlatma",
        description="Router aynı MAC ile geri döner; geçici gecikme anomalisi ARP göstergesi üretmemeli.",
        positive=False,
        expectation=ScenarioExpectation(
            min_severity=Severity.INFO,
            max_severity=Severity.INFO,
            forbidden_signals=("gateway_mac_change", "mac_change", "duplicate_ip_claim"),
        ),
        actions=(
            Action.arp(0.0, GATEWAY_IP, GATEWAY_MAC, target_ip=CLIENT_IP),
            *_latency_warmup(1.0),
            Action.latency(4.0, SPIKE_LATENCY_MS),
            Action.arp(6.0, GATEWAY_IP, GATEWAY_MAC, target_ip=CLIENT_IP),
            Action.latency(7.0, BASE_LATENCY_MS),
        ),
    ),
    Scenario(
        name="NOISY_WIFI",
        title="Gürültülü WiFi koşulları",
        description="Yüksek varyanslı gecikme örnekleri adaptif eşik altında kalır; yanlış alarm yok.",
        positive=False,
        expectation=ScenarioExpectation(
            min_severity=Severity.INFO,
            max_severity=Severity.INFO,
        ),
        actions=(
            Action.latency(0.0, 10.0),
            Action.latency(0.5, 20.0),
            Action.latency(1.0, 10.0),
            Action.latency(1.5, 22.0),
            Action.latency(2.0, 10.0),
            Action.latency(2.5, 18.0),
            Action.latency(3.0, 24.0),
            Action.latency(3.5, 10.0),
            Action.arp(4.0, GATEWAY_IP, GATEWAY_MAC, target_ip=CLIENT_IP),
        ),
    ),
    Scenario(
        name="INSUFFICIENT_BASELINE",
        title="Yetersiz temel bilgi",
        description="Güvenilir referans yokken gateway MAC değişimi; düşük güven açıkça raporlanmalı.",
        positive=False,
        expectation=ScenarioExpectation(
            min_severity=Severity.MEDIUM,
            max_severity=Severity.MEDIUM,
            required_signals=("gateway_mac_change", "insufficient_baseline"),
        ),
        actions=(
            Action.arp(0.0, CLIENT_IP, CLIENT_MAC, op=1, target_ip=GATEWAY_IP),
            Action.arp(0.1, GATEWAY_IP, GATEWAY_MAC, target_ip=CLIENT_IP),
            Action.arp(2.9, CLIENT_IP, CLIENT_MAC, op=1, target_ip=GATEWAY_IP),
            Action.arp(3.0, GATEWAY_IP, SECOND_CLIENT_MAC, target_ip=CLIENT_IP),
        ),
    ),
    Scenario(
        name="MULTIPLE_SIMULTANEOUS_ANOMALIES",
        title="Eşzamanlı çoklu anomaliler",
        description="Güvenilir referans çelişkisi, gratuitous duyuru, duplicate IP ve gecikme anomalisi birlikte.",
        positive=True,
        expectation=ScenarioExpectation(
            min_severity=Severity.CRITICAL,
            max_severity=Severity.CRITICAL,
            required_signals=(
                "trusted_gateway_mismatch",
                "gateway_mac_change",
                "gratuitous_arp",
                "duplicate_ip_claim",
                "latency_anomaly",
                "correlated_sensors",
            ),
            min_confidence=0.85,
            max_confidence=1.0,
        ),
        actions=(
            Action.arp(0.0, GATEWAY_IP, GATEWAY_MAC, target_ip=CLIENT_IP),
            Action.arp(1.0, CLIENT_IP, CLIENT_MAC, op=1, target_ip=GATEWAY_IP),
            Action.arp(1.1, GATEWAY_IP, GATEWAY_MAC, target_ip=CLIENT_IP),
            Action.arp(2.0, CLIENT_IP, CLIENT_MAC, op=1, target_ip=GATEWAY_IP),
            Action.arp(2.1, GATEWAY_IP, GATEWAY_MAC, target_ip=CLIENT_IP),
            Action.arp(
                3.0,
                GATEWAY_IP,
                ATTACKER_MAC,
                op=2,
                is_gratuitous=True,
                target_ip=GATEWAY_IP,
            ),
            Action.arp(
                5.0,
                CLIENT_IP,
                ATTACKER_MAC,
                op=2,
                is_gratuitous=True,
                target_ip=CLIENT_IP,
            ),
            *_latency_warmup(1.5),
            Action.latency(7.0, SPIKE_LATENCY_MS),
        ),
        trusted_mappings={GATEWAY_IP: GATEWAY_MAC},
    ),
)

SCENARIO_NAMES: tuple[str, ...] = tuple(scenario.name for scenario in SCENARIOS)


def get_scenario(name: str) -> Scenario:
    for scenario in SCENARIOS:
        if scenario.name == name:
            return scenario
    raise KeyError(f"Bilinmeyen senaryo: {name!r}")


def run_all_scenarios() -> list[ScenarioResult]:
    return [run_scenario(scenario) for scenario in SCENARIOS]
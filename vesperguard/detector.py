"""ARP tespit motoru: IP→MAC değişimlerini bağlam içinde değerlendirir.

Tasarım ilkeleri:

- Tek bir MAC değişimi tek başına "spoofing" anlamına gelmez; değişim,
  flapping, duplicate IP claim, gratuitous ARP, ARP hızı ve güvenilir
  referans durumu birlikte değerlendirilerek açıklanabilir bir risk skoru
  üretilir.
- "İlk görülen MAC kesin doğrudur" varsayımı yoktur: güvenilir referans
  yoksa ilk gözlem yalnızca öğrenilmiş baseline'dır ve çıktıda
  ``insufficient_baseline`` sinyali ile güven düşürülür.
- Tüm durum sınırlıdır (bounded); uzun süreli monitörde bellek büyümez.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime

from . import config
from . import scoring as sc
from .models import ArpEvent, ArpObservation, RiskAssessment, Signal
from .validation import is_valid_arp_sender_ip, is_valid_unicast_mac, normalize_ipv4, normalize_mac


@dataclass(frozen=True)
class DetectionOutcome:
    """Tek bir gözlemin sonucu: risk değerlendirmesi + oluşan olay."""

    assessment: RiskAssessment
    event: ArpEvent | None = None


@dataclass
class ArpDetector:
    """Detect IP-to-MAC changes and mismatches against operator-trusted mappings.

    Without trusted_mappings, the first valid observation is only a learned
    baseline; it is not proof that the mapping is legitimate. Assessments
    produced without a trusted anchor carry lower confidence and, for the
    gateway, an explicit ``insufficient_baseline`` signal.
    """

    gateway_ip: str | None = None
    observations: dict[str, str] = field(default_factory=dict)
    trusted_mappings: dict[str, str] = field(default_factory=dict)
    flapping_window_seconds: float = config.FLAPPING_WINDOW_SECONDS
    flapping_mac_threshold: int = config.FLAPPING_MAC_THRESHOLD
    duplicate_ip_window_seconds: float = config.DUPLICATE_IP_WINDOW_SECONDS
    multi_ip_window_seconds: float = config.MULTI_IP_WINDOW_SECONDS
    multi_ip_threshold: int = config.MULTI_IP_THRESHOLD
    rate_window_seconds: float = config.RATE_WINDOW_SECONDS
    rate_burst_threshold: int = config.RATE_BURST_THRESHOLD
    per_ip_burst_threshold: int = config.PER_IP_BURST_THRESHOLD
    unsolicited_window_seconds: float = config.UNSOLICITED_WINDOW_SECONDS
    signal_warmup_seconds: float = config.SIGNAL_WARMUP_SECONDS
    revert_window_seconds: float = config.REVERT_WINDOW_SECONDS
    max_tracked_ips: int = config.MAX_TRACKED_IPS
    max_tracked_macs: int = config.MAX_TRACKED_MACS
    _active_mismatches: dict[str, str] = field(default_factory=dict, init=False, repr=False)
    _mac_history: dict[str, deque] = field(default_factory=dict, init=False, repr=False)
    _mac_first_seen: dict[str, dict[str, datetime]] = field(default_factory=dict, init=False, repr=False)
    _ip_owners: "OrderedDict[str, OrderedDict[str, datetime]]" = field(
        default_factory=OrderedDict, init=False, repr=False
    )
    _mac_ips: "OrderedDict[str, OrderedDict[str, datetime]]" = field(
        default_factory=OrderedDict, init=False, repr=False
    )
    _ip_obs_times: dict[str, deque] = field(default_factory=dict, init=False, repr=False)
    _global_obs_times: deque = field(default_factory=deque, init=False, repr=False)
    _recent_requests: deque = field(default_factory=deque, init=False, repr=False)
    _last_seen_at: datetime | None = field(default=None, init=False, repr=False)
    _started_at: datetime | None = field(default=None, init=False, repr=False)
    _active_ether_mismatches: dict[str, str] = field(default_factory=dict, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.gateway_ip:
            self.gateway_ip = normalize_ipv4(self.gateway_ip)

        if self.flapping_window_seconds <= 0:
            raise ValueError("flapping_window_seconds sıfırdan büyük olmalıdır.")
        if self.flapping_mac_threshold < 2:
            raise ValueError("flapping_mac_threshold en az 2 olmalıdır.")
        if self.rate_window_seconds <= 0 or self.rate_burst_threshold < 1:
            raise ValueError("Geçersiz ARP hız eşiği.")
        if self.max_tracked_ips < 1 or self.max_tracked_macs < 1:
            raise ValueError("İzleme kapasiteleri en az 1 olmalıdır.")

        clean_observations: dict[str, str] = {}
        for ip, mac in self.observations.items():
            normalized_ip = normalize_ipv4(ip)
            if normalized_ip and is_valid_arp_sender_ip(normalized_ip) and is_valid_unicast_mac(mac):
                clean_observations[normalized_ip] = normalize_mac(mac)
        self.observations = clean_observations

        clean_trusted: dict[str, str] = {}
        for ip, mac in self.trusted_mappings.items():
            normalized_ip = normalize_ipv4(ip)
            if not normalized_ip or not is_valid_arp_sender_ip(normalized_ip):
                raise ValueError(f"Geçersiz güvenilir IPv4 eşlemesi: {ip!r}")
            if not is_valid_unicast_mac(mac):
                raise ValueError(f"Güvenilir MAC adresi geçerli bir unicast MAC olmalı: {mac!r}")
            clean_trusted[normalized_ip] = normalize_mac(mac)
        self.trusted_mappings = clean_trusted

        for ip, mac in clean_trusted.items():
            self.observations.setdefault(ip, mac)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def observe(self, observation: ArpObservation) -> ArpEvent | None:
        """Geriye dönük uyumlu API: yalnızca oluşan olayı döndürür."""
        return self.process(observation).event

    def process(self, observation: ArpObservation) -> DetectionOutcome:
        """Gözlemi işler; açıklanabilir risk değerlendirmesi ve olay üretir."""
        neutral = sc.build_assessment(())
        ip = normalize_ipv4(observation.ip)
        if ip is None or not is_valid_arp_sender_ip(ip):
            return DetectionOutcome(neutral)
        if not is_valid_unicast_mac(observation.mac):
            return DetectionOutcome(neutral)
        mac = normalize_mac(observation.mac)
        now = observation.timestamp
        self._remember_clock(now)
        is_gateway = ip == self.gateway_ip
        trusted = self.trusted_mappings.get(ip)

        self._update_trackers(ip, mac, observation, now)
        rate_signal = self._rate_signal(ip, now)
        rate_signals = [rate_signal] if rate_signal else []
        ether_mismatch_new = False
        if observation.ether_src_mismatch:
            ether_mismatch_new = self._active_ether_mismatches.get(ip) != mac
            self._active_ether_mismatches[ip] = mac
            rate_signals.append(
                sc.signal(
                    sc.SIGNAL_ETHER_ARP_SOURCE_MISMATCH,
                    config.WEIGHT_ETHER_ARP_SOURCE_MISMATCH,
                    0.8,
                    "Ethernet kaynak MAC adresi ile ARP kaynak MAC adresi uyuşmuyor.",
                )
            )
        else:
            self._active_ether_mismatches.pop(ip, None)

        def finish(
            signals: list[Signal],
            *,
            learned_gateway: bool,
            event_type: str | None = None,
            old_mac: str | None = None,
            message: str | None = None,
        ) -> DetectionOutcome:
            insufficient = any(s.name == sc.SIGNAL_INSUFFICIENT_BASELINE for s in signals)
            assessment = sc.build_assessment(
                signals,
                trusted_anchor=trusted is not None,
                learned_gateway=learned_gateway,
                insufficient_baseline=insufficient,
            )
            if event_type is None and ether_mismatch_new:
                event_type = "ether_arp_source_mismatch"
                message = (
                    "Ethernet kaynak MAC adresi ile ARP kaynak MAC adresi uyuşmuyor."
                )
            event = None
            if event_type is not None and message is not None:
                event = ArpEvent(
                    ip=ip,
                    old_mac=old_mac,
                    new_mac=mac,
                    interface=observation.interface,
                    event_type=event_type,
                    severity=assessment.severity,
                    message=message,
                    timestamp=observation.timestamp,
                    risk_score=assessment.risk_score,
                    confidence=assessment.confidence,
                    signals=assessment.signals,
                    sufficient_baseline=assessment.sufficient_baseline,
                )
            return DetectionOutcome(assessment, event)

        # --- Güvenilir referans yolu -----------------------------------
        if trusted is not None:
            self.observations[ip] = mac
            if mac == trusted:
                self._active_mismatches.pop(ip, None)
                return finish(rate_signals, learned_gateway=False)
            if self._active_mismatches.get(ip) == mac:
                context = self._context_signals(
                    ip, mac, observation, now, list(rate_signals), gateway_change=is_gateway,
                )
                return finish(context, learned_gateway=False)
            self._active_mismatches[ip] = mac
            context = self._context_signals(
                ip, mac, observation, now, list(rate_signals), gateway_change=is_gateway,
            )
            if is_gateway:
                signals = [
                    sc.signal(
                        sc.SIGNAL_TRUSTED_GATEWAY_MISMATCH,
                        config.WEIGHT_TRUSTED_GATEWAY_MISMATCH,
                        0.95,
                        f"Güvenilir referansla çelişki: {trusted} -> {mac}",
                    ),
                    sc.signal(
                        sc.SIGNAL_GATEWAY_MAC_CHANGE,
                        config.WEIGHT_GATEWAY_MAC_CHANGE,
                        0.9,
                        f"Ağ geçidi MAC değişimi: {trusted} -> {mac}",
                    ),
                    *context,
                ]
                event_type = "trusted_gateway_mac_mismatch"
                message = f"Güvenilir ağ geçidi MAC adresiyle uyuşmuyor: {trusted} -> {mac}"
            else:
                signals = [
                    sc.signal(
                        sc.SIGNAL_TRUSTED_MAPPING_MISMATCH,
                        config.WEIGHT_TRUSTED_MAPPING_MISMATCH,
                        0.9,
                        f"Güvenilir referansla çelişki ({ip}): {trusted} -> {mac}",
                    ),
                    sc.signal(
                        sc.SIGNAL_MAC_CHANGE,
                        config.WEIGHT_MAC_CHANGE,
                        0.9,
                        f"{ip} için MAC değişimi: {trusted} -> {mac}",
                    ),
                    *context,
                ]
                event_type = "trusted_ip_mac_mismatch"
                message = f"Güvenilir IP-MAC eşleşmesi uyuşmuyor ({ip}): {trusted} -> {mac}"
            return finish(
                signals,
                learned_gateway=False,
                event_type=event_type,
                old_mac=trusted,
                message=message,
            )

        # --- Öğrenilmiş baseline yolu -----------------------------------
        previous = self.observations.get(ip)
        if previous is None:
            self.observations[ip] = mac
            self._evict_overflow()
            insufficient = is_gateway
            first = self._first_observation_signals(insufficient)
            return finish(
                [*rate_signals, *first],
                learned_gateway=insufficient,
            )
        if previous == mac:
            return finish(rate_signals, learned_gateway=False)

        self.observations[ip] = mac
        context = self._context_signals(
            ip, mac, observation, now, list(rate_signals), gateway_change=is_gateway,
        )
        if is_gateway:
            change = sc.signal(
                sc.SIGNAL_GATEWAY_MAC_CHANGE,
                config.WEIGHT_GATEWAY_MAC_CHANGE,
                0.9,
                f"Ağ geçidi MAC değişimi: {previous} -> {mac}",
            )
            event_type = "gateway_mac_change"
            message = f"Ağ geçidinin MAC adresi değişti: {previous} -> {mac}"
        else:
            change = sc.signal(
                sc.SIGNAL_MAC_CHANGE,
                config.WEIGHT_MAC_CHANGE,
                0.9,
                f"{ip} için MAC değişimi: {previous} -> {mac}",
            )
            event_type = "ip_mac_change"
            message = f"{ip} adresi için MAC değişti: {previous} -> {mac}"
        return finish(
            [change, *context],
            learned_gateway=is_gateway,
            event_type=event_type,
            old_mac=previous,
            message=message,
        )

    # ------------------------------------------------------------------
    # İç yardımcılar
    # ------------------------------------------------------------------
    def _remember_clock(self, now: datetime) -> None:
        if self._started_at is None:
            self._started_at = now
        if self._last_seen_at is None or now > self._last_seen_at:
            self._last_seen_at = now

    def _warmup_elapsed(self, now: datetime) -> bool:
        if self._started_at is None:
            return False
        return (now - self._started_at).total_seconds() >= self.signal_warmup_seconds

    def _first_observation_signals(self, insufficient: bool) -> list[Signal]:
        if not insufficient:
            return []
        return [
            sc.signal(
                sc.SIGNAL_INSUFFICIENT_BASELINE,
                config.WEIGHT_INSUFFICIENT_BASELINE,
                1.0,
                "Güvenilir referans yok; bu ilk gözlem yalnızca öğrenilmiş baseline'dır.",
            )
        ]

    def _context_signals(
        self,
        ip: str,
        mac: str,
        observation: ArpObservation,
        now: datetime,
        base_signals: list[Signal],
        *,
        gateway_change: bool,
    ) -> list[Signal]:
        """Değişim olayına bağlamsal sinyaller üretir."""
        signals = list(base_signals)

        flapping_count = self._distinct_macs_recent(ip, now)
        if flapping_count >= self.flapping_mac_threshold:
            extra = flapping_count - 2
            weight = min(
                config.WEIGHT_RAPID_FLAPPING_BASE
                + config.WEIGHT_RAPID_FLAPPING_PER_EXTRA_MAC * max(0, extra - 1),
                config.WEIGHT_RAPID_FLAPPING_MAX,
            )
            signals.append(
                sc.signal(
                    sc.SIGNAL_RAPID_FLAPPING,
                    weight,
                    0.85,
                    f"{ip} için kısa sürede {flapping_count} farklı MAC görüldü.",
                )
            )

        conflicting = self._conflicting_claimant(ip, mac, now, observation.is_gratuitous)
        if conflicting is not None:
            signals.append(
                sc.signal(
                    sc.SIGNAL_DUPLICATE_IP_CLAIM,
                    config.WEIGHT_DUPLICATE_IP_CLAIM,
                    0.9,
                    f"{ip} aynı pencerede {conflicting} tarafından da duyuruldu.",
                )
            )

        if self._mac_claims_many_ips(mac, now):
            signals.append(
                sc.signal(
                    sc.SIGNAL_MAC_MULTI_IP,
                    config.WEIGHT_MAC_CLAIMING_MULTIPLE_IPS,
                    0.8,
                    f"{mac} birden fazla IP adresiyle ilişkilendirildi.",
                )
            )

        if observation.is_gratuitous:
            signals.append(
                sc.signal(
                    sc.SIGNAL_GRATUITOUS_ARP,
                    config.WEIGHT_GRATUITOUS_ARP,
                    0.6,
                    "Gratuitous ARP duyurusu değişime eşlik ediyor.",
                )
            )

        if (
            observation.op == 2
            and not observation.is_gratuitous
            and self._warmup_elapsed(now)
            and not self._request_seen_for(observation, now)
        ):
            signals.append(
                sc.signal(
                    sc.SIGNAL_UNSOLICITED_REPLY,
                    config.WEIGHT_UNSOLICITED_ARP_REPLY,
                    0.7,
                    "Son istek kaydında karşılığı olmayan ARP yanıtı.",
                )
            )

        # Geçici değişim zayıflatıcısı: eski MAC hızla geri döndüyse ve
        # flapping/duplicate göstergesi yoksa durum muhtemelen reboot/failover.
        transient_eligible = flapping_count < self.flapping_mac_threshold and conflicting is None
        if transient_eligible and self._is_transient_revert(ip, mac, now):
            signals.append(
                sc.signal(
                    sc.SIGNAL_TRANSIENT_CHANGE,
                    config.WEIGHT_TRANSIENT_CHANGE,
                    1.0,
                    "Eski MAC kısa süre içinde geri döndü; meşru reboot/failover olabilir.",
                )
            )

        if gateway_change and not self.trusted_mappings.get(ip):
            signals.append(
                sc.signal(
                    sc.SIGNAL_INSUFFICIENT_BASELINE,
                    config.WEIGHT_INSUFFICIENT_BASELINE,
                    1.0,
                    "Gateway MAC'i bağımsız bir güven referansıyla doğrulanmadı.",
                )
            )
        return signals

    # --- durum güncelleme ve sınırlandırma -----------------------------
    def _update_trackers(self, ip: str, mac: str, observation: ArpObservation, now: datetime) -> None:
        horizon = max(
            self.flapping_window_seconds,
            self.rate_window_seconds,
            self.revert_window_seconds,
            self.multi_ip_window_seconds,
        )

        history = self._mac_history.get(ip)
        if history is None:
            history = deque(maxlen=config.MAX_MAC_HISTORY_PER_IP)
            self._mac_history[ip] = history
        history.append((now, mac))

        first_seen = self._mac_first_seen.setdefault(ip, {})
        first_seen.setdefault(mac, now)

        owners = self._ip_owners.setdefault(ip, OrderedDict())
        owners[mac] = now
        owners.move_to_end(mac)

        mac_ips = self._mac_ips.setdefault(mac, OrderedDict())
        mac_ips[ip] = now
        mac_ips.move_to_end(ip)

        times = self._ip_obs_times.get(ip)
        if times is None:
            times = deque()
            self._ip_obs_times[ip] = times
        times.append(now)

        self._global_obs_times.append(now)

        if observation.op == 1 and observation.target_ip and observation.target_ip != ip:
            self._recent_requests.append((observation.target_ip, now))

        self._prune_trackers(now, horizon)
        self._evict_overflow()

    def _prune_trackers(self, now: datetime, horizon: float) -> None:
        now_ts = now.timestamp()
        unsolicited_cutoff = now_ts - self.unsolicited_window_seconds
        while self._recent_requests and self._recent_requests[0][1].timestamp() < unsolicited_cutoff:
            self._recent_requests.popleft()
        rate_cutoff = now_ts - self.rate_window_seconds
        while self._global_obs_times and self._global_obs_times[0].timestamp() < rate_cutoff:
            self._global_obs_times.popleft()
        for times in self._ip_obs_times.values():
            while times and times[0].timestamp() < rate_cutoff:
                times.popleft()
        for first_seen in self._mac_first_seen.values():
            self._prune_mapping_by_age(first_seen, now_ts, horizon)
        for owners in self._ip_owners.values():
            self._prune_mapping_by_age(owners, now_ts, horizon)
        for mac_ips in self._mac_ips.values():
            self._prune_mapping_by_age(mac_ips, now_ts, horizon)

    @staticmethod
    def _prune_mapping_by_age(mapping: "dict | OrderedDict", now_ts: float, horizon: float) -> None:
        cutoff = now_ts - horizon
        stale = [key for key, ts in mapping.items() if ts.timestamp() < cutoff]
        for key in stale:
            mapping.pop(key, None)

    def _evict_overflow(self) -> None:
        protected = set(self.trusted_mappings)
        if self.gateway_ip:
            protected.add(self.gateway_ip)
        while len(self.observations) > self.max_tracked_ips:
            for key in list(self.observations):
                if key not in protected:
                    self.observations.pop(key)
                    break
            else:
                break
        while len(self._ip_owners) > self.max_tracked_ips:
            self._ip_owners.popitem(last=False)
        while len(self._mac_ips) > self.max_tracked_macs:
            self._mac_ips.popitem(last=False)
        while len(self._mac_history) > self.max_tracked_ips:
            self._mac_history.pop(next(iter(self._mac_history)))
        while len(self._ip_obs_times) > self.max_tracked_ips:
            self._ip_obs_times.pop(next(iter(self._ip_obs_times)))
        while len(self._active_ether_mismatches) > self.max_tracked_ips:
            self._active_ether_mismatches.pop(next(iter(self._active_ether_mismatches)))

    # --- sinyal sorguları ----------------------------------------------
    def _distinct_macs_recent(self, ip: str, now: datetime) -> int:
        history = self._mac_history.get(ip)
        if not history:
            return 0
        cutoff = now.timestamp() - self.flapping_window_seconds
        recent = [entry_mac for ts, entry_mac in history if ts.timestamp() >= cutoff]
        return len(set(recent))

    def _conflicting_claimant(self, ip: str, mac: str, now: datetime, is_gratuitous: bool) -> str | None:
        """Aynı IP için aktif rakip duyuran başka bir MAC var mı?

        Ardışık meşru MAC değişimi yanlışlıkla duplicate claim sayılmamalı:
        rakip MAC, pencere içinde en az iki kez gözlemlenmişse (aktif
        duyuruyor) veya mevcut duyuru gratuitous ise rakip sayılır.
        """
        history = self._mac_history.get(ip)
        if not history:
            return None
        cutoff = now.timestamp() - self.duplicate_ip_window_seconds
        counts: dict[str, int] = {}
        for ts, entry_mac in history:
            if ts.timestamp() >= cutoff:
                counts[entry_mac] = counts.get(entry_mac, 0) + 1
        for other_mac, count in counts.items():
            if other_mac != mac and (count >= 2 or is_gratuitous):
                return other_mac
        return None

    def _mac_claims_many_ips(self, mac: str, now: datetime) -> bool:
        mac_ips = self._mac_ips.get(mac)
        if not mac_ips:
            return False
        cutoff = now.timestamp() - self.multi_ip_window_seconds
        recent = [claimed for claimed, ts in mac_ips.items() if ts.timestamp() >= cutoff]
        return len(recent) >= self.multi_ip_threshold

    def _request_seen_for(self, observation: ArpObservation, now: datetime) -> bool:
        announced = observation.ip
        cutoff = now.timestamp() - self.unsolicited_window_seconds
        return any(
            requested == announced and ts.timestamp() >= cutoff
            for requested, ts in self._recent_requests
        )

    def _is_transient_revert(self, ip: str, mac: str, now: datetime) -> bool:
        """Eski MAC yapılandırılmış geri dönüş penceresinde görülmüşse True döner.

        Yalnızca mevcut gözlemden önceki en son aynı-MAC gözlemi kullanılır;
        böylece eski bir MAC kaydının sınırsız süreyle zayıflatıcı oluşturması engellenir.
        """
        history = self._mac_history.get(ip)
        if not history:
            return False
        previous_times = [
            timestamp
            for timestamp, observed_mac in history
            if observed_mac == mac and timestamp < now
        ]
        if not previous_times:
            return False
        elapsed = (now - max(previous_times)).total_seconds()
        return 0 <= elapsed <= self.revert_window_seconds

    def _rate_signal(self, ip: str, now: datetime) -> Signal | None:
        cutoff = now.timestamp() - self.rate_window_seconds
        global_count = sum(1 for ts in self._global_obs_times if ts.timestamp() >= cutoff)
        per_ip_times = self._ip_obs_times.get(ip, ())
        ip_count = sum(1 for ts in per_ip_times if ts.timestamp() >= cutoff)
        if global_count >= self.rate_burst_threshold:
            detail = f"Son {self.rate_window_seconds:.0f} sn'de {global_count} ARP gözlemi."
        elif ip_count >= self.per_ip_burst_threshold:
            detail = f"{ip} için son {self.rate_window_seconds:.0f} sn'de {ip_count} ARP gözlemi."
        else:
            return None
        return sc.signal(sc.SIGNAL_ARP_RATE_ANOMALY, config.WEIGHT_ARP_RATE_ANOMALY, 0.6, detail)
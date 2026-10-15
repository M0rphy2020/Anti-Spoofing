from __future__ import annotations

from dataclasses import dataclass, field

from .models import ArpEvent, ArpObservation, Severity
from .validation import is_valid_arp_sender_ip, is_valid_unicast_mac, normalize_ipv4, normalize_mac


@dataclass
class ArpDetector:
    """Detect IP-to-MAC changes and mismatches against operator-trusted mappings.

    Without trusted_mappings, the first valid observation is only a learned
    baseline; it is not proof that the mapping is legitimate.
    """

    gateway_ip: str | None = None
    observations: dict[str, str] = field(default_factory=dict)
    trusted_mappings: dict[str, str] = field(default_factory=dict)
    _active_mismatches: dict[str, str] = field(default_factory=dict, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.gateway_ip:
            self.gateway_ip = normalize_ipv4(self.gateway_ip)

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

    def observe(self, observation: ArpObservation) -> ArpEvent | None:
        ip = normalize_ipv4(observation.ip)
        if ip is None or not is_valid_arp_sender_ip(ip):
            return None
        if not is_valid_unicast_mac(observation.mac):
            return None
        mac = normalize_mac(observation.mac)
        is_gateway = ip == self.gateway_ip

        trusted = self.trusted_mappings.get(ip)
        if trusted is not None:
            self.observations[ip] = mac
            if mac == trusted:
                self._active_mismatches.pop(ip, None)
                return None
            if self._active_mismatches.get(ip) == mac:
                return None
            self._active_mismatches[ip] = mac
            event_type = "trusted_gateway_mac_mismatch" if is_gateway else "trusted_ip_mac_mismatch"
            severity = Severity.KRITIK if is_gateway else Severity.UYARI
            return ArpEvent(
                ip=ip,
                old_mac=trusted,
                new_mac=mac,
                interface=observation.interface,
                event_type=event_type,
                severity=severity,
                message=(
                    f"Güvenilir ağ geçidi MAC adresiyle uyuşmuyor: {trusted} -> {mac}"
                    if is_gateway
                    else f"Güvenilir IP-MAC eşleşmesi uyuşmuyor ({ip}): {trusted} -> {mac}"
                ),
                timestamp=observation.timestamp,
            )

        previous = self.observations.get(ip)
        if previous is None:
            self.observations[ip] = mac
            return None
        if previous == mac:
            return None
        self.observations[ip] = mac
        severity = Severity.KRITIK if is_gateway else Severity.UYARI
        event_type = "gateway_mac_change" if is_gateway else "ip_mac_change"
        message = (
            f"{ip} adresi için MAC değişti: {previous} -> {mac}"
            if not is_gateway
            else f"Ağ geçidinin MAC adresi değişti: {previous} -> {mac}"
        )
        return ArpEvent(
            ip=ip,
            old_mac=previous,
            new_mac=mac,
            interface=observation.interface,
            event_type=event_type,
            severity=severity,
            message=message,
            timestamp=observation.timestamp,
        )

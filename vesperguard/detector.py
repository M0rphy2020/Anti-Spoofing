from __future__ import annotations

from dataclasses import dataclass, field

from .models import ArpEvent, ArpObservation, Severity


def normalize_mac(mac: str) -> str:
    return mac.strip().lower().replace("-", ":")


@dataclass
class ArpDetector:
    """IP->MAC gözlemlerinden ARP anomalilerini üretir."""

    gateway_ip: str | None = None
    observations: dict[str, str] = field(default_factory=dict)

    def observe(self, observation: ArpObservation) -> ArpEvent | None:
        mac = normalize_mac(observation.mac)
        previous = self.observations.get(observation.ip)

        if previous is None:
            self.observations[observation.ip] = mac
            return None

        if normalize_mac(previous) == mac:
            return None

        self.observations[observation.ip] = mac
        is_gateway = observation.ip == self.gateway_ip
        severity = Severity.KRITIK if is_gateway else Severity.UYARI
        event_type = "gateway_mac_change" if is_gateway else "ip_mac_change"
        message = (
            f"{observation.ip} adresi için MAC değişti: {previous} -> {mac}"
            if not is_gateway
            else f"Ağ geçidinin MAC adresi değişti: {previous} -> {mac}"
        )

        return ArpEvent(
            ip=observation.ip,
            old_mac=previous,
            new_mac=mac,
            interface=observation.interface,
            event_type=event_type,
            severity=severity,
            message=message,
            timestamp=observation.timestamp,
        )

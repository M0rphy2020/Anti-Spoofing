from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum


class Severity(str, Enum):
    BILGI = "bilgi"
    UYARI = "uyari"
    KRITIK = "kritik"


@dataclass(frozen=True)
class ArpObservation:
    ip: str
    mac: str
    interface: str
    timestamp: datetime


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

    @classmethod
    def now(cls, *, ip, old_mac, new_mac, interface, event_type, severity, message):
        return cls(
            ip=ip, old_mac=old_mac, new_mac=new_mac, interface=interface,
            event_type=event_type, severity=severity, message=message,
            timestamp=datetime.now(timezone.utc),
        )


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

    @classmethod
    def now(cls, *, target, milliseconds, baseline_milliseconds,
            threshold_milliseconds, severity, message):
        return cls(
            target=target, milliseconds=milliseconds,
            baseline_milliseconds=baseline_milliseconds,
            threshold_milliseconds=threshold_milliseconds,
            severity=severity, message=message,
            timestamp=datetime.now(timezone.utc),
        )

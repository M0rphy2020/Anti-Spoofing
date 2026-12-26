"""VesperGuard yapılandırması ve ayarlanabilir eşikleri.

Bu modül tespit davranışını etkileyen tüm eşik ve ağırlıkları tek noktada
toplar. Değerler modüller için varsayılan olarak kullanılır; CLI ve testler
parametre geçerek üzerine yazabilir.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    database: Path = Path("data/vesperguard.db")
    interface: str | None = None
    enable_latency: bool = False
    latency_interval: float = 10.0


# --- Risk skoru -> önem seviyesi eşikleri -------------------------------
SEVERITY_LOW_THRESHOLD = 20
SEVERITY_MEDIUM_THRESHOLD = 40
SEVERITY_HIGH_THRESHOLD = 60
SEVERITY_CRITICAL_THRESHOLD = 80

# --- Sinyal ağırlıkları (risk puanı katkısı 0-100) ----------------------
WEIGHT_GATEWAY_MAC_CHANGE = 35
WEIGHT_MAC_CHANGE = 20
WEIGHT_TRUSTED_GATEWAY_MISMATCH = 45
WEIGHT_TRUSTED_MAPPING_MISMATCH = 40
WEIGHT_RAPID_FLAPPING_BASE = 25
WEIGHT_RAPID_FLAPPING_PER_EXTRA_MAC = 8
WEIGHT_RAPID_FLAPPING_MAX = 45
WEIGHT_DUPLICATE_IP_CLAIM = 40
WEIGHT_MAC_CLAIMING_MULTIPLE_IPS = 25
WEIGHT_ETHER_ARP_SOURCE_MISMATCH = 25
WEIGHT_GRATUITOUS_ARP = 20
WEIGHT_UNSOLICITED_ARP_REPLY = 20
WEIGHT_ARP_RATE_ANOMALY = 15
WEIGHT_LATENCY_ANOMALY = 20
WEIGHT_LATENCY_TREND = 12
WEIGHT_CORRELATED_SENSORS = 15
WEIGHT_INSUFFICIENT_BASELINE = 10
# Eski MAC hızla geri döndüyse değişim muhtemelen reboot/failover kaynaklıdır;
# bu bir zayıflatıcıdır (negatif ağırlık).
WEIGHT_TRANSIENT_CHANGE = -20

# --- Güven (confidence) modeli -----------------------------------------
CONFIDENCE_BASE = 0.35
CONFIDENCE_PER_SIGNAL = 0.15
CONFIDENCE_MAX = 0.95
CONFIDENCE_TRUSTED_FLOOR = 0.90
# İlk görülen gateway MAC'i bağımsız doğrulanmamışsa güven düşürülür.
CONFIDENCE_LEARNED_GATEWAY_FACTOR = 0.85
# Temel bilgi yetersizse güven düşürülür.
CONFIDENCE_INSUFFICIENT_BASELINE_FACTOR = 0.80

# --- Davranış pencereleri (saniye) --------------------------------------
FLAPPING_WINDOW_SECONDS = 60.0
FLAPPING_MAC_THRESHOLD = 3
DUPLICATE_IP_WINDOW_SECONDS = 20.0
MULTI_IP_WINDOW_SECONDS = 120.0
MULTI_IP_THRESHOLD = 3
RATE_WINDOW_SECONDS = 10.0
RATE_BURST_THRESHOLD = 40
PER_IP_BURST_THRESHOLD = 12
UNSOLICITED_WINDOW_SECONDS = 10.0
SIGNAL_WARMUP_SECONDS = 60.0
REVERT_WINDOW_SECONDS = 45.0
TRACKING_TTL_SECONDS = 300.0

# --- Uzun süreli çalışma için durum sınırları ---------------------------
MAX_TRACKED_IPS = 10_000
MAX_TRACKED_MACS = 10_000
MAX_MAC_HISTORY_PER_IP = 64
MAX_REQUEST_TRACK = 512
MAX_GLOBAL_CHANGE_HISTORY = 1_000

# --- Gecikme sensörü ----------------------------------------------------
LATENCY_WINDOW = 30
LATENCY_WARMUP = 5
LATENCY_MAD_FACTOR = 3.0
LATENCY_RELATIVE_FACTOR = 0.75
LATENCY_MIN_FLOOR_MS = 15.0
LATENCY_TREND_CONSECUTIVE = 2

# --- Korelasyon ---------------------------------------------------------
CORRELATION_WINDOW_SECONDS = 30.0
CORRELATION_COOLDOWN_SECONDS = 30.0
CORRELATION_MAX_TRACKED_KEYS = 4_096

# --- Veritabanı ---------------------------------------------------------
DATABASE_MAX_EVENTS = 100_000
DATABASE_DEDUPE_COOLDOWN_SECONDS = 5.0

# --- Lab / benchmark ----------------------------------------------------
LAB_DEFAULT_PORT = 8765
BENCHMARK_DEFAULT_THRESHOLDS = (40, 50, 60, 70, 80)

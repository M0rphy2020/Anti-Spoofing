"""SQLite olay kayıt katmanı.

Detection motoru bu modülden bağımsızdır; buradaki kod yalnızca kalıcılık,
sınırlandırma ve dışa aktarma ile ilgilenir.

Özellikler:
- WAL modu ve pragmalar (busy_timeout) ile güvenli eşzamanlı kullanım.
- ``PRAGMA user_version`` tabanlı şema sürümü ve otomatik migration.
- Sınırlı depolama: tablo başına maksimum olay sayısı (eskiler silinir).
- Olay tekilleştirme: aynı içerik kısa soğutma süresi içinde tekrar
  yazılmaz (hash tabanlı ``dedupe_key``).
- Streaming JSONL dışa aktarma: tüm satırlar belleğe yüklenmez.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from pathlib import Path

from . import config
from .correlation import CorrelationEvent
from .models import ArpEvent, LatencyEvent

SCHEMA_VERSION = 2


def _signals_to_json(event: ArpEvent | CorrelationEvent) -> str:
    payload = [signal.to_dict() for signal in getattr(event, "signals", ())]
    return json.dumps(payload, ensure_ascii=False)


def _dedupe_key(event: ArpEvent) -> str:
    raw = "|".join(
        (
            event.ip,
            event.event_type,
            event.old_mac or "",
            event.new_mac,
            event.interface,
        )
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class EventDatabase:
    def __init__(self, path: str | Path, *, max_events: int = config.DATABASE_MAX_EVENTS) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path, check_same_thread=False)
        self._lock = threading.Lock()
        self.max_events = max(1, int(max_events))
        self.connection.row_factory = sqlite3.Row
        self._configure()
        self._migrate()

    # --- kurulum --------------------------------------------------------
    def _configure(self) -> None:
        cursor = self.connection.execute("PRAGMA journal_mode=WAL")
        cursor.fetchall()
        self.connection.execute("PRAGMA busy_timeout=5000")
        self.connection.execute("PRAGMA synchronous=NORMAL")

    def _migrate(self) -> None:
        """Şemayı en az sürümle oluştur; eski veritabanlarını yükselt."""
        with self._lock:
            version = self.connection.execute("PRAGMA user_version").fetchone()[0]
            if version < SCHEMA_VERSION:
                self._create_schema()
                if version < 2:
                    self._upgrade_v1_tables()
                self.connection.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            self._create_indexes()
            self.connection.commit()

    def _create_schema(self) -> None:
        self.connection.execute(
            "CREATE TABLE IF NOT EXISTS arp_events ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, "
            "ip TEXT NOT NULL, old_mac TEXT, new_mac TEXT NOT NULL, "
            "interface TEXT NOT NULL, event_type TEXT NOT NULL, severity TEXT NOT NULL, "
            "message TEXT NOT NULL, risk_score INTEGER NOT NULL DEFAULT 0, "
            "confidence REAL NOT NULL DEFAULT 0, signals TEXT NOT NULL DEFAULT '[]', "
            "dedupe_key TEXT)"
        )
        self.connection.execute(
            "CREATE TABLE IF NOT EXISTS latency_events ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, "
            "target TEXT NOT NULL, milliseconds REAL NOT NULL, "
            "baseline_milliseconds REAL NOT NULL, threshold_milliseconds REAL NOT NULL, "
            "severity TEXT NOT NULL, message TEXT NOT NULL, "
            "consecutive_anomalies INTEGER NOT NULL DEFAULT 1)"
        )
        self.connection.execute(
            "CREATE TABLE IF NOT EXISTS correlation_events ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, "
            "arp_event_type TEXT NOT NULL, target TEXT NOT NULL, "
            "window_seconds REAL NOT NULL, severity TEXT NOT NULL, "
            "message TEXT NOT NULL, risk_score INTEGER NOT NULL DEFAULT 0, "
            "confidence REAL NOT NULL DEFAULT 0, signals TEXT NOT NULL DEFAULT '[]')"
        )

    def _upgrade_v1_tables(self) -> None:
        """v1 şemasından (risk alanları yok) v2'ye sütun ekle."""
        additions = {
            "arp_events": [
                ("risk_score", "INTEGER NOT NULL DEFAULT 0"),
                ("confidence", "REAL NOT NULL DEFAULT 0"),
                ("signals", "TEXT NOT NULL DEFAULT '[]'"),
                ("dedupe_key", "TEXT"),
            ],
            "latency_events": [
                ("consecutive_anomalies", "INTEGER NOT NULL DEFAULT 1"),
            ],
            "correlation_events": [
                ("risk_score", "INTEGER NOT NULL DEFAULT 0"),
                ("confidence", "REAL NOT NULL DEFAULT 0"),
                ("signals", "TEXT NOT NULL DEFAULT '[]'"),
            ],
        }
        for table, columns in additions.items():
            existing = {
                row["name"]
                for row in self.connection.execute(f"PRAGMA table_info({table})").fetchall()
            }
            if not existing:
                continue
            for column, definition in columns:
                if column not in existing:
                    self.connection.execute(
                        f"ALTER TABLE {table} ADD COLUMN {column} {definition}"
                    )

    def _create_indexes(self) -> None:
        self.connection.execute("CREATE INDEX IF NOT EXISTS idx_arp_events_timestamp ON arp_events(timestamp)")
        self.connection.execute("CREATE INDEX IF NOT EXISTS idx_arp_events_ip ON arp_events(ip)")
        self.connection.execute("CREATE INDEX IF NOT EXISTS idx_arp_events_dedupe ON arp_events(dedupe_key)")
        self.connection.execute("CREATE INDEX IF NOT EXISTS idx_latency_events_timestamp ON latency_events(timestamp)")
        self.connection.execute("CREATE INDEX IF NOT EXISTS idx_correlation_events_timestamp ON correlation_events(timestamp)")

    # --- yazma ----------------------------------------------------------
    def add(self, event: ArpEvent) -> bool:
        """ARP olayını yazar. Soğutma süresi içindeki birebir kopya atlanır."""
        key = _dedupe_key(event)
        with self._lock:
            row = self.connection.execute(
                "SELECT timestamp FROM arp_events WHERE dedupe_key = ? "
                "ORDER BY id DESC LIMIT 1",
                (key,),
            ).fetchone()
            if row is not None:
                from datetime import datetime

                try:
                    previous = datetime.fromisoformat(row["timestamp"])
                    delta = abs((event.timestamp - previous).total_seconds())
                    if delta <= config.DATABASE_DEDUPE_COOLDOWN_SECONDS:
                        return False
                except ValueError:
                    pass
            self.connection.execute(
                "INSERT INTO arp_events (timestamp, ip, old_mac, new_mac, interface, "
                "event_type, severity, message, risk_score, confidence, signals, dedupe_key) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    event.timestamp.isoformat(),
                    event.ip,
                    event.old_mac,
                    event.new_mac,
                    event.interface,
                    event.event_type,
                    event.severity.value,
                    event.message,
                    event.risk_score,
                    event.confidence,
                    _signals_to_json(event),
                    key,
                ),
            )
            self.connection.commit()
            self._enforce_limits("arp_events")
            return True

    def add_latency(self, event: LatencyEvent) -> None:
        with self._lock:
            self.connection.execute(
                "INSERT INTO latency_events (timestamp, target, milliseconds, "
                "baseline_milliseconds, threshold_milliseconds, severity, message, "
                "consecutive_anomalies) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    event.timestamp.isoformat(),
                    event.target,
                    event.milliseconds,
                    event.baseline_milliseconds,
                    event.threshold_milliseconds,
                    event.severity.value,
                    event.message,
                    event.consecutive_anomalies,
                ),
            )
            self.connection.commit()
            self._enforce_limits("latency_events")

    def add_correlation(self, event: CorrelationEvent) -> None:
        with self._lock:
            self.connection.execute(
                "INSERT INTO correlation_events (timestamp, arp_event_type, target, "
                "window_seconds, severity, message, risk_score, confidence, signals) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    event.timestamp.isoformat(),
                    event.arp_event_type,
                    event.target,
                    event.window_seconds,
                    event.severity.value,
                    event.message,
                    event.risk_score,
                    event.confidence,
                    _signals_to_json(event),
                ),
            )
            self.connection.commit()
            self._enforce_limits("correlation_events")

    # --- sınırlı depolama -------------------------------------------------
    def _enforce_limits(self, table: str) -> None:
        count = self.connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        overflow = count - self.max_events
        if overflow <= 0:
            return
        self.connection.execute(
            f"DELETE FROM {table} WHERE id IN "
            f"(SELECT id FROM {table} ORDER BY id ASC LIMIT ?)",
            (overflow,),
        )
        self.connection.commit()

    # --- dışa aktarma -----------------------------------------------------
    def export_jsonl(self, output: str | Path) -> int:
        """Tüm olayları zaman sırasıyla JSONL'e akıtarak yazar; bellek kullanımı sınırlıdır."""
        query = (
            "SELECT timestamp, ip AS target, old_mac, new_mac, interface, event_type, "
            "severity, message, risk_score, confidence, signals, 'arp' AS category "
            "FROM arp_events "
            "UNION ALL "
            "SELECT timestamp, target, NULL, NULL, NULL, 'latency_anomaly', severity, "
            "message, NULL, NULL, NULL, 'latency' FROM latency_events "
            "UNION ALL "
            "SELECT timestamp, target, NULL, NULL, NULL, arp_event_type, severity, "
            "message, risk_score, confidence, signals, 'correlation' "
            "FROM correlation_events "
            "ORDER BY timestamp"
        )
        output_path = Path(output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        count = 0
        with self._lock, output_path.open("w", encoding="utf-8") as handle:
            cursor = self.connection.execute(query)
            while True:
                rows = cursor.fetchmany(500)
                if not rows:
                    break
                for row in rows:
                    record = dict(row)
                    signals_raw = record.pop("signals", None)
                    record["signals"] = json.loads(signals_raw) if signals_raw else []
                    record["risk_score"] = (
                        int(record["risk_score"]) if record["risk_score"] is not None else None
                    )
                    handle.write(json.dumps(record, ensure_ascii=False) + "\n")
                    count += 1
        return count

    def close(self) -> None:
        self.connection.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
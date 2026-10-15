from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

from .correlation import CorrelationEvent
from .models import ArpEvent, LatencyEvent


class EventDatabase:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path, check_same_thread=False)
        self._lock = threading.Lock()
        self.connection.row_factory = sqlite3.Row
        self._create_schema()

    def _create_schema(self) -> None:
        self.connection.execute("CREATE TABLE IF NOT EXISTS arp_events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, ip TEXT NOT NULL, old_mac TEXT, new_mac TEXT NOT NULL, interface TEXT NOT NULL, event_type TEXT NOT NULL, severity TEXT NOT NULL, message TEXT NOT NULL)")
        self.connection.execute("CREATE TABLE IF NOT EXISTS latency_events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, target TEXT NOT NULL, milliseconds REAL NOT NULL, baseline_milliseconds REAL NOT NULL, threshold_milliseconds REAL NOT NULL, severity TEXT NOT NULL, message TEXT NOT NULL)")
        self.connection.execute("CREATE TABLE IF NOT EXISTS correlation_events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, arp_event_type TEXT NOT NULL, target TEXT NOT NULL, window_seconds REAL NOT NULL, severity TEXT NOT NULL, message TEXT NOT NULL)")
        self.connection.execute("CREATE INDEX IF NOT EXISTS idx_arp_events_timestamp ON arp_events(timestamp)")
        self.connection.execute("CREATE INDEX IF NOT EXISTS idx_arp_events_ip ON arp_events(ip)")
        self.connection.execute("CREATE INDEX IF NOT EXISTS idx_latency_events_timestamp ON latency_events(timestamp)")
        self.connection.execute("CREATE INDEX IF NOT EXISTS idx_correlation_events_timestamp ON correlation_events(timestamp)")
        self.connection.commit()

    def add(self, event: ArpEvent) -> None:
        with self._lock:
            self.connection.execute("INSERT INTO arp_events (timestamp, ip, old_mac, new_mac, interface, event_type, severity, message) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (event.timestamp.isoformat(), event.ip, event.old_mac, event.new_mac, event.interface, event.event_type, event.severity.value, event.message))
            self.connection.commit()

    def add_latency(self, event: LatencyEvent) -> None:
        with self._lock:
            self.connection.execute("INSERT INTO latency_events (timestamp, target, milliseconds, baseline_milliseconds, threshold_milliseconds, severity, message) VALUES (?, ?, ?, ?, ?, ?, ?)", (event.timestamp.isoformat(), event.target, event.milliseconds, event.baseline_milliseconds, event.threshold_milliseconds, event.severity.value, event.message))
            self.connection.commit()

    def add_correlation(self, event: CorrelationEvent) -> None:
        with self._lock:
            self.connection.execute("INSERT INTO correlation_events (timestamp, arp_event_type, target, window_seconds, severity, message) VALUES (?, ?, ?, ?, ?, ?)", (event.timestamp.isoformat(), event.arp_event_type, event.target, event.window_seconds, event.severity.value, event.message))
            self.connection.commit()

    def export_jsonl(self, output: str | Path) -> int:
        with self._lock:
            arp = self.connection.execute("SELECT timestamp, ip AS target, old_mac, new_mac, interface, event_type, severity, message FROM arp_events").fetchall()
            latency = self.connection.execute("SELECT timestamp, target, milliseconds, baseline_milliseconds, threshold_milliseconds, severity, message FROM latency_events").fetchall()
            correlation = self.connection.execute("SELECT timestamp, target, arp_event_type, window_seconds, severity, message FROM correlation_events").fetchall()
        rows = [dict(row) | {"category": "arp"} for row in arp]
        rows += [dict(row) | {"category": "latency"} for row in latency]
        rows += [dict(row) | {"category": "correlation"} for row in correlation]
        rows.sort(key=lambda row: row["timestamp"])
        output_path = Path(output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        return len(rows)

    def close(self) -> None:
        self.connection.close()

    def __enter__(self): return self
    def __exit__(self, *_): self.close()

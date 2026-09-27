from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .models import ArpEvent


class EventDatabase:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path)
        self.connection.row_factory = sqlite3.Row
        self._create_schema()

    def _create_schema(self) -> None:
        self.connection.execute("""
            CREATE TABLE IF NOT EXISTS arp_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                ip TEXT NOT NULL,
                old_mac TEXT,
                new_mac TEXT NOT NULL,
                interface TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL
            )
        """)
        self.connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_arp_events_timestamp ON arp_events(timestamp)"
        )
        self.connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_arp_events_ip ON arp_events(ip)"
        )
        self.connection.commit()

    def add(self, event: ArpEvent) -> None:
        self.connection.execute("""
            INSERT INTO arp_events (
                timestamp, ip, old_mac, new_mac, interface,
                event_type, severity, message
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event.timestamp.isoformat(), event.ip, event.old_mac, event.new_mac,
            event.interface, event.event_type, event.severity.value, event.message,
        ))
        self.connection.commit()

    def export_jsonl(self, output: str | Path) -> int:
        rows = self.connection.execute(
            "SELECT * FROM arp_events ORDER BY id ASC"
        ).fetchall()
        output_path = Path(output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(dict(row), ensure_ascii=False) + "\n")
        return len(rows)

    def close(self) -> None:
        self.connection.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

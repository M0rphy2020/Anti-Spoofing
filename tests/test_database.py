from datetime import datetime, timedelta, timezone
import json
import sqlite3

import pytest

from vesperguard.database import EventDatabase
from vesperguard.models import ArpEvent, LatencyEvent, Severity, Signal


def _event(ip="192.168.1.1", old="aa:bb:cc:dd:ee:ff", new="11:22:33:44:55:66", **kwargs):
    defaults = dict(
        ip=ip,
        old_mac=old,
        new_mac=new,
        interface="test0",
        event_type="gateway_mac_change",
        severity=Severity.KRITIK,
        message="Test olayı",
        timestamp=datetime.now(timezone.utc),
        risk_score=85,
        confidence=0.9,
        signals=(Signal("gateway_mac_change", 35, 0.9, "detay"),),
    )
    defaults.update(kwargs)
    return ArpEvent(**defaults)


def test_event_persistence_and_export(tmp_path):
    db_path = tmp_path / "events.db"
    output = tmp_path / "events.jsonl"
    event = _event()

    with EventDatabase(db_path) as db:
        db.add(event)
        assert db.export_jsonl(output) == 1

    lines = output.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["event_type"] == "gateway_mac_change"
    assert payload["category"] == "arp"
    assert payload["risk_score"] == 85
    assert payload["signals"][0]["name"] == "gateway_mac_change"


def test_wal_mode_is_enabled(tmp_path):
    with EventDatabase(tmp_path / "wal.db") as db:
        mode = db.connection.execute("PRAGMA journal_mode").fetchone()[0]
        assert mode == "wal"
        version = db.connection.execute("PRAGMA user_version").fetchone()[0]
        assert version == 2


def test_schema_migration_from_v1(tmp_path):
    db_path = tmp_path / "legacy.db"
    legacy = sqlite3.connect(db_path)
    legacy.execute(
        "CREATE TABLE arp_events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, "
        "ip TEXT NOT NULL, old_mac TEXT, new_mac TEXT NOT NULL, interface TEXT NOT NULL, "
        "event_type TEXT NOT NULL, severity TEXT NOT NULL, message TEXT NOT NULL)"
    )
    legacy.execute("CREATE TABLE latency_events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, target TEXT NOT NULL, milliseconds REAL NOT NULL, baseline_milliseconds REAL NOT NULL, threshold_milliseconds REAL NOT NULL, severity TEXT NOT NULL, message TEXT NOT NULL)")
    legacy.execute("CREATE TABLE correlation_events (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, arp_event_type TEXT NOT NULL, target TEXT NOT NULL, window_seconds REAL NOT NULL, severity TEXT NOT NULL, message TEXT NOT NULL)")
    legacy.execute(
        "INSERT INTO arp_events (timestamp, ip, old_mac, new_mac, interface, event_type, severity, message) "
        "VALUES ('2025-01-01T00:00:00+00:00', '192.168.1.1', 'aa', 'bb', 'eth0', 'gateway_mac_change', 'kritik', 'eski kayıt')"
    )
    legacy.commit()
    legacy.close()

    with EventDatabase(db_path) as db:
        version = db.connection.execute("PRAGMA user_version").fetchone()[0]
        assert version == 2
        columns = {row["name"] for row in db.connection.execute("PRAGMA table_info(arp_events)").fetchall()}
        assert {"risk_score", "confidence", "signals", "dedupe_key"} <= columns
        rows = db.connection.execute("SELECT * FROM arp_events").fetchall()
        assert len(rows) == 1
        assert rows[0]["message"] == "eski kayıt"
        assert rows[0]["risk_score"] == 0  # eski kayıt varsayılanı


def test_bounded_storage_keeps_recent_events(tmp_path):
    with EventDatabase(tmp_path / "bounded.db", max_events=5) as db:
        for index in range(10):
            db.add(_event(ip=f"192.168.1.{index}"))
        count = db.connection.execute("SELECT COUNT(*) FROM arp_events").fetchone()[0]
        assert count == 5
        remaining = {row["ip"] for row in db.connection.execute("SELECT ip FROM arp_events").fetchall()}
        assert remaining == {f"192.168.1.{index}" for index in range(5, 10)}


def test_deduplicate_identical_events_within_cooldown(tmp_path):
    db_path = tmp_path / "dedupe.db"
    event = _event()
    with EventDatabase(db_path) as db:
        assert db.add(event) is True
        assert db.add(event) is False  # soğutma süresi içinde birebir kopya
        later = _event(timestamp=event.timestamp + timedelta(seconds=30))
        assert db.add(later) is True


def test_latency_and_correlation_export_categories(tmp_path):
    db_path = tmp_path / "all.db"
    output = tmp_path / "all.jsonl"
    latency = LatencyEvent(
        "192.168.1.1", 40.0, 10.0, 25.0, Severity.MEDIUM,
        "spike", datetime.now(timezone.utc), consecutive_anomalies=2,
    )
    from vesperguard.correlation import CorrelationEvent

    correlation = CorrelationEvent(
        timestamp=datetime.now(timezone.utc),
        severity=Severity.CRITICAL,
        arp_event_type="gateway_mac_change",
        target="192.168.1.1",
        window_seconds=30.0,
        message="korelasyon",
        risk_score=100,
        confidence=0.95,
        signals=(Signal("correlated_sensors", 15, 1.0),),
    )
    with EventDatabase(db_path) as db:
        db.add(_event())
        db.add_latency(latency)
        db.add_correlation(correlation)
        assert db.export_jsonl(output) == 3

    payloads = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
    categories = {payload["category"] for payload in payloads}
    assert categories == {"arp", "latency", "correlation"}


def test_corrupted_database_raises_clean_error(tmp_path):
    db_path = tmp_path / "corrupt.db"
    db_path.write_bytes(b"bu bir sqlite dosyasi degildir" + b"x" * 100)
    with pytest.raises(sqlite3.DatabaseError):
        EventDatabase(db_path)

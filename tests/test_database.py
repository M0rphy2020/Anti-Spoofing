from datetime import datetime, timezone
import json

from vesperguard.database import EventDatabase
from vesperguard.models import ArpEvent, Severity


def test_event_persistence_and_export(tmp_path):
    db_path = tmp_path / "events.db"
    output = tmp_path / "events.jsonl"
    event = ArpEvent(
        ip="192.168.1.1",
        old_mac="aa:bb:cc:dd:ee:ff",
        new_mac="11:22:33:44:55:66",
        interface="test0",
        event_type="gateway_mac_change",
        severity=Severity.KRITIK,
        message="Test olayı",
        timestamp=datetime.now(timezone.utc),
    )

    with EventDatabase(db_path) as db:
        db.add(event)
        assert db.export_jsonl(output) == 1

    lines = output.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["event_type"] == "gateway_mac_change"
    assert payload["category"] == "arp"

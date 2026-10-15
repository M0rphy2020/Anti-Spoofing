from __future__ import annotations

import json
import socket
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .correlation import EventCorrelator
from .models import ArpEvent, LatencyEvent, Severity

DEFAULT_PORT = 8765
MAX_LAB_REQUEST_BYTES = 8192
MAX_LAB_CLIENTS = 8


@dataclass(frozen=True)
class LabCase:
    name: str
    description: str


CASES = (
    LabCase("latency_only", "Tek başına latency anomalisi"),
    LabCase("client_arp_latency", "Normal istemci MAC değişimi + latency"),
    LabCase("gateway_arp_latency", "Gateway MAC değişimi + latency"),
    LabCase("outside_window", "Korelasyon penceresi dışında kalan olaylar"),
)


def _arp(timestamp, *, gateway: bool) -> ArpEvent:
    ip = "192.0.2.1" if gateway else "192.0.2.50"
    severity = Severity.KRITIK if gateway else Severity.UYARI
    return ArpEvent(
        ip=ip,
        old_mac="aa:bb:cc:dd:ee:01",
        new_mac="aa:bb:cc:dd:ee:99",
        interface="LAB-SIM",
        event_type="gateway_mac_change" if gateway else "mac_change",
        severity=severity,
        message="LAB: kontrollü MAC değişimi simülasyonu",
        timestamp=timestamp,
    )


def _latency(timestamp, *, target="192.0.2.1") -> LatencyEvent:
    return LatencyEvent(
        target=target,
        milliseconds=80.0,
        baseline_milliseconds=20.0,
        threshold_milliseconds=45.0,
        severity=Severity.UYARI,
        message="LAB: kontrollü latency anomalisi simülasyonu",
        timestamp=timestamp,
    )


def run_lab_suite() -> dict:
    """Gerçek paket göndermeden tüm Lab Mode senaryolarını çalıştırır."""
    base = datetime.now(timezone.utc).replace(microsecond=0)
    results = []

    # 1) Latency tek başına: korelasyon yok.
    correlator = EventCorrelator(window_seconds=30)
    result = correlator.observe_latency(_latency(base))
    results.append({
        "name": CASES[0].name,
        "description": CASES[0].description,
        "expected": "UYARI (korelasyon yok)",
        "actual": "UYARI (korelasyon yok)" if result is None else result.severity.name,
        "passed": result is None,
    })

    # 2) Gateway olmayan ARP değişimi + latency: UYARI.
    correlator = EventCorrelator(window_seconds=30, gateway_ip="192.0.2.1")
    correlator.observe_arp(_arp(base + timedelta(seconds=1), gateway=False))
    result = correlator.observe_latency(_latency(base + timedelta(seconds=4), target="192.0.2.50"))
    results.append({
        "name": CASES[1].name,
        "description": CASES[1].description,
        "expected": "UYARI",
        "actual": result.severity.name if result else "KORELASYON YOK",
        "passed": result is not None and result.severity == Severity.UYARI,
    })

    # 3) Gateway ARP değişimi + latency: KRİTİK.
    correlator = EventCorrelator(window_seconds=30, gateway_ip="192.0.2.1")
    correlator.observe_arp(_arp(base + timedelta(seconds=6), gateway=True))
    result = correlator.observe_latency(_latency(base + timedelta(seconds=9)))
    results.append({
        "name": CASES[2].name,
        "description": CASES[2].description,
        "expected": "KRİTİK",
        "actual": result.severity.name if result else "KORELASYON YOK",
        "passed": result is not None and result.severity == Severity.KRITIK,
    })

    # 4) Olaylar pencere dışında: korelasyon yok.
    correlator = EventCorrelator(window_seconds=30, gateway_ip="192.0.2.1")
    correlator.observe_arp(_arp(base + timedelta(seconds=12), gateway=True))
    result = correlator.observe_latency(_latency(base + timedelta(seconds=50)))
    results.append({
        "name": CASES[3].name,
        "description": CASES[3].description,
        "expected": "KORELASYON YOK",
        "actual": "KORELASYON YOK" if result is None else result.severity.name,
        "passed": result is None,
    })

    return {
        "tool": "VesperGuard Lab Mode",
        "generated_at": base.isoformat(),
        "network_traffic_generated": False,
        "arp_packets_sent": False,
        "tests": results,
        "passed": all(item["passed"] for item in results),
        "passed_count": sum(item["passed"] for item in results),
        "total_count": len(results),
    }


def save_report(report: dict, output: str | Path) -> Path:
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def _receive_line(connection: socket.socket) -> dict:
    buffer = bytearray()
    while len(buffer) <= MAX_LAB_REQUEST_BYTES:
        chunk = connection.recv(min(4096, MAX_LAB_REQUEST_BYTES + 1 - len(buffer)))
        if not chunk:
            break
        buffer.extend(chunk)
        newline = buffer.find(b"\n")
        if newline >= 0:
            if newline > MAX_LAB_REQUEST_BYTES:
                raise ValueError("Lab isteği izin verilen boyutu aşıyor.")
            payload = bytes(buffer[:newline])
            request = json.loads(payload.decode("utf-8"))
            if not isinstance(request, dict):
                raise ValueError("Lab isteği bir JSON nesnesi olmalı.")
            return request
    raise ValueError("Lab isteği boş, tamamlanmamış veya izin verilen boyutu aşıyor.")


def run_lab_server(host: str = "0.0.0.0", port: int = DEFAULT_PORT, output: str = "data/lab_report.json") -> int:
    stop = threading.Event()
    client_slots = threading.BoundedSemaphore(MAX_LAB_CLIENTS)

    def handle(connection: socket.socket, address) -> None:
        with connection:
            try:
                connection.settimeout(5.0)
                request = _receive_line(connection)
                if request.get("mode") != "lab":
                    raise ValueError("Geçersiz Lab Mode isteği.")
                report = run_lab_suite()
                report["client"] = address[0]
                connection.sendall((json.dumps(report, ensure_ascii=False) + "\n").encode("utf-8"))
                save_report(report, output)
                print(f"[LAB] {address[0]} istemcisinden test alındı: {report['passed_count']}/{report['total_count']} başarılı.")
            except Exception as exc:
                error = {"passed": False, "error": str(exc)}
                connection.sendall((json.dumps(error, ensure_ascii=False) + "\n").encode("utf-8"))

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, port))
        server.listen(5)
        server.settimeout(1.0)
        print(f"VesperGuard Lab Server dinliyor: {host}:{port}")
        print("Gerçek ARP paketi gönderilmez; yalnızca kontrollü olay senaryoları işlenir.")
        try:
            while not stop.is_set():
                try:
                    connection, address = server.accept()
                except socket.timeout:
                    continue
                if not client_slots.acquire(blocking=False):
                    connection.close()
                    continue

                def run_client(client_connection: socket.socket, client_address) -> None:
                    try:
                        handle(client_connection, client_address)
                    finally:
                        client_slots.release()

                threading.Thread(target=run_client, args=(connection, address), daemon=True).start()
        except KeyboardInterrupt:
            print("\nLab Server durduruldu.")
    return 0


def run_lab_client(server: str, port: int = DEFAULT_PORT, output: str = "data/lab_client_report.json") -> int:
    with socket.create_connection((server, port), timeout=10) as connection:
        connection.sendall(b'{"mode":"lab","suite":"default"}\n')
        report = _receive_line(connection)

    path = save_report(report, output)
    print(f"Lab raporu: {path}")
    if report.get("passed"):
        print(f"TÜM LAB TESTLERİ BAŞARILI: {report['passed_count']}/{report['total_count']}")
        return 0

    print(f"LAB TESTLERİ BAŞARISIZ: {report.get('passed_count', 0)}/{report.get('total_count', 0)}")
    return 1

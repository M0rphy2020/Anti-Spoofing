from __future__ import annotations

import json
import socket
import threading
from datetime import datetime, timezone
from pathlib import Path

from .scenarios import run_all_scenarios

DEFAULT_PORT = 8765
MAX_LAB_REQUEST_BYTES = 8192
MAX_LAB_CLIENTS = 8


def run_lab_suite() -> dict:
    """Gerçek paket göndermeden tüm senaryoları gerçek tespit hattından geçirir.

    Senaryolar sentetik zaman çizelgeleridir (bkz. vesperguard.scenarios):
    ARP paketi üretilmez, ağ yapılandırması değişmez, payload toplanmaz.
    """
    results = []
    for result in run_all_scenarios():
        results.append(
            {
                "name": result.name,
                "description": result.description,
                "expected": (
                    f"{result.positive and 'spoofing göstergesi' or 'göstergesiz'} | "
                    f"önem aralığı doğrulaması + sinyal/güven kontrolü"
                ),
                "actual": (
                    f"önem={result.peak_severity.value}, risk={result.peak_risk}, "
                    f"güven={result.confidence:.2f}, "
                    f"sinyaller={','.join(result.signals) or 'yok'}"
                ),
                "passed": result.passed,
                "failures": list(result.failures),
                "detail": result.to_dict(),
            }
        )

    passed_count = sum(1 for item in results if item["passed"])
    return {
        "tool": "VesperGuard Lab Mode",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "network_traffic_generated": False,
        "arp_packets_sent": False,
        "tests": results,
        "passed": passed_count == len(results),
        "passed_count": passed_count,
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

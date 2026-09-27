from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime, timezone

from scapy.all import sniff

from .database import EventDatabase
from .detector import ArpDetector
from .latency import measure_latency
from .models import ArpObservation
from .network import extract_arp, inspect_network, resolve_mac


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vesperguard",
        description="VesperGuard — uç nokta ARP anomali tespit aracı.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    info = sub.add_parser("info", help="Yerel ağ bilgilerini gösterir.")
    info.add_argument("--interface")

    monitor = sub.add_parser("monitor", help="ARP trafiğini izler.")
    monitor.add_argument("--interface")
    monitor.add_argument("--database", default="data/vesperguard.db")
    monitor.add_argument("--latency", action="store_true")
    monitor.add_argument("--latency-interval", type=float, default=10.0)

    export = sub.add_parser("export", help="Olayları JSONL olarak dışa aktarır.")
    export.add_argument("--database", default="data/vesperguard.db")
    export.add_argument("--output", required=True)
    return parser


def command_info(interface: str | None) -> int:
    info = inspect_network(interface)
    print(f"Arayüz       : {info.interface}")
    print(f"Yerel IP     : {info.local_ip}")
    print(f"Ağ geçidi    : {info.gateway_ip or 'bulunamadı'}")
    if info.gateway_ip:
        print(f"Ağ geçidi MAC: {resolve_mac(info.gateway_ip, info.interface) or 'bulunamadı'}")
    return 0


def command_monitor(args: argparse.Namespace) -> int:
    info = inspect_network(args.interface)
    detector = ArpDetector(gateway_ip=info.gateway_ip)
    print("VesperGuard başlatıldı.")
    print(f"Arayüz: {info.interface}")
    print(f"Ağ geçidi: {info.gateway_ip or 'bilinmiyor'}")
    print("ARP trafiği izleniyor. Çıkmak için Ctrl+C.")

    with EventDatabase(args.database) as database:
        if info.gateway_ip:
            gateway_mac = resolve_mac(info.gateway_ip, info.interface)
            if gateway_mac:
                detector.observations[info.gateway_ip] = gateway_mac
                print(f"Ağ geçidi başlangıç MAC'i: {gateway_mac}")

        last_latency = 0.0

        def handle(packet: object) -> None:
            nonlocal last_latency
            parsed = extract_arp(packet)
            if parsed is None:
                return
            ip, mac = parsed
            event = detector.observe(ArpObservation(
                ip=ip, mac=mac, interface=info.interface,
                timestamp=datetime.now(timezone.utc),
            ))
            if event:
                database.add(event)
                print(f"[{event.severity.value.upper()}] {event.message}")

            if args.latency and info.gateway_ip and time.monotonic() - last_latency >= args.latency_interval:
                sample = measure_latency(info.gateway_ip)
                last_latency = time.monotonic()
                value = f"{sample.milliseconds:.2f} ms" if sample.milliseconds is not None else "yanıt yok"
                print(f"[GECİKME] {info.gateway_ip}: {value}")

        try:
            sniff(iface=info.interface, filter="arp", prn=handle, store=False)
        except KeyboardInterrupt:
            print("\nİzleme sonlandırıldı.")
        except PermissionError:
            print("Paket dinlemek için yönetici/root yetkisi gerekir.", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"Ağ izleme başlatılamadı: {exc}", file=sys.stderr)
            return 2
    return 0


def command_export(database: str, output: str) -> int:
    with EventDatabase(database) as db:
        count = db.export_jsonl(output)
    print(f"{count} olay {output} dosyasına aktarıldı.")
    return 0


def main() -> int:
    args = build_parser().parse_args()
    if args.command == "info":
        return command_info(args.interface)
    if args.command == "monitor":
        return command_monitor(args)
    if args.command == "export":
        return command_export(args.database, args.output)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

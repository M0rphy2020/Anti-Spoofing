from __future__ import annotations

import argparse
import sys
import threading
from datetime import datetime, timezone

from scapy.all import sniff

from .correlation import EventCorrelator
from .database import EventDatabase
from .demo import run_demo
from .detector import ArpDetector
from .latency import LatencyDetector, measure_latency
from .models import ArpObservation
from .network import extract_arp, inspect_network, resolve_mac
from .privileges import is_elevated, platform_name


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vesperguard", description="VesperGuard — uç nokta tabanlı aktif sniffing/ARP anomali tespit aracı.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="Gerçek ağ kullanmadan sentetik tespit demosu çalıştırır.")
    info = sub.add_parser("info", help="Yerel ağ bilgilerini gösterir.")
    info.add_argument("--interface")
    monitor = sub.add_parser("monitor", help="ARP ve ağ gecikmesini birlikte izler.")
    monitor.add_argument("--interface")
    monitor.add_argument("--database", default="data/vesperguard.db")
    monitor.add_argument("--latency-interval", type=float, default=5.0)
    monitor.add_argument("--latency-target", help="Gecikme ölçülecek hedef. Varsayılan: ağ geçidi.")
    monitor.add_argument("--correlation-window", type=float, default=30.0, help="ARP ve gecikme olaylarının ilişkilendirileceği saniye penceresi.")
    monitor.add_argument("--no-latency", action="store_true")
    export = sub.add_parser("export", help="Olayları JSONL olarak dışa aktarır.")
    export.add_argument("--database", default="data/vesperguard.db")
    export.add_argument("--output", required=True)
    return parser


def command_info(interface: str | None) -> int:
    info = inspect_network(interface)
    print(f"Arayüz       : {info.interface}")
    print(f"Yerel IP     : {info.local_ip}")
    print(f"Ağ geçidi    : {info.gateway_ip or 'bulunamadı'}")
    print(f"Platform     : {platform_name()}")
    print(f"Yetki        : {'yükseltilmiş' if is_elevated() else 'normal'}")
    if info.gateway_ip:
        print(f"Ağ geçidi MAC: {resolve_mac(info.gateway_ip, info.interface) or 'bulunamadı'}")
    return 0


def command_monitor(args: argparse.Namespace) -> int:
    info = inspect_network(args.interface)
    detector = ArpDetector(gateway_ip=info.gateway_ip)
    correlator = EventCorrelator(window_seconds=args.correlation_window)
    latency_target = args.latency_target or info.gateway_ip
    print("VesperGuard başlatıldı.")
    print(f"Arayüz: {info.interface}")
    print(f"Ağ geçidi: {info.gateway_ip or 'bilinmiyor'}")
    print(f"Gecikme hedefi: {latency_target or 'kapalı'}")
    print(f"Korelasyon penceresi: {args.correlation_window:.0f} saniye")
    if not is_elevated():
        print("[UYARI] Paket dinleme için yönetici/root yetkisi gerekebilir.")
    print("ARP trafiği ve gecikme anomalileri izleniyor. Çıkmak için Ctrl+C.")

    with EventDatabase(args.database) as database:
        if info.gateway_ip:
            gateway_mac = resolve_mac(info.gateway_ip, info.interface)
            if gateway_mac:
                detector.observations[info.gateway_ip] = gateway_mac
                print(f"Ağ geçidi başlangıç MAC'i: {gateway_mac}")
        stop = threading.Event()

        def save_correlation(event) -> None:
            database.add_correlation(event)
            print(f"[{event.severity.value.upper()}][KORELASYON] {event.message}")

        def latency_worker() -> None:
            if args.no_latency or not latency_target:
                return
            latency_detector = LatencyDetector(latency_target)
            while not stop.is_set():
                try:
                    sample = measure_latency(latency_target, interface=info.interface)
                    event = latency_detector.observe(sample)
                    if event:
                        database.add_latency(event)
                        print(f"[{event.severity.value.upper()}][GECİKME] {event.message}")
                        correlated = correlator.observe_latency(event)
                        if correlated:
                            save_correlation(correlated)
                except OSError as exc:
                    print(f"[GECİKME] ölçüm hatası: {exc}", file=sys.stderr)
                stop.wait(max(args.latency_interval, 0.5))

        worker = threading.Thread(target=latency_worker, name="vesperguard-latency", daemon=True)
        worker.start()

        def handle(packet: object) -> None:
            parsed = extract_arp(packet)
            if parsed is None:
                return
            ip, mac = parsed
            event = detector.observe(ArpObservation(ip=ip, mac=mac, interface=info.interface, timestamp=datetime.now(timezone.utc)))
            if event:
                database.add(event)
                print(f"[{event.severity.value.upper()}][ARP] {event.message}")
                correlated = correlator.observe_arp(event)
                if correlated:
                    save_correlation(correlated)

        try:
            sniff(iface=info.interface, filter="arp", prn=handle, store=False)
        except KeyboardInterrupt:
            print("\\nİzleme sonlandırıldı.")
        except PermissionError:
            print("Paket dinlemek için yönetici/root yetkisi gerekir.", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"Ağ izleme başlatılamadı: {exc}", file=sys.stderr)
            return 2
        finally:
            stop.set()
            worker.join(timeout=2.0)
    return 0


def command_export(database: str, output: str) -> int:
    with EventDatabase(database) as db:
        count = db.export_jsonl(output)
    print(f"{count} olay {output} dosyasına aktarıldı.")
    return 0


def main() -> int:
    args = build_parser().parse_args()
    if args.command == "demo": return run_demo()
    if args.command == "info": return command_info(args.interface)
    if args.command == "monitor": return command_monitor(args)
    if args.command == "export": return command_export(args.database, args.output)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

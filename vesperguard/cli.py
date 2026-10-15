from __future__ import annotations

import argparse
import sys
import threading
import time
from datetime import datetime, timezone

from scapy.all import sniff
from scapy.error import Scapy_Exception

from .correlation import EventCorrelator
from .database import EventDatabase
from .demo import run_demo
from .detector import ArpDetector
from .latency import LatencyDetector, measure_latency
from .lab import run_lab_client, run_lab_server
from .models import ArpObservation
from .network import extract_arp, inspect_network, resolve_mac, target_routes_via_gateway
from .privileges import is_elevated, platform_name
from .validation import is_valid_unicast_mac, normalize_mac


class MonitorState:
    """Monitor ekranında gösterilecek canlı çalışma durumunu tutar."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.measurements = 0
        self.latency_events = 0
        self.arp_events = 0
        self.arp_packets = 0
        self.arp_mappings = 0
        self.correlations = 0
        self.last_latency: float | None = None
        self.baseline: float | None = None
        self.last_arp: str = "Henüz ARP anomalisi yok."
        self.last_correlation: str = "Henüz korelasyon yok."
        self.last_update: datetime | None = None

    def update_latency(self, value: float, baseline: float | None) -> None:
        with self.lock:
            self.measurements += 1
            self.last_latency = value
            self.baseline = baseline
            self.last_update = datetime.now(timezone.utc)

    def update_latency_event(self, message: str) -> None:
        with self.lock:
            self.latency_events += 1
            self.last_update = datetime.now(timezone.utc)

    def observe_arp_packet(self) -> None:
        with self.lock:
            self.arp_packets += 1
            self.last_update = datetime.now(timezone.utc)

    def observe_arp_mapping(self) -> None:
        with self.lock:
            self.arp_mappings += 1
            self.last_update = datetime.now(timezone.utc)

    def update_arp(self, message: str) -> None:
        with self.lock:
            self.arp_events += 1
            self.last_arp = message
            self.last_update = datetime.now(timezone.utc)

    def update_correlation(self, message: str) -> None:
        with self.lock:
            self.correlations += 1
            self.last_correlation = message
            self.last_update = datetime.now(timezone.utc)

    def snapshot(self) -> dict[str, object]:
        with self.lock:
            return {
                "measurements": self.measurements,
                "latency_events": self.latency_events,
                "arp_events": self.arp_events,
                "arp_packets": self.arp_packets,
                "arp_mappings": self.arp_mappings,
                "correlations": self.correlations,
                "last_latency": self.last_latency,
                "baseline": self.baseline,
                "last_arp": self.last_arp,
                "last_correlation": self.last_correlation,
                "last_update": self.last_update,
            }


def _clear_terminal() -> None:
    print("\033[2J\033[H", end="")


def _print_monitor_panel(
    *,
    state: MonitorState,
    interface: str,
    gateway: str | None,
    target: str | None,
    interval: float,
    correlation_window: float,
    running: bool = True,
) -> None:
    data = state.snapshot()
    status = "AKTİF" if running else "DURDU"
    latency = data["last_latency"]
    baseline = data["baseline"]
    last_update = data["last_update"]

    latency_text = f"{latency:.2f} ms" if isinstance(latency, float) else "—"
    baseline_text = f"{baseline:.2f} ms" if isinstance(baseline, float) else "Isınıyor..."
    update_text = last_update.astimezone().strftime("%H:%M:%S") if isinstance(last_update, datetime) else "—"

    print("=" * 72)
    print("VESPERGUARD | CANLI MONİTÖR")
    print("=" * 72)
    print(f"Durum              : {status}")
    print(f"Arayüz             : {interface}")
    print(f"Ağ geçidi          : {gateway or 'bilinmiyor'}")
    print(f"Gecikme hedefi     : {target or 'kapalı'}")
    print(f"Ölçüm aralığı      : {interval:.1f} sn")
    print(f"Korelasyon penceresi: {correlation_window:.0f} sn")
    print("-" * 72)
    print(f"Toplam ölçüm       : {data['measurements']}")
    print(f"Son gecikme        : {latency_text}")
    print(f"Baseline           : {baseline_text}")
    print(f"Gecikme anomalisi  : {data['latency_events']}")
    print(f"ARP paketleri      : {data['arp_packets']}")
    print(f"ARP eşleşmeleri    : {data['arp_mappings']}")
    print(f"ARP anomalisi      : {data['arp_events']}")
    print(f"Korelasyon         : {data['correlations']}")
    print(f"Son güncelleme     : {update_text}")
    print("-" * 72)
    print(f"Son ARP olayı      : {data['last_arp']}")
    print(f"Son korelasyon     : {data['last_correlation']}")
    print("-" * 72)
    print("İzleme devam ediyor. Çıkmak için Ctrl+C." if running else "İzleme sonlandı.")
    print("=" * 72)


def _expected_gateway_mac(value: str) -> str:
    if not is_valid_unicast_mac(value):
        raise argparse.ArgumentTypeError("Güvenilir gateway MAC'i geçerli bir unicast MAC olmalı.")
    return normalize_mac(value)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vesperguard", description="VesperGuard — uç nokta tabanlı aktif sniffing/ARP anomali tespit aracı.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="Gerçek ağ kullanmadan sentetik tespit demosu çalıştırır.")
    lab_server = sub.add_parser("lab-server", help="İki bilgisayarlı güvenli Lab Mode sunucusunu başlatır.")
    lab_server.add_argument("--host", default="0.0.0.0")
    lab_server.add_argument("--port", type=int, default=8765)
    lab_server.add_argument("--output", default="data/lab_report.json")
    lab_client = sub.add_parser("lab-client", help="Lab Mode test paketini sunucuya gönderir ve raporu kaydeder.")
    lab_client.add_argument("--server", required=True, help="Lab Server çalışan PC-1 adresi.")
    lab_client.add_argument("--port", type=int, default=8765)
    lab_client.add_argument("--output", default="data/lab_client_report.json")
    info = sub.add_parser("info", help="Yerel ağ bilgilerini gösterir.")
    info.add_argument("--interface")
    monitor = sub.add_parser("monitor", help="ARP ve ağ gecikmesini birlikte izler.")
    monitor.add_argument("--interface")
    monitor.add_argument("--database", default="data/vesperguard.db")
    monitor.add_argument("--latency-interval", type=float, default=5.0)
    monitor.add_argument("--latency-target", help="Gecikme ölçülecek hedef. Varsayılan: ağ geçidi.")
    monitor.add_argument(
        "--expected-gateway-mac",
        type=_expected_gateway_mac,
        help="Güvenilir bir kaynaktan doğruladığınız ağ geçidi MAC adresi; mevcut ARP önbelleğinden kopyalamayın.",
    )
    monitor.add_argument("--correlation-window", type=float, default=30.0, help="ARP ve gecikme olaylarının ilişkilendirileceği saniye penceresi.")
    monitor.add_argument("--no-latency", action="store_true")
    monitor.add_argument("--diagnostic", action="store_true", help="ARP paketleri ve tespit hattı sayaçlarını ayrıntılı gösterir.")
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
    trusted_mappings = (
        {info.gateway_ip: args.expected_gateway_mac}
        if info.gateway_ip and args.expected_gateway_mac
        else {}
    )
    latency_target = args.latency_target or info.gateway_ip
    gateway_routed_targets = set()
    if info.gateway_ip and latency_target and target_routes_via_gateway(
        latency_target, info.gateway_ip, info.interface
    ):
        gateway_routed_targets.add(latency_target)
    detector = ArpDetector(gateway_ip=info.gateway_ip, trusted_mappings=trusted_mappings)
    correlator = EventCorrelator(
        window_seconds=args.correlation_window,
        gateway_ip=info.gateway_ip,
        gateway_routed_targets=gateway_routed_targets,
    )
    state = MonitorState()

    print("VesperGuard başlatılıyor...")
    print(f"Arayüz: {info.interface}")
    print(f"Ağ geçidi: {info.gateway_ip or 'bilinmiyor'}")
    print(f"Gecikme hedefi: {latency_target or 'kapalı'}")
    print(f"Korelasyon penceresi: {args.correlation_window:.0f} saniye")
    if not is_elevated():
        print("[UYARI] Paket dinleme için yönetici/root yetkisi gerekebilir.")
    print("Canlı panel hazırlanıyor...")
    if args.diagnostic:
        print("[DIAGNOSTIC] ARP paketleri, eşleşmeler, latency ve korelasyon sayaçları izlenecek.")

    with EventDatabase(args.database) as database:
        if info.gateway_ip:
            gateway_mac = resolve_mac(info.gateway_ip, info.interface)
            if args.expected_gateway_mac:
                print(f"Güvenilir ağ geçidi MAC referansı: {args.expected_gateway_mac} (operatör tarafından verildi)")
                if gateway_mac:
                    startup_event = detector.observe(ArpObservation(
                        ip=info.gateway_ip,
                        mac=gateway_mac,
                        interface=info.interface,
                        timestamp=datetime.now(timezone.utc),
                    ))
                    if startup_event:
                        database.add(startup_event)
                        state.update_arp(startup_event.message)
                        correlator.observe_arp(startup_event)
                        print(f"[{startup_event.severity.value.upper()}][ARP] {startup_event.message}")
                else:
                    print("[UYARI] Ağ geçidinin mevcut MAC adresi çözülemedi; ilk geçerli ARP gözlemi değerlendirilecek.")
            else:
                if gateway_mac:
                    detector.observations[info.gateway_ip] = gateway_mac
                    print(f"Gözlenen ağ geçidi başlangıç MAC'i: {gateway_mac} (bağımsız olarak doğrulanmadı)")
                print(
                    "[UYARI] Güvenilir başlangıç referansı verilmedi. "
                    "Ağ geçidi MAC'i izleme sırasında değişirse tespit edilebilir; "
                    "izleme başlamadan önceki bir zehirlenme kaçabilir. "
                    "Bilinen doğru MAC'i --expected-gateway-mac ile sağlayın."
                )

        stop = threading.Event()

        def save_correlation(event) -> None:
            database.add_correlation(event)
            state.update_correlation(event.message)
            print(f"[{event.severity.value.upper()}][KORELASYON] {event.message}")

        def latency_worker() -> None:
            if args.no_latency or not latency_target:
                return
            latency_detector = LatencyDetector(latency_target)
            while not stop.is_set():
                try:
                    sample = measure_latency(latency_target, interface=info.interface)
                    if sample.milliseconds is not None:
                        state.update_latency(sample.milliseconds, latency_detector.baseline)
                    event = latency_detector.observe(sample)
                    if event:
                        database.add_latency(event)
                        state.update_latency_event(event.message)
                        print(f"[{event.severity.value.upper()}][GECİKME] {event.message}")
                        correlated = correlator.observe_latency(event)
                        if correlated:
                            save_correlation(correlated)
                except (OSError, RuntimeError, Scapy_Exception) as exc:
                    print(f"[GECİKME] ölçüm hatası: {exc}", file=sys.stderr)
                stop.wait(max(args.latency_interval, 0.5))

        def panel_worker() -> None:
            while not stop.wait(1.0):
                _clear_terminal()
                _print_monitor_panel(
                    state=state,
                    interface=info.interface,
                    gateway=info.gateway_ip,
                    target=latency_target,
                    interval=args.latency_interval,
                    correlation_window=args.correlation_window,
                )

        worker = threading.Thread(target=latency_worker, name="vesperguard-latency", daemon=True)
        worker.start()

        panel = threading.Thread(target=panel_worker, name="vesperguard-panel", daemon=True)
        panel.start()

        def handle(packet: object) -> None:
            state.observe_arp_packet()
            parsed = extract_arp(packet)
            if parsed is None:
                return
            ip, mac = parsed
            state.observe_arp_mapping()
            event = detector.observe(
                ArpObservation(
                    ip=ip,
                    mac=mac,
                    interface=info.interface,
                    timestamp=datetime.now(timezone.utc),
                )
            )
            if event:
                database.add(event)
                state.update_arp(event.message)
                print(f"[{event.severity.value.upper()}][ARP] {event.message}")
                correlated = correlator.observe_arp(event)
                if correlated:
                    save_correlation(correlated)

        try:
            sniff(iface=info.interface, filter="arp", prn=handle, store=False)
        except KeyboardInterrupt:
            print("\nİzleme sonlandırıldı.")
        except PermissionError:
            print("Paket dinlemek için yönetici/root yetkisi gerekir.", file=sys.stderr)
            return 2
        except (OSError, RuntimeError, Scapy_Exception) as exc:
            print(f"Ağ izleme başlatılamadı: {exc}", file=sys.stderr)
            detail = str(exc).lower()
            if sys.platform == "win32" and any(
                marker in detail for marker in ("layer 2", "winpcap", "npcap", "libpcap")
            ):
                print(
                    "[ÇÖZÜM] Windows'ta ARP dinleme için Npcap kurulu olmalı. "
                    "https://npcap.com/#download adresinden kurun, kurulurken "
                    "WinPcap uyumluluk modunu kapalı bırakın ve terminali yönetici "
                    "olarak yeniden açın. Bu katman olmadan ARP izleme çalışmaz.",
                    file=sys.stderr,
                )
            return 2
        finally:
            stop.set()
            # Keep the database open until any in-flight, timeout-bounded probe has finished.
            worker.join()
            panel.join(timeout=2.0)
            _clear_terminal()
            _print_monitor_panel(
                state=state,
                interface=info.interface,
                gateway=info.gateway_ip,
                target=latency_target,
                interval=args.latency_interval,
                correlation_window=args.correlation_window,
                running=False,
            )
    return 0


def command_export(database: str, output: str) -> int:
    with EventDatabase(database) as db:
        count = db.export_jsonl(output)
    print(f"{count} olay {output} dosyasına aktarıldı.")
    return 0


def main() -> int:
    args = build_parser().parse_args()
    if args.command == "demo": return run_demo()
    if args.command == "lab-server": return run_lab_server(args.host, args.port, args.output)
    if args.command == "lab-client": return run_lab_client(args.server, args.port, args.output)
    if args.command == "info": return command_info(args.interface)
    if args.command == "monitor": return command_monitor(args)
    if args.command == "export": return command_export(args.database, args.output)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

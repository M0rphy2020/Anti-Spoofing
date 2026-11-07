from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

from scapy.all import sniff
from scapy.error import Scapy_Exception

from . import __version__
from .benchmark import format_benchmark_table, run_benchmark
from .correlation import CorrelationEvent, EventCorrelator
from .database import EventDatabase
from .demo import run_demo
from .detector import ArpDetector
from .lab import run_lab_client, run_lab_server, run_lab_suite
from .latency import LatencyDetector, measure_latency
from .models import ArpObservation, Severity, severity_label
from .network import extract_arp_details, inspect_network, resolve_mac, target_routes_via_gateway
from .privileges import is_elevated, platform_name
from .scenarios import run_all_scenarios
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
        self.last_risk: str = "—"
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

    def update_arp(self, message: str, risk: int | None = None) -> None:
        with self.lock:
            self.arp_events += 1
            self.last_arp = message
            if risk is not None:
                self.last_risk = f"risk={risk}"
            self.last_update = datetime.now(timezone.utc)

    def update_correlation(self, message: str, risk: int | None = None) -> None:
        with self.lock:
            self.correlations += 1
            self.last_correlation = message
            if risk is not None:
                self.last_risk = f"risk={risk}"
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
                "last_risk": self.last_risk,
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
    print(f"Son risk skoru     : {data['last_risk']}")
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


def _positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Geçersiz sayı: {value!r}") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("Değer sıfırdan büyük olmalıdır.")
    return number


def _non_negative_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Geçersiz tam sayı: {value!r}") from exc
    if number < 0:
        raise argparse.ArgumentTypeError("Değer sıfır veya daha büyük olmalıdır.")
    return number


def _threshold_list(value: str) -> tuple[int, ...]:
    try:
        thresholds = tuple(int(part.strip()) for part in value.split(",") if part.strip())
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Geçersiz eşik listesi: {value!r}") from exc
    if not thresholds or any(t < 0 or t > 100 for t in thresholds):
        raise argparse.ArgumentTypeError("Eşikler 0-100 aralığında virgülle ayrılmış olmalıdır.")
    return thresholds


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vesperguard",
        description="VesperGuard — uç nokta tabanlı ARP anomali tespit aracı.",
    )
    parser.add_argument("--version", action="version", version=f"vesperguard {__version__}")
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
    lab_local = sub.add_parser("lab", help="Tek bilgisayarda tüm senaryoları gerçek tespit hattından geçirir.")
    lab_local.add_argument("--json", action="store_true", help="Raporu makine-okur JSON olarak yazdırır.")
    lab_local.add_argument("--output", default=None, help="Raporun yazılacağı JSON dosyası.")
    info = sub.add_parser("info", help="Yerel ağ bilgilerini gösterir.")
    info.add_argument("--interface")
    info.add_argument("--json", action="store_true", help="Çıktıyı JSON olarak yazdırır.")
    monitor = sub.add_parser("monitor", help="ARP ve ağ gecikmesini birlikte izler.")
    monitor.add_argument("--interface")
    monitor.add_argument("--database", default="data/vesperguard.db")
    monitor.add_argument("--latency-interval", type=_positive_float, default=5.0)
    monitor.add_argument("--latency-target", help="Gecikme ölçülecek hedef. Varsayılan: ağ geçidi.")
    monitor.add_argument(
        "--expected-gateway-mac",
        type=_expected_gateway_mac,
        help="Güvenilir bir kaynaktan doğruladığınız ağ geçidi MAC adresi; mevcut ARP önbelleğinden kopyalamayın.",
    )
    monitor.add_argument("--correlation-window", type=_positive_float, default=30.0, help="ARP ve gecikme olaylarının ilişkilendirileceği saniye penceresi.")
    monitor.add_argument("--no-latency", action="store_true")
    monitor.add_argument("--diagnostic", action="store_true", help="ARP paketleri ve tespit hattı sayaçlarını ayrıntılı gösterir.")
    monitor.add_argument("--json", action="store_true", help="Olayları tek satır JSON olarak yazdırır (panel kapanır).")
    monitor.add_argument("--quiet", action="store_true", help="Yalnızca risk eşiğini geçen olaylar ve hatalar yazdırılır.")
    monitor.add_argument("--verbose", action="store_true", help="Sinyal ayrıntıları ve tanılama çıktısı gösterilir.")
    monitor.add_argument("--risk-threshold", type=_non_negative_int, default=0, help="Konsol uyarısı için minimum risk skoru (0-100). Veritabanına her olay yazılır.")
    monitor.add_argument("--max-events", type=_non_negative_int, default=None, help="Veritabanında tablo başına saklanacak maksimum olay sayısı (varsayılan: 100000).")
    export = sub.add_parser("export", help="Olayları JSONL olarak dışa aktarır.")
    export.add_argument("--database", default="data/vesperguard.db")
    export.add_argument("--output", required=True)
    benchmark = sub.add_parser("benchmark", help="Sentetik senaryo benchmark'ını çalıştırır (gerçek dünya doğruluğu temsil etmez).")
    benchmark.add_argument("--thresholds", type=_threshold_list, default=None, help="Virgülle ayrılmış risk eşikleri. Varsayılan: 40,50,60,70,80")
    benchmark.add_argument("--json", action="store_true", help="Raporu JSON olarak yazdırır.")
    benchmark.add_argument("--output", default=None, help="Raporun yazılacağı JSON dosyası.")
    return parser


def command_info(interface: str | None, *, as_json: bool = False) -> int:
    info = inspect_network(interface)
    gateway_mac = None
    if info.gateway_ip:
        try:
            gateway_mac = resolve_mac(info.gateway_ip, info.interface)
        except (OSError, Scapy_Exception, ValueError):
            gateway_mac = None
    payload = {
        "interface": info.interface,
        "local_ip": info.local_ip,
        "gateway_ip": info.gateway_ip,
        "gateway_mac": gateway_mac,
        "platform": platform_name(),
        "elevated": is_elevated(),
        "gateway_mac_trust": "gözlenen (bağımsız doğrulanmamış)" if gateway_mac else "bilinmiyor",
    }
    if as_json:
        print(json.dumps(payload, ensure_ascii=False))
        return 0
    print(f"Arayüz       : {info.interface}")
    print(f"Yerel IP     : {info.local_ip}")
    print(f"Ağ geçidi    : {info.gateway_ip or 'bulunamadı'}")
    print(f"Ağ geçidi MAC: {gateway_mac or 'bulunamadı'} ({payload['gateway_mac_trust']})")
    print(f"Platform     : {payload['platform']}")
    print(f"Yetki        : {'yükseltilmiş' if payload['elevated'] else 'normal'}")
    if info.gateway_ip and not gateway_mac:
        print("Not: gateway MAC çözülemedi; izleme sırasında ilk geçerli ARP gözlemi değerlendirilecek.")
    return 0


def _format_signals(event) -> str:
    return ",".join(event.signal_names) if getattr(event, "signal_names", ()) else "-"


def command_monitor(args: argparse.Namespace) -> int:
    try:
        info = inspect_network(args.interface)
    except (OSError, ValueError, Scapy_Exception) as exc:
        print(f"Ağ bilgileri alınamadı (arayüz yok veya erişilemiyor): {exc}", file=sys.stderr)
        return 1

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

    quiet = args.quiet
    json_mode = args.json
    risk_threshold = args.risk_threshold

    def emit_event(severity: Severity, channel: str, message: str, risk: int | None) -> None:
        """Olay çıktısını eşik/quiet/json kurallarına göre yazdırır."""
        above = risk is None or risk >= risk_threshold
        if json_mode:
            print(json.dumps({
                "channel": channel,
                "severity": severity.value,
                "risk_score": risk,
                "message": message,
            }, ensure_ascii=False))
            return
        if quiet and not above:
            return
        label = severity_label(severity)
        suffix = f" (risk={risk})" if risk is not None else ""
        print(f"[{label}][{channel}] {message}{suffix}")

    if not quiet and not json_mode:
        print("VesperGuard başlatılıyor...")
        print(f"Arayüz: {info.interface}")
        print(f"Ağ geçidi: {info.gateway_ip or 'bilinmiyor'}")
        print(f"Gecikme hedefi: {latency_target or 'kapalı'}")
        print(f"Korelasyon penceresi: {args.correlation_window:.0f} saniye")
        print(f"Risk eşiği: {risk_threshold} (konsol uyarısı; tüm olaylar veritabanına yazılır)")
        if not is_elevated():
            print("[UYARI] Paket dinleme için yönetici/root yetkisi gerekebilir.")
        if args.diagnostic:
            print("[DIAGNOSTIC] ARP paketleri, eşleşmeler, latency ve korelasyon sayaçları izlenecek.")

    try:
        database_kwargs = {}
        if args.max_events is not None:
            database_kwargs["max_events"] = args.max_events
        database_cm = EventDatabase(args.database, **database_kwargs)
    except sqlite3.DatabaseError as exc:
        print(f"Veritabanı açılamadı (bozuk veya erişilemez): {exc}", file=sys.stderr)
        return 1

    with database_cm as database:
        if info.gateway_ip:
            try:
                gateway_mac = resolve_mac(info.gateway_ip, info.interface)
            except (OSError, Scapy_Exception, ValueError):
                gateway_mac = None
            if args.expected_gateway_mac:
                if not quiet and not json_mode:
                    print(f"Güvenilir ağ geçidi MAC referansı: {args.expected_gateway_mac} (operatör tarafından verildi)")
                if gateway_mac:
                    startup_outcome = detector.process(ArpObservation(
                        ip=info.gateway_ip,
                        mac=gateway_mac,
                        interface=info.interface,
                        timestamp=datetime.now(timezone.utc),
                    ))
                    if startup_outcome.event:
                        startup_event = startup_outcome.event
                        database.add(startup_event)
                        state.update_arp(startup_event.message, startup_event.risk_score)
                        emit_event(startup_event.severity, "ARP", startup_event.message, startup_event.risk_score)
                        correlated = correlator.observe_arp(startup_event)
                        if correlated:
                            database.add_correlation(correlated)
                            state.update_correlation(correlated.message, correlated.risk_score)
                            emit_event(correlated.severity, "KORELASYON", correlated.message, correlated.risk_score)
                elif not quiet and not json_mode:
                    print("[UYARI] Ağ geçidinin mevcut MAC adresi çözülemedi; ilk geçerli ARP gözlemi değerlendirilecek.")
            elif not quiet and not json_mode:
                if gateway_mac:
                    detector.observations[info.gateway_ip] = gateway_mac
                    print(f"Gözlenen ağ geçidi başlangıç MAC'i: {gateway_mac} (bağımsız olarak doğrulanmadı)")
                print(
                    "[UYARI] Güvenilir başlangıç referansı verilmedi. "
                    "Ağ geçidi MAC'i izleme sırasında değişirse tespit edilebilir; "
                    "izleme başlamadan önceki bir zehirlenme kaçabilir ve gateway "
                    "değerlendirmeleri düşük güvenle (insufficient_baseline) raporlanır. "
                    "Bilinen doğru MAC'i --expected-gateway-mac ile sağlayın."
                )

        stop = threading.Event()

        def save_correlation(event: CorrelationEvent) -> None:
            database.add_correlation(event)
            state.update_correlation(event.message, event.risk_score)
            emit_event(event.severity, "KORELASYON", event.message, event.risk_score)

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
                        emit_event(event.severity, "GECİKME", event.message, None)
                        correlated = correlator.observe_latency(event)
                        if correlated:
                            save_correlation(correlated)
                except (OSError, RuntimeError, Scapy_Exception) as exc:
                    print(f"[GECİKME] ölçüm hatası: {exc}", file=sys.stderr)
                except Exception as exc:  # noqa: BLE001 - worker asla sessizce ölmemeli
                    print(
                        f"[GECİKME] beklenmeyen ölçüm hatası: {exc!r} (sensör çalışmayı sürdürür)",
                        file=sys.stderr,
                    )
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

        panel = None
        if not quiet and not json_mode:
            panel = threading.Thread(target=panel_worker, name="vesperguard-panel", daemon=True)
            panel.start()

        def handle(packet: object) -> None:
            state.observe_arp_packet()
            parsed = extract_arp_details(packet)
            if parsed is None:
                return
            state.observe_arp_mapping()
            outcome = detector.process(
                ArpObservation(
                    ip=parsed.sender_ip,
                    mac=parsed.sender_mac,
                    interface=info.interface,
                    timestamp=datetime.now(timezone.utc),
                    op=parsed.op,
                    is_gratuitous=parsed.is_gratuitous,
                    target_ip=parsed.target_ip,
                    ether_src_mismatch=parsed.ether_src_mismatch,
                )
            )
            event = outcome.event
            if event:
                database.add(event)
                state.update_arp(event.message, event.risk_score)
                emit_event(event.severity, "ARP", event.message, event.risk_score)
                if args.verbose:
                    print(f"    sinyaller: {_format_signals(event)}", file=sys.stderr)
                correlated = correlator.observe_arp(event)
                if correlated:
                    save_correlation(correlated)

        try:
            sniff(iface=info.interface, filter="arp", prn=handle, store=False)
        except KeyboardInterrupt:
            if not json_mode:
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
            if panel is not None:
                panel.join(timeout=2.0)
            if not quiet and not json_mode:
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
    if not Path(database).exists():
        print(f"Veritabanı bulunamadı: {database}", file=sys.stderr)
        return 1
    try:
        with EventDatabase(database) as db:
            count = db.export_jsonl(output)
    except sqlite3.DatabaseError as exc:
        print(f"Veritabanı okunamadı (bozuk olabilir): {exc}", file=sys.stderr)
        return 1
    print(f"{count} olay {output} dosyasına aktarıldı.")
    return 0


def save_lab_report(report: dict[str, object], output: str) -> Path:
    from .lab import save_report

    return save_report(report, output)


def command_lab(as_json: bool = False, output: str | None = None) -> int:
    report = run_lab_suite()
    if output:
        path = save_lab_report(report, output)
        print(f"Lab raporu: {path}")
    if as_json:
        print(json.dumps(report, ensure_ascii=False))
    else:
        print(f"VesperGuard Lab Suite — {report['passed_count']}/{report['total_count']} senaryo geçti")
        print("Gerçek ARP paketi gönderilmez; tüm olaylar sentetiktir.\n")
        for item in report["tests"]:
            status = "PASS" if item["passed"] else "FAIL"
            print(f"[{status}] {item['name']}: {item['description']}")
            print(f"       {item['actual']}")
            if not item["passed"] and item.get("failures"):
                for failure in item["failures"]:
                    print(f"       -> {failure}")
    return 0 if report["passed"] else 1


def command_benchmark(thresholds: tuple[int, ...] | None, as_json: bool = False, output: str | None = None) -> int:
    report = run_benchmark(thresholds)
    if output:
        path = save_lab_report(report, output)
        print(f"Benchmark raporu: {path}")
    if as_json:
        print(json.dumps(report, ensure_ascii=False))
    else:
        print(format_benchmark_table(report))
    return 0


def main() -> int:
    args = build_parser().parse_args()
    try:
        if args.command == "demo":
            return run_demo()
        if args.command == "lab-server":
            return run_lab_server(args.host, args.port, args.output)
        if args.command == "lab-client":
            return run_lab_client(args.server, args.port, args.output)
        if args.command == "lab":
            return command_lab(as_json=args.json, output=args.output)
        if args.command == "info":
            return command_info(args.interface, as_json=args.json)
        if args.command == "monitor":
            return command_monitor(args)
        if args.command == "export":
            return command_export(args.database, args.output)
        if args.command == "benchmark":
            return command_benchmark(args.thresholds, as_json=args.json, output=args.output)
        return 2
    except KeyboardInterrupt:
        print("\nİşlem kullanıcı tarafından durduruldu.")
        return 130
    except sqlite3.DatabaseError as exc:
        print(f"Veritabanı hatası: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"Çalıştırma hatası: {exc}", file=sys.stderr)
        return 1
    except Scapy_Exception as exc:
        print(f"Scapy hatası: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

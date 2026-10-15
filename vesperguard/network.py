from __future__ import annotations

from dataclasses import dataclass
import re
import subprocess

from scapy.all import ARP, Ether, conf, get_if_addr, get_if_list, srp1


_MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


@dataclass(frozen=True)
class NetworkInfo:
    interface: str
    local_ip: str
    gateway_ip: str | None


def choose_interface(preferred: str | None = None) -> str:
    if preferred:
        return preferred
    interface = getattr(conf, "iface", None)
    if interface:
        return str(interface)
    interfaces = get_if_list()
    if not interfaces:
        raise RuntimeError("Kullanılabilir ağ arayüzü bulunamadı.")
    return interfaces[0]


def _interface_matches(route_interface: object, requested: str) -> bool:
    route_names = {
        str(route_interface),
        str(getattr(route_interface, "name", "")),
    }
    if requested in route_names:
        return True
    try:
        selected_device = conf.ifaces.dev_from_name(requested)
        if route_interface == selected_device:
            return True
        device_name = str(getattr(selected_device, "name", ""))
        return bool(device_name and device_name in route_names)
    except Exception:
        return False


def discover_gateway(interface: str | None = None) -> str | None:
    route = conf.route.route("0.0.0.0")
    route_interface, gateway = route[0], route[2]
    if interface and not _interface_matches(route_interface, interface):
        return None
    return gateway if gateway and gateway != "0.0.0.0" else None


def inspect_network(interface: str | None = None) -> NetworkInfo:
    selected = choose_interface(interface)
    return NetworkInfo(selected, get_if_addr(selected), discover_gateway(selected))


def _normalize_mac(value: str) -> str | None:
    candidate = value.strip().replace("-", ":")
    if not _MAC_RE.fullmatch(candidate):
        return None
    return candidate.lower()


def _resolve_mac_from_os_cache(ip: str) -> str | None:
    """Windows ARP önbelleğinden verilen IPv4 adresinin MAC adresini okur."""
    if not _IPV4_RE.fullmatch(ip.strip()):
        return None

    try:
        result = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None

    target = ip.strip()
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) < 2 or fields[0] != target:
            continue

        mac = _normalize_mac(fields[1])
        if mac:
            return mac

    return None


def resolve_mac(ip: str, interface: str | None = None, timeout: float = 2.0) -> str | None:
    # Önce işletim sisteminin ARP önbelleğini kullan.
    cached = _resolve_mac_from_os_cache(ip)
    if cached:
        return cached

    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip)
    answer = srp1(packet, iface=interface, timeout=timeout, verbose=False)
    if answer is None or not answer.haslayer(ARP):
        return None
    return str(answer[ARP].hwsrc).lower()


def extract_arp(packet: object) -> tuple[str, str] | None:
    if not hasattr(packet, "haslayer") or not packet.haslayer(ARP):
        return None
    arp = packet[ARP]
    return str(arp.psrc), str(arp.hwsrc).lower()

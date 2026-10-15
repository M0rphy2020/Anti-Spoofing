from __future__ import annotations

from dataclasses import dataclass
import os
import re
import subprocess

from scapy.all import ARP, Ether, conf, get_if_addr, get_if_list, srp1

from .validation import is_valid_arp_sender_ip, is_valid_unicast_mac, normalize_ipv4, normalize_mac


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


def target_routes_via_gateway(target: str, gateway_ip: str, interface: str | None = None) -> bool:
    """Return whether Scapy routes an IPv4 target through the supplied gateway/interface."""
    normalized_target = normalize_ipv4(target)
    normalized_gateway = normalize_ipv4(gateway_ip)
    if not normalized_target or not normalized_gateway:
        return False
    if normalized_target == normalized_gateway:
        return True
    try:
        route_interface, _, route_gateway = conf.route.route(normalized_target)
    except Exception:
        return False
    if normalize_ipv4(str(route_gateway)) != normalized_gateway:
        return False
    return not interface or _interface_matches(route_interface, interface)


def _normalize_mac(value: str) -> str | None:
    return normalize_mac(value) if is_valid_unicast_mac(value) else None


def _resolve_mac_from_os_cache(ip: str, interface: str | None = None) -> str | None:
    """Read a Windows ARP entry, scoped to the selected interface when possible."""
    if os.name != "nt" or not _IPV4_RE.fullmatch(ip.strip()):
        return None

    target = normalize_ipv4(ip)
    if target is None:
        return None
    command = ["arp", "-a"]
    if interface:
        try:
            interface_ip = normalize_ipv4(get_if_addr(interface))
        except (OSError, ValueError):
            interface_ip = None
        if not interface_ip or not is_valid_arp_sender_ip(interface_ip):
            return None
        command.extend(["-N", interface_ip])

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None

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
    cached = _resolve_mac_from_os_cache(ip, interface)
    if cached:
        return cached

    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip)
    answer = srp1(packet, iface=interface, timeout=timeout, verbose=False)
    if answer is None or not answer.haslayer(ARP):
        return None
    return _normalize_mac(str(answer[ARP].hwsrc))


def extract_arp(packet: object) -> tuple[str, str] | None:
    """Extract valid ARP sender mappings, excluding probes and invalid L2 sources."""
    if not hasattr(packet, "haslayer") or not packet.haslayer(ARP):
        return None
    try:
        arp = packet[ARP]
        if int(arp.op) not in (1, 2):
            return None
        ip = normalize_ipv4(str(arp.psrc))
        mac = _normalize_mac(str(arp.hwsrc))
    except (AttributeError, TypeError, ValueError):
        return None
    if ip is None or not is_valid_arp_sender_ip(ip) or mac is None:
        return None
    return ip, mac

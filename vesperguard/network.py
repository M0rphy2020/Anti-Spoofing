from __future__ import annotations

from dataclasses import dataclass

from scapy.all import conf, get_if_addr, get_if_list, srp1
from scapy.layers.arp import ARP
from scapy.layers.l2 import Ether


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


def discover_gateway() -> str | None:
    route = conf.route.route("0.0.0.0")
    gateway = route[2]
    return gateway if gateway and gateway != "0.0.0.0" else None


def inspect_network(interface: str | None = None) -> NetworkInfo:
    selected = choose_interface(interface)
    return NetworkInfo(selected, get_if_addr(selected), discover_gateway())


def resolve_mac(ip: str, interface: str | None = None, timeout: float = 2.0) -> str | None:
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

from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv4Network, AddressValueError


_MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")

#: 0.0.0.0/8 aralığındaki adresler geçerli ARP sender eşlemeleri değildir
#: (ARP probları dahil bu aralığı kullanır).
_UNROUTABLE_SENDER_NETWORKS = (IPv4Network("0.0.0.0/8"),)


def normalize_mac(value: str) -> str:
    """Return a canonical lowercase MAC address string."""
    if not isinstance(value, str):
        return ""
    return value.strip().lower().replace("-", ":")


def is_valid_unicast_mac(value: str) -> bool:
    """Accept only syntactically valid, non-zero unicast Ethernet addresses."""
    mac = normalize_mac(value)
    if not _MAC_RE.fullmatch(mac):
        return False
    octets = bytes(int(part, 16) for part in mac.split(":"))
    return any(octets) and not (octets[0] & 1)


def normalize_ipv4(value: str) -> str | None:
    """Canonicalize IPv4 text or return None for an invalid address.

    IPv6 metinleri ('::1', 'fe80::1') ve aralık dışı biçimler None döndürür;
    ARP tablosu yalnızca IPv4 ile ilgilendiği için bu ayrım tespit
    gürültüsünü önler.
    """
    if not isinstance(value, str):
        return None
    try:
        return str(IPv4Address(value.strip()))
    except (AddressValueError, ValueError):
        return None


def is_valid_arp_sender_ip(value: str) -> bool:
    """Filter addresses that cannot be meaningful ARP sender mappings."""
    normalized = normalize_ipv4(value)
    if normalized is None or normalized == "255.255.255.255":
        return False
    address = IPv4Address(normalized)
    if any(address in network for network in _UNROUTABLE_SENDER_NETWORKS):
        return False
    return not (address.is_unspecified or address.is_multicast or address.is_loopback)

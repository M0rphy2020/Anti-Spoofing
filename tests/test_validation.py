"""Girdi doğrulama testleri: geçersiz MAC/IPv4 ve IPv6 reddi."""

from vesperguard.validation import (
    is_valid_arp_sender_ip,
    is_valid_unicast_mac,
    normalize_ipv4,
    normalize_mac,
)


def test_normalize_mac_accepts_dashes_and_uppercase():
    assert normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert normalize_mac(" 12:22:33:44:55:66 ") == "12:22:33:44:55:66"


def test_multicast_broadcast_and_zero_macs_are_rejected():
    assert is_valid_unicast_mac("ff:ff:ff:ff:ff:ff") is False  # broadcast
    assert is_valid_unicast_mac("01:00:5e:00:00:01") is False  # multicast
    assert is_valid_unicast_mac("00:00:00:00:00:00") is False  # unspecified
    assert is_valid_unicast_mac("03:00:00:00:00:01") is False  # grup biti
    assert is_valid_unicast_mac("aa:bb:cc:dd:ee") is False     # kısa
    assert is_valid_unicast_mac("zz:bb:cc:dd:ee:ff") is False  # geçersiz hex
    assert is_valid_unicast_mac("") is False
    assert is_valid_unicast_mac("aa:bb:cc:dd:ee:ff") is True
    assert is_valid_unicast_mac("12:22:33:44:55:66") is True


def test_ipv4_normalization_rejects_ipv6_and_malformed_text():
    assert normalize_ipv4("192.168.1.1") == "192.168.1.1"
    assert normalize_ipv4("::1") is None
    assert normalize_ipv4("fe80::1") is None
    assert normalize_ipv4("999.999.999.999") is None
    assert normalize_ipv4("192.168.1") is None
    assert normalize_ipv4("") is None
    assert normalize_ipv4("abc") is None
    assert normalize_ipv4(None) is None


def test_arp_sender_ip_filters_unusable_ranges():
    assert is_valid_arp_sender_ip("0.0.0.0") is False       # probe
    assert is_valid_arp_sender_ip("0.0.0.5") is False       # 0.0.0.0/8
    assert is_valid_arp_sender_ip("127.0.0.1") is False     # loopback
    assert is_valid_arp_sender_ip("224.0.0.1") is False     # multicast
    assert is_valid_arp_sender_ip("255.255.255.255") is False
    assert is_valid_arp_sender_ip("192.168.1.10") is True
    assert is_valid_arp_sender_ip("169.254.10.5") is True   # link-local ARP geçerlidir
    assert is_valid_arp_sender_ip("8.8.8.8") is True
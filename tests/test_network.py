from unittest.mock import patch

from scapy.all import ARP, Ether

from vesperguard.network import discover_gateway, extract_arp, target_routes_via_gateway


def test_gateway_is_returned_for_matching_interface():
    with patch(
        "vesperguard.network.conf.route.route",
        return_value=("eth0", "192.168.1.20", "192.168.1.1"),
    ):
        assert discover_gateway("eth0") == "192.168.1.1"


def test_gateway_is_not_misattributed_to_another_interface():
    with patch(
        "vesperguard.network.conf.route.route",
        return_value=("eth0", "192.168.1.20", "192.168.1.1"),
    ):
        assert discover_gateway("wlan0") is None



def test_extract_arp_accepts_valid_sender_mapping():
    packet = Ether(src="aa:bb:cc:dd:ee:ff") / ARP(
        op=2, hwsrc="aa:bb:cc:dd:ee:ff", psrc="192.168.1.1",
        hwdst="12:22:33:44:55:66", pdst="192.168.1.20",
    )
    assert extract_arp(packet) == ("192.168.1.1", "aa:bb:cc:dd:ee:ff")


def test_extract_arp_ignores_arp_probe_and_multicast_sender_mac():
    probe = Ether() / ARP(op=1, hwsrc="aa:bb:cc:dd:ee:ff", psrc="0.0.0.0", pdst="192.168.1.1")
    multicast = Ether() / ARP(op=2, hwsrc="01:00:5e:00:00:01", psrc="192.168.1.1", pdst="192.168.1.20")
    assert extract_arp(probe) is None
    assert extract_arp(multicast) is None


def test_extract_arp_ignores_unknown_arp_opcode():
    packet = Ether() / ARP(op=99, hwsrc="aa:bb:cc:dd:ee:ff", psrc="192.168.1.1")
    assert extract_arp(packet) is None



def test_target_is_routed_through_gateway_on_selected_interface():
    with patch(
        "vesperguard.network.conf.route.route",
        return_value=("eth0", "192.168.1.20", "192.168.1.1"),
    ):
        assert target_routes_via_gateway("1.1.1.1", "192.168.1.1", "eth0") is True
        assert target_routes_via_gateway("1.1.1.1", "192.168.1.1", "wlan0") is False


def test_on_link_target_is_not_mistaken_for_gateway_routed():
    with patch(
        "vesperguard.network.conf.route.route",
        return_value=("eth0", "192.168.1.20", "0.0.0.0"),
    ):
        assert target_routes_via_gateway("192.168.1.50", "192.168.1.1", "eth0") is False

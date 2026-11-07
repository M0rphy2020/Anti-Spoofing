from unittest.mock import patch

from scapy.all import ARP, Ether

from vesperguard.network import discover_gateway, extract_arp, extract_arp_details, target_routes_via_gateway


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



def test_extract_arp_details_flags_gratuitous_and_mismatch():
    # Gratuitous yanıt: sender == target IP, Ethernet kaynağı ARP hwsrc ile aynı.
    gratuitous = Ether(src="aa:bb:cc:dd:ee:ff") / ARP(
        op=2, hwsrc="aa:bb:cc:dd:ee:ff", psrc="192.168.1.1",
        hwdst="ff:ff:ff:ff:ff:ff", pdst="192.168.1.1",
    )
    info = extract_arp_details(gratuitous)
    assert info is not None
    assert info.is_gratuitous is True
    assert info.op == 2
    assert info.ether_src_mismatch is False
    assert info.target_ip == "192.168.1.1"

    # Ethernet kaynağı ARP hwsrc ile çelişiyor (L2/L3 tutarsızlığı).
    mismatch = Ether(src="aa:bb:cc:dd:ee:00") / ARP(
        op=2, hwsrc="aa:bb:cc:dd:ee:ff", psrc="192.168.1.1", pdst="192.168.1.20",
    )
    info = extract_arp_details(mismatch)
    assert info is not None
    assert info.ether_src_mismatch is True
    assert info.is_gratuitous is False

    # Normal istek gratuitous değildir.
    request = Ether(src="aa:bb:cc:dd:ee:ff") / ARP(
        op=1, hwsrc="aa:bb:cc:dd:ee:ff", psrc="192.168.1.20", pdst="192.168.1.1",
    )
    info = extract_arp_details(request)
    assert info is not None
    assert info.is_gratuitous is False
    assert info.op == 1
    assert info.target_ip == "192.168.1.1"


def test_extract_arp_ignores_non_arp_and_malformed_packets():
    assert extract_arp_details(object()) is None
    assert extract_arp_details(None) is None
    bad = Ether() / ARP(op=2, hwsrc="aa:bb:cc:dd:ee:ff", psrc="not-an-ip")
    assert extract_arp_details(bad) is None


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

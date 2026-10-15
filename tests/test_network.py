from unittest.mock import patch

from vesperguard.network import discover_gateway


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

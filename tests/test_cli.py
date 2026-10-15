from vesperguard.cli import MonitorState


def test_arp_packet_and_mapping_counters_are_independent():
    state = MonitorState()
    state.observe_arp_packet()
    state.observe_arp_mapping()
    snapshot = state.snapshot()
    assert snapshot["arp_packets"] == 1
    assert snapshot["arp_mappings"] == 1

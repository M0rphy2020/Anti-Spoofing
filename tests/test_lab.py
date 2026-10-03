from vesperguard.lab import run_lab_suite


def test_lab_suite_is_safe_and_passes():
    report = run_lab_suite()
    assert report["network_traffic_generated"] is False
    assert report["arp_packets_sent"] is False
    assert report["passed"] is True
    assert report["passed_count"] == report["total_count"] == 4

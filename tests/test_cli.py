from vesperguard.cli import MonitorState, build_parser
from vesperguard.scenarios import SCENARIO_NAMES


def test_arp_packet_and_mapping_counters_are_independent():
    state = MonitorState()
    state.observe_arp_packet()
    state.observe_arp_mapping()
    snapshot = state.snapshot()
    assert snapshot["arp_packets"] == 1
    assert snapshot["arp_mappings"] == 1


def test_snapshot_includes_last_risk():
    state = MonitorState()
    state.update_arp("olay", 87)
    assert state.snapshot()["last_risk"] == "risk=87"


def test_parser_accepts_new_monitor_flags():
    parser = build_parser()
    args = parser.parse_args([
        "monitor", "--json", "--quiet", "--verbose",
        "--risk-threshold", "50", "--max-events", "1000",
    ])
    assert args.json is True
    assert args.quiet is True
    assert args.verbose is True
    assert args.risk_threshold == 50
    assert args.max_events == 1000


def test_parser_rejects_non_positive_latency_interval():
    import pytest

    with pytest.raises(SystemExit):
        build_parser().parse_args(["monitor", "--latency-interval", "-1"])
    with pytest.raises(SystemExit):
        build_parser().parse_args(["monitor", "--latency-interval", "abc"])


def test_parser_rejects_invalid_threshold_list():
    import pytest

    with pytest.raises(SystemExit):
        build_parser().parse_args(["benchmark", "--thresholds", "40,abc"])
    with pytest.raises(SystemExit):
        build_parser().parse_args(["benchmark", "--thresholds", "40,200"])


def test_parser_exposes_lab_and_benchmark_commands():
    parser = build_parser()
    args = parser.parse_args(["benchmark", "--thresholds", "40,50"])
    assert args.command == "benchmark"
    assert args.thresholds == (40, 50)
    args = parser.parse_args(["lab", "--json"])
    assert args.command == "lab"
    assert args.json is True


def test_version_flag_is_registered(capsys):
    import pytest

    with pytest.raises(SystemExit) as exc_info:
        build_parser().parse_args(["--version"])
    assert exc_info.value.code == 0
    assert "0.2.0" in capsys.readouterr().out


def test_scenario_count_is_stable_for_cli_docs():
    assert len(SCENARIO_NAMES) == 14

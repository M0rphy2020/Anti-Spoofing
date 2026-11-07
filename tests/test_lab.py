import socket
import subprocess
import sys
from pathlib import Path

import pytest

from vesperguard.lab import _receive_line, run_lab_suite
from vesperguard.scenarios import SCENARIO_NAMES


def test_lab_suite_is_safe_and_passes():
    report = run_lab_suite()
    assert report["network_traffic_generated"] is False
    assert report["arp_packets_sent"] is False
    assert report["passed"] is True
    assert report["passed_count"] == report["total_count"] == len(SCENARIO_NAMES)



def test_lab_server_rejects_oversized_requests():
    server, client = socket.socketpair()
    try:
        client.sendall(b"x" * 8193 + b"\n")
        with pytest.raises(ValueError, match="boyut"):
            _receive_line(server)
    finally:
        server.close()
        client.close()


def test_synthetic_pipeline_script_runs_successfully():
    script = Path(__file__).parent / "synthetic" / "test_detection_pipeline.py"
    result = subprocess.run(
        [sys.executable, str(script)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr

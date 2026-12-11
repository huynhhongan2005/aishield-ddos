"""Unit and integration tests for Track B PR 1 telemetry & target service."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from aishield.telemetry.collector import read_proc_net_dev
from aishield.telemetry.schemas import (
    AppTelemetry,
    ClientProbeReport,
    NetworkTelemetry,
    SourceStat,
    TelemetrySnapshot,
)


def test_telemetry_snapshot_serialization() -> None:
    probe = ClientProbeReport(
        client_ip="10.200.0.20",
        status_code=200,
        latency_ms=4.5,
        healthy=True,
    )
    snapshot = TelemetrySnapshot(
        network=NetworkTelemetry(
            http_rps=12.0,
            udp_pps=0.0,
            bytes_per_sec=2048.0,
            rx_packets_per_sec=12.0,
            src_ip_entropy_norm=0.25,
            top_ip_share=0.75,
            burst_ratio=1.5,
            top_sources=[SourceStat(ip="10.200.0.20", packets=9, share=0.75)],
        ),
        app=AppTelemetry(
            active_connections=1,
            status_counts={"200": 12},
            avg_latency_ms=4.5,
        ),
        client_probe=probe,
    )
    payload = snapshot.model_dump(mode="json")
    assert isinstance(payload["timestamp"], str)
    assert payload["network"]["http_rps"] == 12.0
    assert payload["network"]["top_sources"][0]["ip"] == "10.200.0.20"
    assert payload["app"]["status_counts"] == {"200": 12}
    assert payload["client_probe"]["healthy"] is True

    empty_payload = TelemetrySnapshot().model_dump(mode="json")
    assert empty_payload["client_probe"] is None


def test_telemetry_schema_bounds_validation() -> None:
    with pytest.raises(ValidationError):
        SourceStat(ip="10.200.0.50", packets=1, share=1.5)

    with pytest.raises(ValidationError):
        NetworkTelemetry(src_ip_entropy_norm=1.2)


def test_read_proc_net_dev_parses_non_loopback_and_specific_interface(
    tmp_path: Path,
) -> None:
    sample = (
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets\n"
        "    lo: 10000      100    0    0    0     0          0         0  10000      100\n"
        "  eth0: 5000        50    0    0    0     0          0         0   1200       10\n"
        "veth-vic: 2500      25    0    0    0     0          0         0    800        8\n"
    )
    proc_file = tmp_path / "net_dev"
    proc_file.write_text(sample, encoding="utf-8")

    assert read_proc_net_dev(proc_file) == (7500, 75)
    assert read_proc_net_dev(proc_file, interface="veth-vic") == (2500, 25)
    assert read_proc_net_dev(proc_file, interface="missing0") is None


def test_read_proc_net_dev_returns_none_when_missing(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist"
    assert read_proc_net_dev(missing) is None

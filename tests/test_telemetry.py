"""Unit and integration tests for Track B PR 1 telemetry & target service."""

from __future__ import annotations

import asyncio
import socket
import subprocess
import sys
import threading
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from aishield.telemetry.collector import TelemetryCollector, read_proc_net_dev
from aishield.telemetry.schemas import (
    AppTelemetry,
    ClientProbeReport,
    NetworkTelemetry,
    SourceStat,
    TelemetrySnapshot,
)
from aishield.telemetry.target_server import create_target_app, start_udp_server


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


class FakeClock:
    """Deterministic monotonic clock for sliding-window unit tests."""

    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


def test_collector_empty_snapshot_is_zero_safe(tmp_path: Path) -> None:
    clock = FakeClock()
    collector = TelemetryCollector(
        proc_net_dev_path=tmp_path / "missing",
        clock=clock,
    )
    snap = collector.snapshot()
    assert snap.network.http_rps == 0.0
    assert snap.network.udp_pps == 0.0
    assert snap.network.bytes_per_sec == 0.0
    assert snap.network.rx_packets_per_sec == 0.0
    assert snap.network.src_ip_entropy_norm == 0.0
    assert snap.network.top_ip_share == 0.0
    assert snap.network.burst_ratio == 0.0
    assert snap.network.top_sources == []
    assert snap.app.active_connections == 0
    assert snap.app.status_counts == {}
    assert snap.app.avg_latency_ms == 0.0
    assert snap.client_probe is None


def test_collector_single_ip_http_flood_metrics(tmp_path: Path) -> None:
    clock = FakeClock()
    collector = TelemetryCollector(
        proc_net_dev_path=tmp_path / "missing",
        clock=clock,
    )
    for i in range(20):
        collector.record_http(
            src_ip="10.200.0.50",
            byte_count=200,
            status_code=200,
            latency_ms=2.0 if i % 2 == 0 else 4.0,
        )

    snap = collector.snapshot()
    assert snap.network.http_rps == pytest.approx(20.0)
    assert snap.network.udp_pps == 0.0
    assert snap.network.bytes_per_sec == pytest.approx(4000.0)
    assert snap.network.rx_packets_per_sec == pytest.approx(20.0)
    assert snap.network.top_ip_share == pytest.approx(1.0)
    assert snap.network.src_ip_entropy_norm == pytest.approx(0.0)
    assert snap.app.status_counts == {"200": 20}
    assert snap.app.avg_latency_ms == pytest.approx(3.0)
    assert len(snap.network.top_sources) == 1
    assert snap.network.top_sources[0].ip == "10.200.0.50"


def test_collector_distributed_equal_ips_entropy_and_share(tmp_path: Path) -> None:
    clock = FakeClock()
    collector = TelemetryCollector(
        proc_net_dev_path=tmp_path / "missing",
        clock=clock,
    )
    for idx in range(5):
        ip = f"10.200.0.{50 + idx}"
        for _ in range(4):
            collector.record_udp(src_ip=ip, byte_count=512)

    snap = collector.snapshot()
    assert snap.network.udp_pps == pytest.approx(20.0)
    assert snap.network.src_ip_entropy_norm == pytest.approx(1.0)
    assert snap.network.top_ip_share == pytest.approx(0.2)
    assert len(snap.network.top_sources) == 5


def test_collector_burst_ratio_distinguishes_spike_vs_uniform(tmp_path: Path) -> None:
    spike_clock = FakeClock(start=100.0)
    spike = TelemetryCollector(
        window_seconds=1.0,
        sub_window_ms=100,
        proc_net_dev_path=tmp_path / "missing",
        clock=spike_clock,
    )
    for _ in range(10):
        spike.record_http(src_ip="10.200.0.50", byte_count=100, status_code=200, latency_ms=1.0)
    spike_clock.advance(0.5)
    assert spike.snapshot().network.burst_ratio == pytest.approx(10.0)

    uniform_clock = FakeClock(start=200.0)
    uniform = TelemetryCollector(
        window_seconds=1.0,
        sub_window_ms=100,
        proc_net_dev_path=tmp_path / "missing",
        clock=uniform_clock,
    )
    for bucket in range(10):
        uniform_clock.now = 200.0 + (bucket * 0.1) + 0.01
        uniform.record_http(
            src_ip="10.200.0.50",
            byte_count=100,
            status_code=200,
            latency_ms=1.0,
        )
    uniform_clock.now = 200.99
    assert uniform.snapshot().network.burst_ratio == pytest.approx(1.0)


def test_collector_sliding_window_evicts_expired_events(tmp_path: Path) -> None:
    clock = FakeClock(start=10.0)
    collector = TelemetryCollector(
        window_seconds=1.0,
        proc_net_dev_path=tmp_path / "missing",
        clock=clock,
    )
    collector.record_http(src_ip="10.200.0.50", byte_count=128, status_code=200, latency_ms=1.5)
    assert collector.snapshot().network.http_rps == pytest.approx(1.0)

    clock.advance(1.05)
    snap = collector.snapshot()
    assert snap.network.http_rps == 0.0
    assert snap.network.top_sources == []


def test_collector_client_probe_and_thread_safety(tmp_path: Path) -> None:
    collector = TelemetryCollector(proc_net_dev_path=tmp_path / "missing")
    probe = ClientProbeReport(
        client_ip="10.200.0.20",
        status_code=200,
        latency_ms=3.2,
        healthy=True,
    )
    collector.record_client_probe(probe)

    errors: list[Exception] = []

    def worker(idx: int) -> None:
        try:
            for _ in range(25):
                collector.increment_connections()
                collector.record_http(
                    src_ip=f"10.200.0.{50 + idx}",
                    byte_count=100,
                    status_code=200,
                    latency_ms=2.0,
                )
                collector.record_udp(src_ip=f"10.200.0.{50 + idx}", byte_count=64)
                collector.decrement_connections()
                collector.snapshot()
        except Exception as exc:  # pragma: no cover - surfaced via assertion
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    snap = collector.snapshot()
    assert snap.client_probe is not None
    assert snap.client_probe.client_ip == "10.200.0.20"
    assert snap.app.active_connections == 0


def _write_proc_net_dev(path: Path, rx_bytes: int, rx_packets: int) -> None:
    content = (
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets\n"
        f"veth-vic: {rx_bytes} {rx_packets} 0 0 0 0 0 0 0 0\n"
    )
    path.write_text(content, encoding="utf-8")


def test_collector_nic_rate_sampling_and_edge_cases(tmp_path: Path) -> None:
    proc_file = tmp_path / "net_dev"
    _write_proc_net_dev(proc_file, rx_bytes=1000, rx_packets=10)
    clock = FakeClock(start=50.0)
    collector = TelemetryCollector(
        proc_net_dev_path=proc_file,
        interface="veth-vic",
        clock=clock,
    )
    collector.record_http(src_ip="10.200.0.20", byte_count=200, status_code=200, latency_ms=1.0)

    # First snapshot establishes NIC baseline and falls back to event-based rates.
    first = collector.snapshot()
    assert first.network.bytes_per_sec == pytest.approx(200.0)
    assert first.network.rx_packets_per_sec == pytest.approx(1.0)

    # Second snapshot after dt=2.0s uses NIC delta instead of event totals.
    clock.advance(2.0)
    _write_proc_net_dev(proc_file, rx_bytes=5000, rx_packets=50)
    second = collector.snapshot()
    assert second.network.bytes_per_sec == pytest.approx(2000.0)
    assert second.network.rx_packets_per_sec == pytest.approx(20.0)

    # Zero elapsed time (dt <= 0) falls back to event-based rates cleanly.
    same_ts = collector.snapshot()
    assert same_ts.network.bytes_per_sec == 0.0
    assert same_ts.network.rx_packets_per_sec == 0.0

    # Counter wrap/reset falls back without negative rates.
    clock.advance(1.0)
    _write_proc_net_dev(proc_file, rx_bytes=100, rx_packets=1)
    collector.record_udp(src_ip="10.200.0.50", byte_count=64)
    wrapped = collector.snapshot()
    assert wrapped.network.bytes_per_sec == pytest.approx(64.0)
    assert wrapped.network.rx_packets_per_sec == pytest.approx(1.0)


def test_collector_validation_clamping_and_top_sources_limit(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="window_seconds"):
        TelemetryCollector(window_seconds=0.0)
    with pytest.raises(ValueError, match="sub_window_ms"):
        TelemetryCollector(sub_window_ms=0)
    with pytest.raises(ValueError, match="top_sources_limit"):
        TelemetryCollector(top_sources_limit=0)

    clock = FakeClock(start=10.0)
    collector = TelemetryCollector(
        top_sources_limit=2,
        proc_net_dev_path=None,
        clock=clock,
    )
    collector.decrement_connections()
    assert collector.snapshot().app.active_connections == 0

    # Deterministic tie-breaking: 10.200.0.51 and 10.200.0.52 tie with 2 packets each.
    for ip in ("10.200.0.52", "10.200.0.52", "10.200.0.51", "10.200.0.51", "10.200.0.53"):
        collector.record_udp(src_ip=ip, byte_count=100)

    snap = collector.snapshot()
    assert [s.ip for s in snap.network.top_sources] == ["10.200.0.51", "10.200.0.52"]
    assert [s.packets for s in snap.network.top_sources] == [2, 2]


async def test_target_http_routes_and_internal_exclusion(tmp_path: Path) -> None:
    collector = TelemetryCollector(proc_net_dev_path=tmp_path / "missing")
    app = create_target_app(collector)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r1 = await client.get("/api/data")
        r2 = await client.get("/api/data")
        r3 = await client.get("/health")
        assert r1.status_code == 200
        assert r2.status_code == 200
        assert r3.status_code == 200

        probe_payload = {
            "client_ip": "10.200.0.20",
            "status_code": 200,
            "latency_ms": 2.4,
            "healthy": True,
        }
        probe_resp = await client.post("/internal/client-probe", json=probe_payload)
        assert probe_resp.status_code == 200

        for _ in range(3):
            snap_resp = await client.get("/internal/telemetry")
            assert snap_resp.status_code == 200

    snap_data = snap_resp.json()
    assert snap_data["network"]["http_rps"] == pytest.approx(3.0)
    assert snap_data["app"]["status_counts"] == {"200": 3}
    assert snap_data["app"]["active_connections"] == 0
    assert snap_data["client_probe"]["client_ip"] == "10.200.0.20"


async def test_target_udp_server_records_datagrams(tmp_path: Path) -> None:
    collector = TelemetryCollector(proc_net_dev_path=tmp_path / "missing")
    transport, _protocol = await start_udp_server("127.0.0.1", 0, collector)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        bound_host, bound_port = transport.get_extra_info("sockname")
        for _ in range(5):
            sock.sendto(b"aishield-udp-payload", (bound_host, bound_port))
        await asyncio.sleep(0.05)

        snap = collector.snapshot()
        assert snap.network.udp_pps >= 5.0
        assert snap.network.bytes_per_sec >= 100.0
    finally:
        sock.close()
        transport.close()


def test_target_server_module_runs_without_runpy_warning() -> None:
    from aishield.telemetry import create_target_app as exported_create_app

    assert exported_create_app is create_target_app

    result = subprocess.run(
        [
            sys.executable,
            "-W",
            "error::RuntimeWarning",
            "-m",
            "aishield.telemetry.target_server",
            "--help",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert "RuntimeWarning" not in result.stderr

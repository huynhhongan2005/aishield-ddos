"""Unit and async integration tests for Track B PR 2 traffic and attack scripts."""

from __future__ import annotations

import asyncio
import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import httpx
import pytest

from aishield.telemetry.collector import TelemetryCollector
from aishield.telemetry.target_server import create_target_app, start_udp_server

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"


def _load_script_module(filename: str) -> ModuleType:
    path = SCRIPTS_DIR / filename
    if not path.exists():
        raise FileNotFoundError(f"Script not found: {path}")
    module_name = f"aishield_test_{path.stem}"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(module_name, None)
        raise
    return module


async def test_legit_client_probe_records_healthy_200_and_posts_to_target(
    tmp_path: Path,
) -> None:
    mod = _load_script_module("run_legit_client.py")
    collector = TelemetryCollector(proc_net_dev_path=tmp_path / "missing")
    app = create_target_app(collector)
    transport = httpx.ASGITransport(app=app)

    reports = await mod.run_legit_client(
        target_base_url="http://testserver",
        client_ip="10.200.0.20",
        interval_seconds=0.0,
        count=3,
        bind_source=False,
        transport=transport,
    )

    assert len(reports) == 3
    assert all(r.status_code == 200 and r.healthy for r in reports)
    snap = collector.snapshot()
    assert snap.client_probe is not None
    assert snap.client_probe.client_ip == "10.200.0.20"
    assert snap.client_probe.status_code == 200
    assert snap.client_probe.healthy is True
    # /internal/client-probe must remain excluded from user RPS counters.
    assert snap.network.http_rps == pytest.approx(3.0)


async def test_legit_client_probe_handles_network_error_gracefully() -> None:
    mod = _load_script_module("run_legit_client.py")

    def failing_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("simulated timeout", request=request)

    transport = httpx.MockTransport(failing_handler)
    async with httpx.AsyncClient(
        transport=transport,
        timeout=httpx.Timeout(1.0),
    ) as client:
        report = await mod.probe_once(
            client=client,
            target_base_url="http://127.0.0.1:18080",
            client_ip="10.200.0.20",
        )

    assert report.client_ip == "10.200.0.20"
    assert report.status_code == 0
    assert report.healthy is False
    assert report.latency_ms >= 0.0


def test_legit_client_cli_parser_defaults() -> None:
    mod = _load_script_module("run_legit_client.py")
    args = mod.build_parser().parse_args([])
    assert args.target_url == "http://10.200.0.10:8080"
    assert args.client_ip == "10.200.0.20"
    assert args.bind_source is True


def test_resolve_source_ips_single_vs_distributed_and_override() -> None:
    mod = _load_script_module("launch_attack.py")
    pool = [
        "10.200.0.50",
        "10.200.0.51",
        "10.200.0.52",
        "10.200.0.53",
        "10.200.0.54",
    ]
    assert mod.resolve_source_ips("http-flood", pool) == ["10.200.0.50"]
    assert mod.resolve_source_ips("udp-flood", pool) == ["10.200.0.50"]
    assert mod.resolve_source_ips("distributed-http", pool) == pool
    assert mod.resolve_source_ips("distributed-udp", pool) == pool
    assert mod.resolve_source_ips("distributed-http", pool, "127.0.0.1, 127.0.0.2") == [
        "127.0.0.1",
        "127.0.0.2",
    ]

    with pytest.raises(ValueError, match="source IP"):
        mod.resolve_source_ips("http-flood", [], None)
    with pytest.raises(ValueError, match="source IP"):
        mod.resolve_source_ips("http-flood", pool, "")
    with pytest.raises(ValueError, match="source IP"):
        mod.resolve_source_ips("http-flood", pool, " , ")


class _CountingTransport(httpx.AsyncBaseTransport):
    """Wraps an AsyncBaseTransport and counts requests per source IP."""

    def __init__(
        self,
        inner: httpx.AsyncBaseTransport,
        source_ip: str,
        counts: dict[str, int],
    ) -> None:
        self._inner = inner
        self._source_ip = source_ip
        self._counts = counts
        self.closed = False

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self._counts[self._source_ip] = self._counts.get(self._source_ip, 0) + 1
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        self.closed = True
        await self._inner.aclose()


async def test_http_flood_hits_target_and_distributes_across_sources(
    tmp_path: Path,
) -> None:
    mod = _load_script_module("launch_attack.py")
    collector = TelemetryCollector(
        proc_net_dev_path=tmp_path / "missing",
        clock=lambda: 100.0,
    )
    app = create_target_app(collector)
    per_source_counts: dict[str, int] = {}

    def make_transport(source_ip: str) -> httpx.AsyncBaseTransport:
        return _CountingTransport(httpx.ASGITransport(app=app), source_ip, per_source_counts)

    sources = [f"10.200.0.{50 + idx}" for idx in range(5)]
    summary = await mod.run_http_flood(
        target_base_url="http://testserver",
        source_ips=sources,
        duration_seconds=5.0,
        concurrency=5,
        timeout_seconds=1.0,
        max_requests=25,
        bind_source=False,
        transport_factory=make_transport,
    )

    assert summary.requests_sent == 25
    assert summary.succeeded == 25
    assert summary.failed == 0
    assert per_source_counts == dict.fromkeys(sources, 5)
    assert collector.snapshot().network.http_rps == pytest.approx(25.0)


async def test_http_flood_counts_dropped_requests_as_failed() -> None:
    mod = _load_script_module("launch_attack.py")

    def failing_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("dropped by firewall", request=request)

    summary = await mod.run_http_flood(
        target_base_url="http://127.0.0.1:18080",
        source_ips=["10.200.0.50"],
        duration_seconds=5.0,
        concurrency=2,
        timeout_seconds=0.5,
        max_requests=6,
        bind_source=False,
        transport_factory=lambda _ip: httpx.MockTransport(failing_handler),
    )

    assert summary.requests_sent == 6
    assert summary.succeeded == 0
    assert summary.failed == 6


async def test_http_flood_validation_and_partial_setup_cleanup() -> None:
    mod = _load_script_module("launch_attack.py")

    with pytest.raises(ValueError, match="source_ips"):
        await mod.run_http_flood("http://testserver", [])
    with pytest.raises(ValueError, match="duration_seconds"):
        await mod.run_http_flood("http://testserver", ["127.0.0.1"], duration_seconds=0.0)
    with pytest.raises(ValueError, match="concurrency"):
        await mod.run_http_flood("http://testserver", ["127.0.0.1"], concurrency=0)
    with pytest.raises(ValueError, match="timeout_seconds"):
        await mod.run_http_flood("http://testserver", ["127.0.0.1"], timeout_seconds=0.0)
    with pytest.raises(ValueError, match="max_requests"):
        await mod.run_http_flood("http://testserver", ["127.0.0.1"], max_requests=0)

    created: list[_CountingTransport] = []

    def failing_factory(source_ip: str) -> httpx.AsyncBaseTransport:
        if source_ip == "10.200.0.51":
            raise RuntimeError("transport setup failed")
        t = _CountingTransport(
            httpx.MockTransport(lambda req: httpx.Response(200, request=req)),
            source_ip,
            {},
        )
        created.append(t)
        return t

    with pytest.raises(RuntimeError, match="transport setup failed"):
        await mod.run_http_flood(
            target_base_url="http://testserver",
            source_ips=["10.200.0.50", "10.200.0.51"],
            bind_source=False,
            transport_factory=failing_factory,
        )

    assert len(created) == 1
    assert created[0].closed is True


async def test_udp_flood_records_datagrams_on_target_server(tmp_path: Path) -> None:
    mod = _load_script_module("launch_attack.py")
    collector = TelemetryCollector(proc_net_dev_path=tmp_path / "missing")
    transport, _protocol = await start_udp_server("127.0.0.1", 0, collector)
    try:
        bound_host, bound_port = transport.get_extra_info("sockname")
        summary = await asyncio.to_thread(
            mod.run_udp_flood,
            target_host=bound_host,
            target_port=bound_port,
            source_ips=["127.0.0.1"],
            duration_seconds=2.0,
            pps=0.0,
            payload_size=64,
            max_packets=15,
            bind_source=True,
        )

        deadline = asyncio.get_running_loop().time() + 1.0
        snap = collector.snapshot()
        while snap.network.udp_pps < 15.0 and asyncio.get_running_loop().time() < deadline:
            await asyncio.sleep(0.02)
            snap = collector.snapshot()

        assert summary.mode == "udp-flood"
        assert summary.requests_sent == 15
        assert summary.succeeded == 15
        assert summary.failed == 0
        assert snap.network.udp_pps >= 15.0
        assert snap.network.bytes_per_sec >= 960.0
    finally:
        transport.close()


def test_udp_flood_validation_guards() -> None:
    mod = _load_script_module("launch_attack.py")
    with pytest.raises(ValueError, match="source_ips"):
        mod.run_udp_flood("127.0.0.1", 9090, [])
    with pytest.raises(ValueError, match="duration_seconds"):
        mod.run_udp_flood("127.0.0.1", 9090, ["127.0.0.1"], duration_seconds=0.0)
    with pytest.raises(ValueError, match="pps"):
        mod.run_udp_flood("127.0.0.1", 9090, ["127.0.0.1"], pps=-1.0)
    with pytest.raises(ValueError, match="payload_size"):
        mod.run_udp_flood("127.0.0.1", 9090, ["127.0.0.1"], payload_size=0)
    with pytest.raises(ValueError, match="max_packets"):
        mod.run_udp_flood("127.0.0.1", 9090, ["127.0.0.1"], max_packets=0)


def test_launch_attack_cli_parser_and_help() -> None:
    mod = _load_script_module("launch_attack.py")
    for mode in ("http-flood", "distributed-http", "udp-flood", "distributed-udp"):
        args = mod.build_parser().parse_args(["--mode", mode, "--no-bind-source"])
        assert args.mode == mode
        assert args.bind_source is False

    for script_name in ("run_legit_client.py", "launch_attack.py"):
        result = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / script_name), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0

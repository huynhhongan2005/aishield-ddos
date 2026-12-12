"""Unit and async integration tests for Track B PR 2 traffic and attack scripts."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import httpx
import pytest

from aishield.telemetry.collector import TelemetryCollector
from aishield.telemetry.target_server import create_target_app

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"


def _load_script_module(filename: str) -> ModuleType:
    path = SCRIPTS_DIR / filename
    if not path.exists():
        raise FileNotFoundError(f"Script not found: {path}")
    module_name = f"aishield_test_{path.stem}"
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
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

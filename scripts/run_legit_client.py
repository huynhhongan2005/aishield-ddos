"""Legitimate client probe running in ns-client (10.200.0.20).

Continuously polls GET /api/data on the cloud target service, measures HTTP
status code and round-trip latency (ms), and posts ClientProbeReport payloads
to POST /internal/client-probe.
"""

from __future__ import annotations

import argparse
import asyncio
import time

import httpx

from aishield.config import load_settings
from aishield.logging_config import get_logger
from aishield.telemetry.schemas import ClientProbeReport

logger = get_logger("aishield.scripts.run_legit_client")


async def probe_once(
    client: httpx.AsyncClient,
    target_base_url: str,
    client_ip: str,
) -> ClientProbeReport:
    """Execute one GET /api/data probe and report the result internally."""
    base = target_base_url.rstrip("/")
    start = time.perf_counter()
    status_code = 0
    healthy = False

    try:
        response = await client.get(f"{base}/api/data")
        status_code = response.status_code
        healthy = 200 <= status_code < 400
    except httpx.HTTPError as exc:
        logger.warning("Probe request to %s/api/data failed: %s", base, exc)

    latency_ms = (time.perf_counter() - start) * 1000.0
    report = ClientProbeReport(
        client_ip=client_ip,
        status_code=status_code,
        latency_ms=latency_ms,
        healthy=healthy,
    )

    try:
        await client.post(
            f"{base}/internal/client-probe",
            json=report.model_dump(mode="json"),
        )
    except httpx.HTTPError as exc:
        logger.warning("Failed to post client probe telemetry: %s", exc)

    return report


async def run_legit_client(
    target_base_url: str,
    client_ip: str,
    interval_seconds: float = 0.5,
    count: int | None = None,
    timeout_seconds: float = 2.0,
    bind_source: bool = True,
    transport: httpx.AsyncBaseTransport | None = None,
) -> list[ClientProbeReport]:
    """Continuously probe the target service and collect probe reports."""
    if interval_seconds < 0:
        raise ValueError("interval_seconds must be non-negative")
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")
    if count is not None and count <= 0:
        raise ValueError("count must be positive when specified")

    active_transport = transport
    if active_transport is None and bind_source:
        active_transport = httpx.AsyncHTTPTransport(local_address=client_ip)

    timeout = httpx.Timeout(timeout_seconds)
    client = (
        httpx.AsyncClient(timeout=timeout, transport=active_transport)
        if active_transport is not None
        else httpx.AsyncClient(timeout=timeout)
    )

    reports: list[ClientProbeReport] = []
    async with client:
        iteration = 0
        while count is None or iteration < count:
            report = await probe_once(
                client=client,
                target_base_url=target_base_url,
                client_ip=client_ip,
            )
            reports.append(report)
            logger.info(
                "Probe %d client=%s status=%d latency=%.2fms healthy=%s",
                iteration + 1,
                report.client_ip,
                report.status_code,
                report.latency_ms,
                report.healthy,
            )
            iteration += 1
            if (count is None or iteration < count) and interval_seconds > 0:
                await asyncio.sleep(interval_seconds)

    return reports


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser using config/settings.yaml defaults."""
    settings = load_settings()
    default_url = (
        f"http://{settings.lab_network.victim_ip}:{settings.lab_network.victim_http_port}"
    )
    parser = argparse.ArgumentParser(
        description="Run AIShield legitimate client health probe",
    )
    parser.add_argument("--target-url", default=default_url)
    parser.add_argument("--client-ip", default=settings.lab_network.client_ip)
    parser.add_argument("--interval", type=float, default=0.5)
    parser.add_argument("--count", type=int, default=None)
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument(
        "--no-bind-source",
        dest="bind_source",
        action="store_false",
        help="Do not bind local source IP (useful on Windows localhost)",
    )
    parser.set_defaults(bind_source=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for the legitimate client health probe."""
    args = build_parser().parse_args(argv)
    try:
        asyncio.run(
            run_legit_client(
                target_base_url=args.target_url,
                client_ip=args.client_ip,
                interval_seconds=args.interval,
                count=args.count,
                timeout_seconds=args.timeout,
                bind_source=args.bind_source,
            )
        )
    except KeyboardInterrupt:
        logger.info("Legitimate client probe stopped by operator")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

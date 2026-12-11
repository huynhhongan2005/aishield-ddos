"""Async HTTP (:8080) and UDP (:9090) cloud target service inside ns-victim."""

from __future__ import annotations

import argparse
import asyncio
import time
from typing import Any

import uvicorn
from fastapi import FastAPI, Request, Response

from aishield.config import load_settings
from aishield.logging_config import get_logger
from aishield.telemetry.collector import TelemetryCollector
from aishield.telemetry.schemas import ClientProbeReport, TelemetrySnapshot

logger = get_logger("aishield.telemetry.target_server")


class TargetUDPProtocol(asyncio.DatagramProtocol):
    """Async UDP receiver that records incoming packet counts and byte sizes."""

    def __init__(self, collector: TelemetryCollector) -> None:
        self.collector = collector

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        src_ip = addr[0] if addr else "unknown"
        self.collector.record_udp(src_ip=src_ip, byte_count=len(data))


def create_target_app(collector: TelemetryCollector | None = None) -> FastAPI:
    """Create the FastAPI target app exposing public and internal telemetry routes."""
    active_collector = collector or TelemetryCollector()
    app = FastAPI(title="AIShield Cloud Target Service", version="0.1.0")
    app.state.collector = active_collector

    @app.middleware("http")
    async def track_public_traffic(request: Request, call_next: Any) -> Response:
        if request.url.path.startswith("/internal/"):
            return await call_next(request)

        start = time.perf_counter()
        active_collector.increment_connections()
        status_code = 500
        response_bytes = 0
        try:
            response = await call_next(request)
            status_code = response.status_code
            content_length = response.headers.get("content-length")
            if content_length and content_length.isdigit():
                response_bytes = int(content_length)
            return response
        finally:
            active_collector.decrement_connections()
            latency_ms = (time.perf_counter() - start) * 1000.0
            req_len_hdr = request.headers.get("content-length")
            req_bytes = int(req_len_hdr) if (req_len_hdr and req_len_hdr.isdigit()) else 0
            total_bytes = max(len(request.url.path) + req_bytes + response_bytes, 1)
            src_ip = request.client.host if request.client else "unknown"
            active_collector.record_http(
                src_ip=src_ip,
                byte_count=total_bytes,
                status_code=status_code,
                latency_ms=latency_ms,
            )

    @app.get("/api/data")
    async def get_data() -> dict[str, Any]:
        return {
            "service": "aishield-cloud-target",
            "status": "ok",
            "items": [1, 2, 3, 4],
        }

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "healthy"}

    @app.get("/internal/telemetry", response_model=TelemetrySnapshot)
    async def get_internal_telemetry() -> TelemetrySnapshot:
        return active_collector.snapshot()

    @app.post("/internal/client-probe")
    async def post_client_probe(report: ClientProbeReport) -> dict[str, str]:
        active_collector.record_client_probe(report)
        return {"status": "recorded"}

    return app


async def start_udp_server(
    host: str,
    port: int,
    collector: TelemetryCollector,
) -> tuple[asyncio.DatagramTransport, TargetUDPProtocol]:
    """Bind the async UDP listener on the configured host and port."""
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        lambda: TargetUDPProtocol(collector),
        local_addr=(host, port),
    )
    return transport, protocol


async def run_target_server(
    host: str,
    http_port: int,
    udp_port: int,
    collector: TelemetryCollector | None = None,
) -> None:
    """Run the HTTP FastAPI server and UDP datagram listener concurrently."""
    active_collector = collector or TelemetryCollector()
    app = create_target_app(active_collector)
    udp_transport, _ = await start_udp_server(host, udp_port, active_collector)
    config = uvicorn.Config(app=app, host=host, port=http_port, log_level="warning")
    server = uvicorn.Server(config)
    logger.info(
        "Target service listening on HTTP %s:%d and UDP %s:%d",
        host,
        http_port,
        host,
        udp_port,
    )
    try:
        await server.serve()
    finally:
        udp_transport.close()


def main() -> None:
    """CLI entrypoint for launching the cloud target service."""
    settings = load_settings()
    parser = argparse.ArgumentParser(description="Run AIShield Cloud Target Service")
    parser.add_argument("--host", default=settings.lab_network.victim_ip)
    parser.add_argument("--http-port", type=int, default=settings.lab_network.victim_http_port)
    parser.add_argument("--udp-port", type=int, default=settings.lab_network.victim_udp_port)
    parser.add_argument("--interface", default=None)
    args = parser.parse_args()

    collector = TelemetryCollector(
        window_seconds=settings.telemetry.window_seconds,
        sub_window_ms=settings.telemetry.sub_window_ms,
        top_sources_limit=settings.telemetry.top_sources_limit,
        interface=args.interface,
    )
    asyncio.run(run_target_server(args.host, args.http_port, args.udp_port, collector))


if __name__ == "__main__":
    main()

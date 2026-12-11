"""Pydantic v2 wire schemas for split network and application telemetry."""

from __future__ import annotations

from datetime import UTC, datetime

from pydantic import BaseModel, Field


class SourceStat(BaseModel):
    """Per-source-IP packet summary inside the current sliding window."""

    ip: str
    packets: int = Field(ge=0)
    share: float = Field(ge=0.0, le=1.0)


class NetworkTelemetry(BaseModel):
    """Network-layer and sliding-window traffic metrics."""

    http_rps: float = Field(default=0.0, ge=0.0)
    udp_pps: float = Field(default=0.0, ge=0.0)
    bytes_per_sec: float = Field(default=0.0, ge=0.0)
    rx_packets_per_sec: float = Field(default=0.0, ge=0.0)
    src_ip_entropy_norm: float = Field(default=0.0, ge=0.0, le=1.0)
    top_ip_share: float = Field(default=0.0, ge=0.0, le=1.0)
    burst_ratio: float = Field(default=0.0, ge=0.0)
    top_sources: list[SourceStat] = Field(default_factory=list)


class AppTelemetry(BaseModel):
    """Application-layer HTTP health and connection metrics."""

    active_connections: int = Field(default=0, ge=0)
    status_counts: dict[str, int] = Field(default_factory=dict)
    avg_latency_ms: float = Field(default=0.0, ge=0.0)


class ClientProbeReport(BaseModel):
    """Latest health measurement posted by the legitimate probe client."""

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    client_ip: str
    status_code: int = Field(ge=0, le=599)
    latency_ms: float = Field(ge=0.0)
    healthy: bool


class TelemetrySnapshot(BaseModel):
    """Combined telemetry snapshot returned by GET /internal/telemetry."""

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    network: NetworkTelemetry = Field(default_factory=NetworkTelemetry)
    app: AppTelemetry = Field(default_factory=AppTelemetry)
    client_probe: ClientProbeReport | None = None

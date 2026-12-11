"""Split network and application telemetry package."""

from __future__ import annotations

from aishield.telemetry.collector import TelemetryCollector, read_proc_net_dev
from aishield.telemetry.schemas import (
    AppTelemetry,
    ClientProbeReport,
    NetworkTelemetry,
    SourceStat,
    TelemetrySnapshot,
)

__all__ = [
    "AppTelemetry",
    "ClientProbeReport",
    "NetworkTelemetry",
    "SourceStat",
    "TelemetryCollector",
    "TelemetrySnapshot",
    "read_proc_net_dev",
]

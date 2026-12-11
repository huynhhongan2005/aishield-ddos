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
from aishield.telemetry.target_server import (
    TargetUDPProtocol,
    create_target_app,
    run_target_server,
    start_udp_server,
)

__all__ = [
    "AppTelemetry",
    "ClientProbeReport",
    "NetworkTelemetry",
    "SourceStat",
    "TargetUDPProtocol",
    "TelemetryCollector",
    "TelemetrySnapshot",
    "create_target_app",
    "read_proc_net_dev",
    "run_target_server",
    "start_udp_server",
]

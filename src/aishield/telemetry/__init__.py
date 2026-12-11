"""Split network and application telemetry package."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

from aishield.telemetry.collector import TelemetryCollector, read_proc_net_dev
from aishield.telemetry.schemas import (
    AppTelemetry,
    ClientProbeReport,
    NetworkTelemetry,
    SourceStat,
    TelemetrySnapshot,
)

if TYPE_CHECKING:
    from aishield.telemetry.target_server import (
        TargetUDPProtocol,
        create_target_app,
        run_target_server,
        start_udp_server,
    )

_TARGET_SERVER_EXPORTS = frozenset(
    {
        "TargetUDPProtocol",
        "create_target_app",
        "run_target_server",
        "start_udp_server",
    }
)


def __getattr__(name: str) -> Any:
    if name in _TARGET_SERVER_EXPORTS:
        module = importlib.import_module("aishield.telemetry.target_server")
        return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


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

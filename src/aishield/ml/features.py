"""6-feature ML vector extractor for 1-second TelemetrySnapshot windows."""

from __future__ import annotations

import math

import numpy as np
from numpy.typing import NDArray

from aishield.telemetry.schemas import TelemetrySnapshot

FEATURE_NAMES: tuple[str, ...] = (
    "http_rps",
    "udp_pps",
    "bytes_per_sec",
    "src_ip_entropy_norm",
    "top_ip_share",
    "burst_ratio",
)


def extract_feature_dict(snapshot: TelemetrySnapshot) -> dict[str, float]:
    """Extract the 6 finite ordered ML features from a TelemetrySnapshot."""
    net = snapshot.network
    raw = {
        "http_rps": float(net.http_rps),
        "udp_pps": float(net.udp_pps),
        "bytes_per_sec": float(net.bytes_per_sec),
        "src_ip_entropy_norm": float(net.src_ip_entropy_norm),
        "top_ip_share": float(net.top_ip_share),
        "burst_ratio": float(net.burst_ratio),
    }
    for name, value in raw.items():
        if not math.isfinite(value):
            raise ValueError(f"Feature {name!r} must be finite, got {value!r}")
    return raw


def extract_feature_vector(snapshot: TelemetrySnapshot) -> NDArray[np.float64]:
    """Convert a TelemetrySnapshot into a 1D float64 vector matching FEATURE_NAMES."""
    values = extract_feature_dict(snapshot)
    return np.array([values[name] for name in FEATURE_NAMES], dtype=np.float64)

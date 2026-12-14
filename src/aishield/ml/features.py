"""6-feature ML vector extractor and shared input validation helpers."""

from __future__ import annotations

import math
from collections.abc import Mapping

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


def validate_finite_float(name: str, value: object) -> float:
    """Convert a real numeric value to ``float``, rejecting booleans and non-finite inputs.

    Raises:
        ValueError: If ``value`` is a ``bool``/``np.bool_``, non-numeric, ``NaN``, or ``±inf``.
    """
    if isinstance(value, (bool, np.bool_)) or not isinstance(value, (int, float, np.number)):
        raise ValueError(f"{name} must be a finite float, got {value!r}")
    numeric = float(value)
    if not math.isfinite(numeric):
        raise ValueError(f"{name} must be a finite float, got {value!r}")
    return numeric


def validate_unit_interval(name: str, value: object) -> float:
    """Validate that ``value`` is a finite float within ``[0.0, 1.0]``.

    Raises:
        ValueError: If ``value`` is invalid or outside ``[0.0, 1.0]``.
    """
    numeric = validate_finite_float(name, value)
    if not 0.0 <= numeric <= 1.0:
        raise ValueError(f"{name} must be a float within [0.0, 1.0], got {value!r}")
    return numeric


def extract_feature_dict(snapshot: TelemetrySnapshot) -> dict[str, float]:
    """Extract the 6 finite ordered ML features from a TelemetrySnapshot."""
    net = snapshot.network
    raw: dict[str, object] = {
        "http_rps": net.http_rps,
        "udp_pps": net.udp_pps,
        "bytes_per_sec": net.bytes_per_sec,
        "src_ip_entropy_norm": net.src_ip_entropy_norm,
        "top_ip_share": net.top_ip_share,
        "burst_ratio": net.burst_ratio,
    }
    return {name: validate_finite_float(f"Feature {name!r}", val) for name, val in raw.items()}


def feature_dict_to_vector(feature_dict: Mapping[str, float]) -> NDArray[np.float64]:
    """Convert an extracted feature dictionary into a 1D ``float64`` vector."""
    return np.array([feature_dict[name] for name in FEATURE_NAMES], dtype=np.float64)


def extract_feature_vector(snapshot: TelemetrySnapshot) -> NDArray[np.float64]:
    """Convert a TelemetrySnapshot into a 1D float64 vector matching FEATURE_NAMES."""
    return feature_dict_to_vector(extract_feature_dict(snapshot))

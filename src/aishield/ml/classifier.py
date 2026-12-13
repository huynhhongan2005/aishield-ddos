"""Rule-based Attack Classification Layer combining ML anomaly flags with traffic metrics."""

from __future__ import annotations

import math

from aishield.a2a.models import AttackType
from aishield.telemetry.schemas import TelemetrySnapshot

DEFAULT_MIN_TOP_IP_SHARE = 0.45
DISTRIBUTED_ENTROPY_THRESHOLD = 0.70
DISTRIBUTED_MIN_SOURCES = 3


def classify_attack(
    is_anomaly: bool,
    snapshot: TelemetrySnapshot,
    *,
    min_top_ip_share: float = DEFAULT_MIN_TOP_IP_SHARE,
) -> AttackType:
    """Map an anomaly flag and traffic telemetry into a discrete AttackType.

    Raises:
        ValueError: If ``min_top_ip_share`` is a ``bool`` or outside ``[0.0, 1.0]``,
            or if inspected network metrics contain non-finite values.
    """
    if isinstance(min_top_ip_share, bool) or not (0.0 <= min_top_ip_share <= 1.0):
        raise ValueError(
            f"min_top_ip_share must be a float within [0.0, 1.0], got {min_top_ip_share!r}"
        )

    net = snapshot.network
    inspected = {
        "http_rps": float(net.http_rps),
        "udp_pps": float(net.udp_pps),
        "src_ip_entropy_norm": float(net.src_ip_entropy_norm),
        "top_ip_share": float(net.top_ip_share),
    }
    for name, value in inspected.items():
        if not math.isfinite(value):
            raise ValueError(f"Network metric {name!r} must be finite, got {value!r}")

    if not is_anomaly:
        return "NORMAL"

    if inspected["http_rps"] <= 0.0 and inspected["udp_pps"] <= 0.0:
        return "NORMAL"

    if inspected["udp_pps"] > inspected["http_rps"]:
        return "UDP_FLOOD"

    if inspected["top_ip_share"] < min_top_ip_share or (
        inspected["src_ip_entropy_norm"] >= DISTRIBUTED_ENTROPY_THRESHOLD
        and len(net.top_sources) >= DISTRIBUTED_MIN_SOURCES
    ):
        return "DISTRIBUTED_FLOOD"

    return "HTTP_FLOOD"

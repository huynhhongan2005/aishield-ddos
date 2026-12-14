"""Rule-based Attack Classification Layer combining ML anomaly flags with traffic metrics."""

from __future__ import annotations

from aishield.a2a.models import AttackType
from aishield.ml.features import validate_finite_float, validate_unit_interval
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
    threshold = validate_unit_interval("min_top_ip_share", min_top_ip_share)

    net = snapshot.network
    http_rps = validate_finite_float("Network metric 'http_rps'", net.http_rps)
    udp_pps = validate_finite_float("Network metric 'udp_pps'", net.udp_pps)
    entropy = validate_finite_float(
        "Network metric 'src_ip_entropy_norm'", net.src_ip_entropy_norm
    )
    top_share = validate_finite_float("Network metric 'top_ip_share'", net.top_ip_share)

    if not is_anomaly:
        return "NORMAL"

    if http_rps <= 0.0 and udp_pps <= 0.0:
        return "NORMAL"

    if udp_pps > http_rps:
        return "UDP_FLOOD"

    if top_share < threshold or (
        entropy >= DISTRIBUTED_ENTROPY_THRESHOLD
        and len(net.top_sources) >= DISTRIBUTED_MIN_SOURCES
    ):
        return "DISTRIBUTED_FLOOD"

    return "HTTP_FLOOD"

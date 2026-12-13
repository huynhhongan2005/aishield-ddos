"""Unit tests for the Track B PR 3 ML feature extractor and attack classifier."""

from __future__ import annotations

import numpy as np
import pytest

from aishield.ml.classifier import classify_attack
from aishield.ml.features import (
    FEATURE_NAMES,
    extract_feature_dict,
    extract_feature_vector,
)
from aishield.telemetry.schemas import NetworkTelemetry, SourceStat, TelemetrySnapshot


def _make_snapshot(
    *,
    http_rps: float = 0.0,
    udp_pps: float = 0.0,
    bytes_per_sec: float = 0.0,
    src_ip_entropy_norm: float = 0.0,
    top_ip_share: float = 0.0,
    burst_ratio: float = 0.0,
    top_sources: list[SourceStat] | None = None,
) -> TelemetrySnapshot:
    return TelemetrySnapshot(
        network=NetworkTelemetry(
            http_rps=http_rps,
            udp_pps=udp_pps,
            bytes_per_sec=bytes_per_sec,
            rx_packets_per_sec=http_rps + udp_pps,
            src_ip_entropy_norm=src_ip_entropy_norm,
            top_ip_share=top_ip_share,
            burst_ratio=burst_ratio,
            top_sources=top_sources or [],
        )
    )


def test_extract_feature_dict_and_vector_order() -> None:
    snap = _make_snapshot(
        http_rps=125.0,
        udp_pps=15.0,
        bytes_per_sec=64000.0,
        src_ip_entropy_norm=0.42,
        top_ip_share=0.78,
        burst_ratio=2.5,
    )
    feat_dict = extract_feature_dict(snap)
    assert tuple(feat_dict.keys()) == FEATURE_NAMES
    assert feat_dict == {
        "http_rps": 125.0,
        "udp_pps": 15.0,
        "bytes_per_sec": 64000.0,
        "src_ip_entropy_norm": 0.42,
        "top_ip_share": 0.78,
        "burst_ratio": 2.5,
    }

    vec = extract_feature_vector(snap)
    assert vec.shape == (6,)
    assert vec.dtype == np.float64
    assert vec.tolist() == pytest.approx([125.0, 15.0, 64000.0, 0.42, 0.78, 2.5])


def test_extract_features_rejects_non_finite_values() -> None:
    inf_snap = _make_snapshot(http_rps=float("inf"), bytes_per_sec=1000.0)
    with pytest.raises(ValueError, match="http_rps"):
        extract_feature_dict(inf_snap)
    with pytest.raises(ValueError, match="http_rps"):
        extract_feature_vector(inf_snap)

    nan_snap = _make_snapshot(http_rps=10.0)
    nan_snap.network.burst_ratio = float("nan")
    with pytest.raises(ValueError, match="burst_ratio"):
        extract_feature_vector(nan_snap)


def test_classify_attack_maps_all_four_classes() -> None:
    normal_snap = _make_snapshot(http_rps=5.0, bytes_per_sec=1024.0, top_ip_share=1.0)
    assert classify_attack(False, normal_snap) == "NORMAL"

    http_snap = _make_snapshot(
        http_rps=350.0,
        bytes_per_sec=140000.0,
        src_ip_entropy_norm=0.05,
        top_ip_share=0.96,
        top_sources=[SourceStat(ip="10.200.0.50", packets=336, share=0.96)],
    )
    assert classify_attack(True, http_snap, min_top_ip_share=0.45) == "HTTP_FLOOD"

    dist_snap = _make_snapshot(
        http_rps=400.0,
        bytes_per_sec=160000.0,
        src_ip_entropy_norm=0.98,
        top_ip_share=0.22,
        top_sources=[
            SourceStat(ip=f"10.200.0.{50 + i}", packets=80, share=0.2) for i in range(5)
        ],
    )
    assert classify_attack(True, dist_snap, min_top_ip_share=0.45) == "DISTRIBUTED_FLOOD"

    udp_snap = _make_snapshot(
        http_rps=5.0,
        udp_pps=600.0,
        bytes_per_sec=153600.0,
        src_ip_entropy_norm=0.95,
        top_ip_share=0.25,
    )
    assert classify_attack(True, udp_snap) == "UDP_FLOOD"


def test_classify_attack_zero_traffic_and_rate_ties() -> None:
    zero_traffic = _make_snapshot(
        http_rps=0.0,
        udp_pps=0.0,
        top_ip_share=0.0,
        top_sources=[],
    )
    assert classify_attack(True, zero_traffic) == "NORMAL"

    tied_rates = _make_snapshot(
        http_rps=100.0,
        udp_pps=100.0,
        bytes_per_sec=50000.0,
        src_ip_entropy_norm=0.05,
        top_ip_share=0.90,
        top_sources=[SourceStat(ip="10.200.0.50", packets=180, share=0.90)],
    )
    assert classify_attack(True, tied_rates, min_top_ip_share=0.45) == "HTTP_FLOOD"

    active_no_sources = _make_snapshot(
        http_rps=200.0,
        bytes_per_sec=80000.0,
        src_ip_entropy_norm=0.0,
        top_ip_share=1.0,
        top_sources=[],
    )
    assert classify_attack(True, active_no_sources) == "HTTP_FLOOD"


def test_classify_attack_share_and_entropy_boundaries() -> None:
    sources_three = [
        SourceStat(ip="10.200.0.50", packets=150, share=0.50),
        SourceStat(ip="10.200.0.51", packets=75, share=0.25),
        SourceStat(ip="10.200.0.52", packets=75, share=0.25),
    ]
    sources_two = sources_three[:2]

    boundary_http = _make_snapshot(
        http_rps=250.0,
        bytes_per_sec=90000.0,
        src_ip_entropy_norm=0.20,
        top_ip_share=0.45,
        top_sources=[SourceStat(ip="10.200.0.50", packets=112, share=0.45)],
    )
    assert classify_attack(True, boundary_http, min_top_ip_share=0.45) == "HTTP_FLOOD"
    assert classify_attack(True, boundary_http, min_top_ip_share=0.0) == "HTTP_FLOOD"
    assert classify_attack(True, boundary_http, min_top_ip_share=1.0) == "DISTRIBUTED_FLOOD"

    entropy_override = _make_snapshot(
        http_rps=300.0,
        bytes_per_sec=120000.0,
        src_ip_entropy_norm=0.70,
        top_ip_share=0.50,
        top_sources=sources_three,
    )
    assert classify_attack(True, entropy_override) == "DISTRIBUTED_FLOOD"

    below_source_count = _make_snapshot(
        http_rps=300.0,
        bytes_per_sec=120000.0,
        src_ip_entropy_norm=0.75,
        top_ip_share=0.60,
        top_sources=sources_two,
    )
    assert classify_attack(True, below_source_count) == "HTTP_FLOOD"

    below_entropy = _make_snapshot(
        http_rps=300.0,
        bytes_per_sec=120000.0,
        src_ip_entropy_norm=0.69,
        top_ip_share=0.50,
        top_sources=sources_three,
    )
    assert classify_attack(True, below_entropy) == "HTTP_FLOOD"


@pytest.mark.parametrize(
    "invalid_threshold",
    [-0.1, 1.1, float("nan"), float("inf"), True, False],
)
def test_classify_attack_rejects_invalid_threshold(invalid_threshold: float) -> None:
    snap = _make_snapshot(http_rps=100.0, top_ip_share=0.8)
    with pytest.raises(ValueError, match="min_top_ip_share"):
        classify_attack(True, snap, min_top_ip_share=invalid_threshold)


def test_classify_attack_rejects_non_finite_metrics() -> None:
    inf_snap = _make_snapshot(http_rps=float("inf"), udp_pps=float("inf"), top_ip_share=0.8)
    with pytest.raises(ValueError, match="http_rps"):
        classify_attack(True, inf_snap)

    nan_snap = _make_snapshot(http_rps=100.0, top_ip_share=0.8)
    nan_snap.network.top_ip_share = float("nan")
    with pytest.raises(ValueError, match="top_ip_share"):
        classify_attack(False, nan_snap)

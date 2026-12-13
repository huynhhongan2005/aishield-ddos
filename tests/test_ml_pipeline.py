"""Unit tests for Track B PR 3 feature extractor, classifier, and local ML detector."""

from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pytest
from pydantic import ValidationError
from sklearn.ensemble import IsolationForest
from sklearn.exceptions import NotFittedError
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from aishield.ml.classifier import classify_attack
from aishield.ml.detector import (
    BaselineStats,
    DetectionResult,
    LocalDDoSDetector,
    compute_baseline_deviations,
    score_to_severity,
)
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


def test_compute_baseline_deviations_handles_zero_variance() -> None:
    baseline = BaselineStats(
        feature_names=list(FEATURE_NAMES),
        means=dict.fromkeys(FEATURE_NAMES, 0.0),
        stds=dict.fromkeys(FEATURE_NAMES, 0.0),
    )
    snap = _make_snapshot(http_rps=100.0, udp_pps=0.0, bytes_per_sec=5000.0)
    deviations = compute_baseline_deviations(extract_feature_dict(snap), baseline)
    assert set(deviations.keys()) == set(FEATURE_NAMES)
    assert all(np.isfinite(val) for val in deviations.values())
    assert deviations["http_rps"] > 10.0
    assert deviations["udp_pps"] == 0.0

    # Negative Z-score when current metric is below baseline mean.
    high_mean_baseline = BaselineStats(
        means={**dict.fromkeys(FEATURE_NAMES, 0.0), "http_rps": 50.0},
        stds={**dict.fromkeys(FEATURE_NAMES, 1.0), "http_rps": 10.0},
    )
    neg_dev = compute_baseline_deviations({"http_rps": 20.0}, high_mean_baseline)
    assert neg_dev["http_rps"] == pytest.approx(-3.0)


@pytest.mark.parametrize("bad_floor", [0.0, -1e-3, float("nan"), float("inf"), True, False])
def test_compute_baseline_deviations_rejects_invalid_floor(bad_floor: float) -> None:
    baseline = BaselineStats(
        means=dict.fromkeys(FEATURE_NAMES, 0.0),
        stds=dict.fromkeys(FEATURE_NAMES, 1.0),
    )
    with pytest.raises(ValueError, match="std_floor"):
        compute_baseline_deviations({"http_rps": 10.0}, baseline, std_floor=bad_floor)


def test_compute_baseline_deviations_rejects_bad_values_and_overflow() -> None:
    zero_std_baseline = BaselineStats(
        means=dict.fromkeys(FEATURE_NAMES, 0.0),
        stds=dict.fromkeys(FEATURE_NAMES, 0.0),
    )
    with pytest.raises(ValueError, match="http_rps"):
        compute_baseline_deviations({"http_rps": float("nan")}, zero_std_baseline)

    with pytest.raises(ValueError, match="http_rps"):
        compute_baseline_deviations({"http_rps": True}, zero_std_baseline)

    with pytest.raises(ValueError, match="overflowed"):
        compute_baseline_deviations({"http_rps": 1e308}, zero_std_baseline, std_floor=1e-3)


def test_baseline_stats_validation_and_immutability() -> None:
    with pytest.raises(ValidationError):
        BaselineStats(
            feature_names=["http_rps"],
            means=dict.fromkeys(FEATURE_NAMES, 0.0),
            stds=dict.fromkeys(FEATURE_NAMES, 1.0),
        )

    incomplete_means = dict.fromkeys(FEATURE_NAMES, 0.0)
    incomplete_means.pop("burst_ratio")
    with pytest.raises(ValidationError):
        BaselineStats(
            means=incomplete_means,
            stds=dict.fromkeys(FEATURE_NAMES, 1.0),
        )

    extra_means = {**dict.fromkeys(FEATURE_NAMES, 0.0), "unexpected": 1.0}
    with pytest.raises(ValidationError):
        BaselineStats(means=extra_means, stds=dict.fromkeys(FEATURE_NAMES, 1.0))

    bool_means = dict.fromkeys(FEATURE_NAMES, True)
    with pytest.raises(ValidationError):
        BaselineStats(means=bool_means, stds=dict.fromkeys(FEATURE_NAMES, 1.0))

    neg_stds = dict.fromkeys(FEATURE_NAMES, 1.0)
    neg_stds["http_rps"] = -0.1
    with pytest.raises(ValidationError):
        BaselineStats(
            means=dict.fromkeys(FEATURE_NAMES, 0.0),
            stds=neg_stds,
        )

    inf_means = dict.fromkeys(FEATURE_NAMES, 0.0)
    inf_means["udp_pps"] = float("inf")
    with pytest.raises(ValidationError):
        BaselineStats(
            means=inf_means,
            stds=dict.fromkeys(FEATURE_NAMES, 1.0),
        )

    frozen = BaselineStats(
        means=dict.fromkeys(FEATURE_NAMES, 1.0),
        stds=dict.fromkeys(FEATURE_NAMES, 2.0),
    )
    assert isinstance(frozen.feature_names, tuple)
    with pytest.raises(TypeError):
        frozen.means["http_rps"] = 999.0  # type: ignore[index]
    with pytest.raises(TypeError):
        frozen.stds["http_rps"] = -1.0  # type: ignore[index]

    with pytest.raises(ValidationError):
        DetectionResult(
            is_anomaly=True,
            anomaly_score=True,
            severity="LOW",
            attack_type="HTTP_FLOOD",
        )


def test_score_to_severity_tiers() -> None:
    assert score_to_severity(0.05, threshold=-0.05) == "NORMAL"
    assert score_to_severity(-0.05, threshold=-0.05) == "NORMAL"
    assert score_to_severity(-0.08, threshold=-0.05) == "LOW"
    assert score_to_severity(-0.15, threshold=-0.05) == "MEDIUM"
    assert score_to_severity(-0.25, threshold=-0.05) == "HIGH"
    assert score_to_severity(-0.35, threshold=-0.05) == "CRITICAL"

    # Exact decimal margin boundaries should not drift due to IEEE-754 subtraction.
    assert score_to_severity(0.25, threshold=0.3) == "MEDIUM"
    assert score_to_severity(0.18, threshold=0.3) == "HIGH"
    assert score_to_severity(0.08, threshold=0.3) == "CRITICAL"

    for bad_score in (float("nan"), float("inf"), True):
        with pytest.raises(ValueError):
            score_to_severity(bad_score, threshold=-0.05)
        with pytest.raises(ValueError):
            score_to_severity(-0.1, threshold=bad_score)


def _fit_demo_detector(
    *,
    anomaly_score_threshold: float = -0.05,
    min_top_ip_share: float = 0.45,
) -> tuple[LocalDDoSDetector, dict[str, float], dict[str, float]]:
    rng = np.random.default_rng(7)
    clean_x = rng.normal(
        loc=[5.0, 0.0, 1200.0, 0.1, 0.9, 1.1],
        scale=[2.0, 0.0, 400.0, 0.05, 0.08, 0.2],
        size=(80, 6),
    )
    clean_x = np.clip(clean_x, 0.0, None)
    clean_x[:, 3] = np.clip(clean_x[:, 3], 0.0, 1.0)
    clean_x[:, 4] = np.clip(clean_x[:, 4], 0.0, 1.0)

    pipeline = Pipeline(
        [
            ("scaler", StandardScaler()),
            ("iforest", IsolationForest(n_estimators=100, contamination=0.02, random_state=7)),
        ]
    )
    pipeline.fit(clean_x)
    means = {name: float(clean_x[:, idx].mean()) for idx, name in enumerate(FEATURE_NAMES)}
    stds = {name: float(clean_x[:, idx].std()) for idx, name in enumerate(FEATURE_NAMES)}
    baseline = BaselineStats(feature_names=list(FEATURE_NAMES), means=means, stds=stds)
    detector = LocalDDoSDetector(
        pipeline=pipeline,
        baseline_stats=baseline,
        anomaly_score_threshold=anomaly_score_threshold,
        min_top_ip_share=min_top_ip_share,
    )
    return detector, means, stds


def test_local_detector_init_validation() -> None:
    detector, _, _ = _fit_demo_detector()
    baseline = detector.baseline_stats

    unfitted = Pipeline(
        [("scaler", StandardScaler()), ("iforest", IsolationForest(random_state=7))]
    )
    with pytest.raises(NotFittedError):
        LocalDDoSDetector(pipeline=unfitted, baseline_stats=baseline)

    scaler_only = Pipeline([("scaler", StandardScaler())]).fit(np.ones((10, 6)))
    with pytest.raises(TypeError, match="decision_function"):
        LocalDDoSDetector(pipeline=scaler_only, baseline_stats=baseline)

    wrong_dim = Pipeline(
        [("scaler", StandardScaler()), ("iforest", IsolationForest(random_state=7))]
    ).fit(np.ones((20, 4)))
    with pytest.raises(ValueError, match="4 features"):
        LocalDDoSDetector(pipeline=wrong_dim, baseline_stats=baseline)

    with pytest.raises(TypeError, match="Pipeline"):
        LocalDDoSDetector(pipeline="not-a-pipeline", baseline_stats=baseline)  # type: ignore[arg-type]

    with pytest.raises(TypeError, match="BaselineStats"):
        LocalDDoSDetector(pipeline=detector.pipeline, baseline_stats={})  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="anomaly_score_threshold"):
        LocalDDoSDetector(
            pipeline=detector.pipeline,
            baseline_stats=baseline,
            anomaly_score_threshold=float("nan"),
        )

    with pytest.raises(ValueError, match="min_top_ip_share"):
        LocalDDoSDetector(
            pipeline=detector.pipeline,
            baseline_stats=baseline,
            min_top_ip_share=1.5,
        )


def test_local_detector_analyze_save_load_and_frozen_baseline(tmp_path: Path) -> None:
    detector, means, stds = _fit_demo_detector(anomaly_score_threshold=-0.05)

    normal_snap = _make_snapshot(
        http_rps=5.0,
        bytes_per_sec=1200.0,
        src_ip_entropy_norm=0.1,
        top_ip_share=0.9,
        burst_ratio=1.1,
    )
    normal_res = detector.analyze(normal_snap)
    assert isinstance(normal_res, DetectionResult)
    assert normal_res.is_anomaly is False
    assert normal_res.severity == "NORMAL"
    assert normal_res.attack_type == "NORMAL"

    flood_source = SourceStat(ip="10.200.0.50", packets=432, share=0.96)
    flood_snap = _make_snapshot(
        http_rps=450.0,
        bytes_per_sec=220000.0,
        src_ip_entropy_norm=0.05,
        top_ip_share=0.96,
        burst_ratio=3.5,
        top_sources=[flood_source],
    )
    flood_res = detector.analyze(flood_snap)
    assert flood_res.is_anomaly is True
    assert flood_res.attack_type == "HTTP_FLOOD"
    assert flood_res.severity == score_to_severity(
        flood_res.anomaly_score, detector.anomaly_score_threshold
    )
    assert flood_res.severity in {"MEDIUM", "HIGH", "CRITICAL"}
    assert flood_res.deviations["http_rps"] > 20.0
    assert flood_res.top_sources == [flood_source]
    # Baseline statistics must remain frozen during attacks.
    assert dict(detector.baseline_stats.means) == means
    assert dict(detector.baseline_stats.stds) == stds

    udp_snap = _make_snapshot(
        http_rps=4.0,
        udp_pps=700.0,
        bytes_per_sec=180000.0,
        src_ip_entropy_norm=0.92,
        top_ip_share=0.22,
        burst_ratio=2.8,
    )
    udp_res = detector.analyze(udp_snap)
    assert udp_res.is_anomaly is True
    assert udp_res.attack_type == "UDP_FLOOD"

    dist_detector, _, _ = _fit_demo_detector(min_top_ip_share=0.70)
    dist_snap = _make_snapshot(
        http_rps=400.0,
        bytes_per_sec=160000.0,
        src_ip_entropy_norm=0.40,
        top_ip_share=0.60,
        burst_ratio=3.0,
    )
    dist_res = dist_detector.analyze(dist_snap)
    assert dist_res.is_anomaly is True
    assert dist_res.attack_type == "DISTRIBUTED_FLOOD"

    # Force a strict threshold so zero-traffic window falls below it and proves override runs.
    strict_detector, _, _ = _fit_demo_detector(anomaly_score_threshold=0.5)
    idle_snap = _make_snapshot(http_rps=0.0, udp_pps=0.0, bytes_per_sec=0.0)
    idle_res = strict_detector.analyze(idle_snap)
    assert idle_res.anomaly_score < strict_detector.anomaly_score_threshold
    assert idle_res.is_anomaly is False
    assert idle_res.severity == "NORMAL"
    assert idle_res.attack_type == "NORMAL"

    model_path = tmp_path / "ddos_iforest.joblib"
    stats_path = tmp_path / "baseline_stats.json"
    detector.save(model_path, stats_path)
    reloaded = LocalDDoSDetector.load(model_path, stats_path)
    reloaded_res = reloaded.analyze(flood_snap)
    assert reloaded_res.anomaly_score == pytest.approx(flood_res.anomaly_score)
    assert reloaded_res.attack_type == "HTTP_FLOOD"

    with pytest.raises(FileNotFoundError):
        LocalDDoSDetector.load(model_path, tmp_path / "missing_stats.json")
    with pytest.raises(FileNotFoundError):
        LocalDDoSDetector.load(tmp_path / "missing_model.joblib", stats_path)

    bad_json_path = tmp_path / "corrupted_stats.json"
    bad_json_path.write_text("{bad json", encoding="utf-8")
    with pytest.raises(ValueError):
        LocalDDoSDetector.load(model_path, bad_json_path)

    bad_model_path = tmp_path / "not_a_pipeline.joblib"
    joblib.dump({"not": "a pipeline"}, bad_model_path)
    with pytest.raises(TypeError, match="Pipeline"):
        LocalDDoSDetector.load(bad_model_path, stats_path)

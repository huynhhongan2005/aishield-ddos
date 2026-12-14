"""Unit tests for Track B PR 3 ML pipeline and AnalyzerAgent."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path

import httpx
import joblib
import numpy as np
import pytest
from pydantic import ValidationError
from sklearn.ensemble import IsolationForest
from sklearn.exceptions import NotFittedError
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from aishield.a2a import (
    A2AClient,
    A2AServer,
    AgentCard,
    DataPart,
    MessageRole,
    SupportedInterface,
    TaskOutcome,
    TaskState,
    ThreatAlertPayload,
)
from aishield.agents.analyzer_agent import create_analyzer_agent
from aishield.config import AppSettings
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
from aishield.ml.trainer import (
    LabeledScenarioWindow,
    evaluate_models,
    generate_clean_training_windows,
    load_clean_training_jsonl,
    load_eval_jsonl,
    train_and_export,
    train_in_memory,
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


def test_train_in_memory_achieves_high_f1_and_low_fpr() -> None:
    detector, metrics = train_in_memory(seed=42)
    assert isinstance(detector, LocalDDoSDetector)
    iforest = metrics["models"]["isolation_forest"]
    assert iforest["f1"] >= 0.90
    assert iforest["fpr"] <= 0.10
    assert set(metrics["models"].keys()) == {"isolation_forest", "z_score", "static_threshold"}
    assert set(metrics["per_scenario"].keys()) == {
        "normal_heldout",
        "http_flood",
        "distributed_http",
        "udp_flood",
        "distributed_udp",
    }


def test_train_and_export_writes_artifacts_and_cli_runs(tmp_path: Path) -> None:
    model_path = tmp_path / "models" / "ddos_iforest.joblib"
    stats_path = tmp_path / "models" / "baseline_stats.json"
    metrics_path = tmp_path / "models" / "eval_metrics.json"

    detector, metrics = train_and_export(
        model_path=model_path,
        baseline_stats_path=stats_path,
        eval_metrics_path=metrics_path,
        seed=42,
    )
    assert model_path.exists()
    assert stats_path.exists()
    assert metrics_path.exists()

    loaded_metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    assert loaded_metrics["models"]["isolation_forest"]["f1"] == pytest.approx(
        metrics["models"]["isolation_forest"]["f1"]
    )
    reloaded = LocalDDoSDetector.load(model_path, stats_path)
    assert dict(reloaded.baseline_stats.means) == dict(detector.baseline_stats.means)

    result = subprocess.run(
        [sys.executable, "scripts/train_ml_model.py", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert "--train-jsonl" in result.stdout
    assert "--eval-jsonl" in result.stdout

    cli_model = tmp_path / "cli" / "ddos_iforest.joblib"
    cli_stats = tmp_path / "cli" / "baseline_stats.json"
    cli_metrics = tmp_path / "cli" / "eval_metrics.json"
    export_res = subprocess.run(
        [
            sys.executable,
            "scripts/train_ml_model.py",
            "--model-path",
            str(cli_model),
            "--baseline-stats-path",
            str(cli_stats),
            "--eval-metrics-path",
            str(cli_metrics),
            "--seed",
            "0",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert export_res.returncode == 0
    assert cli_model.is_file()
    assert cli_stats.is_file()
    assert cli_metrics.is_file()

    bad_cli = subprocess.run(
        [
            sys.executable,
            "scripts/train_ml_model.py",
            "--train-jsonl",
            str(tmp_path / "does_not_exist.jsonl"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_cli.returncode != 0


def test_trainer_determinism_single_class_eval_and_guards() -> None:
    d1, m1 = train_in_memory(seed=0)
    d2, m2 = train_in_memory(seed=0)
    assert dict(d1.baseline_stats.means) == dict(d2.baseline_stats.means)
    assert m1["models"]["isolation_forest"]["f1"] == m2["models"]["isolation_forest"]["f1"]
    assert m1["models"]["isolation_forest"]["avg_inference_ms"] >= 0.0

    for bad_seed in (-1, True, False):
        with pytest.raises(ValueError, match="seed"):
            train_in_memory(seed=bad_seed)

    with pytest.raises(ValueError, match="at least 2"):
        train_in_memory(train_windows=[_make_snapshot(http_rps=5.0)])

    with pytest.raises(ValueError, match="eval_windows"):
        train_in_memory(eval_windows=[])

    with pytest.raises(ValueError, match="eval_windows"):
        evaluate_models(d1, [])

    single_class = [
        LabeledScenarioWindow("clean_only", 0, _make_snapshot(http_rps=4.0, top_ip_share=1.0))
    ]
    single_metrics = evaluate_models(d1, single_class)
    assert single_metrics["eval_samples"] == 1
    assert single_metrics["models"]["isolation_forest"]["recall"] == 0.0


def test_labeled_scenario_window_and_jsonl_error_paths(tmp_path: Path) -> None:
    snap = _make_snapshot(http_rps=10.0)
    with pytest.raises(ValueError, match="scenario"):
        LabeledScenarioWindow("   ", 0, snap)
    with pytest.raises(ValueError, match="scenario"):
        LabeledScenarioWindow(123, 0, snap)  # type: ignore[arg-type]

    for bad_label in (2, "yes", 1.0, True):
        with pytest.raises(ValueError, match="is_attack"):
            LabeledScenarioWindow("ok", bad_label, snap)  # type: ignore[arg-type]

    bad_json = tmp_path / "bad.jsonl"
    bad_json.write_text('{"ok": true}\n{not valid\n', encoding="utf-8")
    with pytest.raises(ValueError, match=r":2 contains invalid JSON"):
        load_clean_training_jsonl(bad_json)

    not_dict = tmp_path / "list.jsonl"
    not_dict.write_text("[1, 2, 3]\n", encoding="utf-8")
    with pytest.raises(ValueError, match="JSON object"):
        load_clean_training_jsonl(not_dict)

    missing_keys = tmp_path / "missing_keys.jsonl"
    missing_keys.write_text(json.dumps({"scenario": "x", "is_attack": 0}) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="must include"):
        load_eval_jsonl(missing_keys)

    non_str_scenario = tmp_path / "bad_scenario.jsonl"
    non_str_scenario.write_text(
        json.dumps({"scenario": 123, "is_attack": 0, "snapshot": snap.model_dump(mode="json")})
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="non-empty string"):
        load_eval_jsonl(non_str_scenario)


def test_trainer_jsonl_roundtrip_and_validation(tmp_path: Path) -> None:
    train_jsonl = tmp_path / "clean.jsonl"
    eval_jsonl = tmp_path / "eval.jsonl"

    clean_snaps = generate_clean_training_windows(seed=99, samples_per_regime=100)
    train_jsonl.write_text(
        "\n".join(json.dumps(snap.model_dump(mode="json")) for snap in clean_snaps) + "\n",
        encoding="utf-8",
    )

    attack_snap = _make_snapshot(
        http_rps=450.0,
        bytes_per_sec=200000.0,
        src_ip_entropy_norm=0.04,
        top_ip_share=0.96,
        burst_ratio=4.0,
        top_sources=[SourceStat(ip="10.200.0.50", packets=432, share=0.96)],
    )
    eval_records = [
        {
            "scenario": "clean_real",
            "is_attack": 0,
            "snapshot": clean_snaps[0].model_dump(mode="json"),
        },
        {
            "scenario": "http_flood_real",
            "is_attack": 1,
            "snapshot": attack_snap.model_dump(mode="json"),
        },
    ]
    eval_jsonl.write_text(
        "\n".join(json.dumps(item) for item in eval_records) + "\n",
        encoding="utf-8",
    )

    model_path = tmp_path / "out" / "ddos_iforest.joblib"
    stats_path = tmp_path / "out" / "baseline_stats.json"
    metrics_path = tmp_path / "out" / "eval_metrics.json"
    detector, metrics = train_and_export(
        model_path=model_path,
        baseline_stats_path=stats_path,
        eval_metrics_path=metrics_path,
        train_jsonl=train_jsonl,
        eval_jsonl=eval_jsonl,
        seed=42,
    )
    assert metrics["eval_samples"] == 2
    assert set(metrics["per_scenario"].keys()) == {"clean_real", "http_flood_real"}
    assert detector.analyze(attack_snap).is_anomaly is True

    empty_jsonl = tmp_path / "empty.jsonl"
    empty_jsonl.write_text("\n\n", encoding="utf-8")
    with pytest.raises(ValueError, match="empty"):
        train_and_export(
            model_path=model_path,
            baseline_stats_path=stats_path,
            eval_metrics_path=metrics_path,
            train_jsonl=empty_jsonl,
        )

    with pytest.raises(FileNotFoundError):
        train_and_export(
            model_path=model_path,
            baseline_stats_path=stats_path,
            eval_metrics_path=metrics_path,
            eval_jsonl=tmp_path / "missing.jsonl",
        )


async def test_analyzer_agent_sustained_window_cooldown_and_a2a_alert() -> None:
    received_alerts: list[ThreatAlertPayload] = []

    async def fake_planner_handler(task, message) -> TaskOutcome:  # type: ignore[no-untyped-def]
        received_alerts.append(message.extract_payload(ThreatAlertPayload))
        return TaskOutcome(state=TaskState.COMPLETED)

    planner_card = AgentCard(
        name="MockPlanner",
        supported_interfaces=[SupportedInterface(url="http://planner.local/a2a/jsonrpc")],
    )
    planner_server = A2AServer(planner_card, handler=fake_planner_handler)
    planner_transport = httpx.ASGITransport(app=planner_server.app)

    now = 100.0

    def fake_clock() -> float:
        return now

    detector, _ = train_in_memory(seed=42)
    settings = AppSettings()
    settings.ml.sustained_windows_required = 2
    settings.ml.alert_cooldown_seconds = 15.0

    async with httpx.AsyncClient(
        transport=planner_transport,
        base_url="http://planner.local",
    ) as cli:
        agent = create_analyzer_agent(
            settings=settings,
            detector=detector,
            planner_client=A2AClient("http://planner.local", http_client=cli),
            clock=fake_clock,
        )

        flood = _make_snapshot(
            http_rps=420.0,
            bytes_per_sec=180000.0,
            src_ip_entropy_norm=0.05,
            top_ip_share=0.96,
            burst_ratio=4.0,
            top_sources=[SourceStat(ip="10.200.0.50", packets=400, share=0.96)],
        )
        normal = _make_snapshot(
            http_rps=5.0,
            bytes_per_sec=1100.0,
            src_ip_entropy_norm=0.0,
            top_ip_share=1.0,
            burst_ratio=1.1,
        )

        # Single spike followed by NORMAL must NOT fire an alert (resets streak).
        await agent.analyze_snapshot(flood)
        assert len(received_alerts) == 0
        await agent.analyze_snapshot(normal)
        assert len(received_alerts) == 0

        # Two consecutive anomalous windows MUST fire ThreatAlertPayload.
        await agent.analyze_snapshot(flood)
        assert len(received_alerts) == 0
        await agent.analyze_snapshot(flood)
        assert len(received_alerts) == 1
        assert received_alerts[0].attack_type == "HTTP_FLOOD"
        assert received_alerts[0].sustained_windows == 2

        # Third window within cooldown (dt=2s < 15s) is suppressed.
        now += 2.0
        await agent.analyze_snapshot(flood)
        assert len(received_alerts) == 1

        # After cooldown expires (dt=16s >= 15s), raw dict input (runtime.py path) fires alert.
        now += 16.0
        await agent.analyze_snapshot(flood.model_dump(mode="json"))
        assert len(received_alerts) == 2

        # On-demand A2A inspection supports TelemetrySnapshot and rejects invalid DataPart.
        analyzer_transport = httpx.ASGITransport(app=agent.app)
        async with httpx.AsyncClient(
            transport=analyzer_transport,
            base_url="http://analyzer.local",
        ) as analyzer_http:
            analyzer_client = A2AClient("http://analyzer.local", http_client=analyzer_http)
            now += 20.0
            ok_task = await analyzer_client.send_payload(
                normal,
                message_type="telemetry.inspect",
                role=MessageRole.USER,
            )
            assert ok_task.status.state == TaskState.COMPLETED
            assert ok_task.status.message is not None
            parsed = ok_task.status.message.extract_payload(DetectionResult)
            assert parsed.attack_type == "NORMAL"

            from aishield.a2a import A2AMessage

            bad_msg = A2AMessage(
                role=MessageRole.USER,
                parts=[DataPart(data={"network": {"http_rps": -10}})],
            )
            bad_task = await analyzer_client.send_message(bad_msg)
            assert bad_task.status.state == TaskState.REJECTED


def test_analyzer_agent_card_and_no_runpy_warning() -> None:
    from aishield.agents import create_analyzer_agent as lazy_factory

    agent = lazy_factory(settings=AppSettings())
    assert agent.agent_card.name == "AnalyzerAgent"
    assert agent.app is not None

    result = subprocess.run(
        [
            sys.executable,
            "-W",
            "error::RuntimeWarning",
            "-m",
            "aishield.agents.analyzer_agent",
            "--help",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert "RuntimeWarning" not in result.stderr


async def test_analyzer_agent_failed_dispatch_does_not_trigger_cooldown() -> None:
    attempts = 0
    should_fail = True

    class FlakyPlannerClient:
        async def send_payload(self, payload, **kwargs) -> None:  # type: ignore[no-untyped-def]
            nonlocal attempts
            attempts += 1
            if should_fail:
                from aishield.a2a import A2AClientError

                raise A2AClientError("planner unavailable")

    detector, _ = train_in_memory(seed=42)
    settings = AppSettings()
    settings.ml.sustained_windows_required = 1
    settings.ml.alert_cooldown_seconds = 60.0
    now = 500.0
    agent = create_analyzer_agent(
        settings=settings,
        detector=detector,
        planner_client=FlakyPlannerClient(),  # type: ignore[arg-type]
        clock=lambda: now,
    )
    flood = _make_snapshot(
        http_rps=450.0,
        bytes_per_sec=190000.0,
        src_ip_entropy_norm=0.05,
        top_ip_share=0.96,
        burst_ratio=4.0,
        top_sources=[SourceStat(ip="10.200.0.50", packets=430, share=0.96)],
    )

    res1 = await agent.analyze_snapshot(flood)
    assert res1.is_anomaly is True
    assert attempts == 1
    assert agent._last_alert_ts is None

    # Immediate retry 1s later must NOT be suppressed by cooldown because attempt 1 failed.
    should_fail = False
    now += 1.0
    await agent.analyze_snapshot(flood)
    assert attempts == 2
    assert agent._last_alert_ts == 501.0


async def test_analyzer_agent_attack_type_switch_resets_same_attack_streak() -> None:
    alerts: list[ThreatAlertPayload] = []

    class CapturePlannerClient:
        async def send_payload(self, payload: ThreatAlertPayload, **kwargs) -> None:
            alerts.append(payload)

    detector, _ = train_in_memory(seed=42)
    settings = AppSettings()
    settings.ml.sustained_windows_required = 2
    settings.ml.alert_cooldown_seconds = 10.0
    now = 100.0
    agent = create_analyzer_agent(
        settings=settings,
        detector=detector,
        planner_client=CapturePlannerClient(),  # type: ignore[arg-type]
        clock=lambda: now,
    )
    http_flood = _make_snapshot(
        http_rps=420.0,
        bytes_per_sec=180000.0,
        src_ip_entropy_norm=0.05,
        top_ip_share=0.96,
        burst_ratio=4.0,
        top_sources=[SourceStat(ip="10.200.0.50", packets=400, share=0.96)],
    )
    udp_flood = _make_snapshot(
        http_rps=5.0,
        udp_pps=700.0,
        bytes_per_sec=190000.0,
        src_ip_entropy_norm=0.95,
        top_ip_share=0.25,
        burst_ratio=3.5,
    )

    # 3 HTTP_FLOOD windows (fires once at window 2), advance past cooldown, then 1 UDP_FLOOD.
    await agent.analyze_snapshot(http_flood)
    await agent.analyze_snapshot(http_flood)
    now += 2.0
    await agent.analyze_snapshot(http_flood)
    assert len(alerts) == 1
    assert alerts[0].attack_type == "HTTP_FLOOD"

    now += 15.0
    await agent.analyze_snapshot(udp_flood)
    assert len(alerts) == 2
    assert alerts[1].attack_type == "UDP_FLOOD"
    assert alerts[1].sustained_windows == 1


async def test_analyzer_agent_non_finite_and_clock_edge_cases() -> None:
    alerts: list[ThreatAlertPayload] = []
    closed = False

    class StubPlannerClient:
        async def send_payload(self, payload: ThreatAlertPayload, **kwargs) -> None:
            alerts.append(payload)

        async def aclose(self) -> None:
            nonlocal closed
            closed = True

    detector, _ = train_in_memory(seed=42)
    settings = AppSettings()
    settings.ml.sustained_windows_required = 1
    settings.ml.alert_cooldown_seconds = 60.0
    now = 100.0
    agent = create_analyzer_agent(
        settings=settings,
        detector=detector,
        planner_client=StubPlannerClient(),  # type: ignore[arg-type]
        clock=lambda: now,
    )
    flood = _make_snapshot(
        http_rps=450.0,
        bytes_per_sec=190000.0,
        src_ip_entropy_norm=0.05,
        top_ip_share=0.96,
        burst_ratio=4.0,
    )

    inf_snap = _make_snapshot(http_rps=float("inf"), bytes_per_sec=1000.0)
    with pytest.raises(ValueError, match="http_rps"):
        await agent.analyze_snapshot(inf_snap)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=agent.app),
        base_url="http://analyzer.local",
    ) as cli:
        analyzer_client = A2AClient("http://analyzer.local", http_client=cli)
        from aishield.a2a import A2AMessage

        inf_msg = A2AMessage(
            role=MessageRole.USER,
            parts=[DataPart(data={"network": {"http_rps": float("inf")}})],
        )
        res = await analyzer_client.send_message(inf_msg)
        assert res.status.state == TaskState.REJECTED

    await agent.analyze_snapshot(flood)
    assert len(alerts) == 1

    # Backward clock jump resets stale cooldown instead of suppressing indefinitely.
    now = 40.0
    await agent.analyze_snapshot(flood)
    assert len(alerts) == 2

    now = float("nan")
    with pytest.raises(ValueError, match="clock"):
        await agent.analyze_snapshot(flood)

    await agent.aclose()
    assert closed is True


async def test_analyzer_agent_concurrent_dispatch_does_not_block_or_duplicate() -> None:
    started = asyncio.Event()
    release = asyncio.Event()
    alerts: list[ThreatAlertPayload] = []

    class SlowPlannerClient:
        async def send_payload(self, payload: ThreatAlertPayload, **kwargs) -> None:
            started.set()
            await release.wait()
            alerts.append(payload)

    detector, _ = train_in_memory(seed=42)
    settings = AppSettings()
    settings.ml.sustained_windows_required = 1
    settings.ml.alert_cooldown_seconds = 60.0
    agent = create_analyzer_agent(
        settings=settings,
        detector=detector,
        planner_client=SlowPlannerClient(),  # type: ignore[arg-type]
        clock=lambda: 200.0,
    )
    flood = _make_snapshot(
        http_rps=450.0,
        bytes_per_sec=190000.0,
        src_ip_entropy_norm=0.05,
        top_ip_share=0.96,
        burst_ratio=4.0,
    )

    task1 = asyncio.create_task(agent.analyze_snapshot(flood))
    await started.wait()

    # Second call finishes immediately without waiting for task1's network call or duplicating.
    res2 = await asyncio.wait_for(agent.analyze_snapshot(flood), timeout=1.0)
    assert res2.is_anomaly is True
    assert len(alerts) == 0

    release.set()
    await task1
    assert len(alerts) == 1
    assert agent._alert_in_flight is False


def test_trainer_handles_zero_variance_bimodal_real_clean_baseline() -> None:
    rng = np.random.default_rng(123)
    quiet = [
        _make_snapshot(
            http_rps=float(rng.uniform(1.5, 2.5)),
            udp_pps=0.0,
            bytes_per_sec=float(rng.uniform(1600.0, 2000.0)),
            src_ip_entropy_norm=0.0,
            top_ip_share=1.0,
            burst_ratio=float(rng.uniform(4.5, 5.5)),
            top_sources=[SourceStat(ip="10.200.0.20", packets=2, share=1.0)],
        )
        for _ in range(59)
    ]
    busy = [
        _make_snapshot(
            http_rps=float(rng.uniform(9.0, 11.0)),
            udp_pps=0.0,
            bytes_per_sec=float(rng.uniform(8000.0, 9000.0)),
            src_ip_entropy_norm=0.0,
            top_ip_share=1.0,
            burst_ratio=float(rng.uniform(1.0, 1.3)),
            top_sources=[SourceStat(ip="10.200.0.20", packets=10, share=1.0)],
        )
        for _ in range(59)
    ]
    transitions = [
        _make_snapshot(
            http_rps=1.0,
            udp_pps=0.0,
            bytes_per_sec=400.0,
            src_ip_entropy_norm=0.0,
            top_ip_share=1.0,
            burst_ratio=10.0,
            top_sources=[SourceStat(ip="10.200.0.20", packets=1, share=1.0)],
        )
        for _ in range(2)
    ]
    clean_windows = quiet + busy + transitions

    eval_windows: list[LabeledScenarioWindow] = []
    for _ in range(10):
        eval_windows.append(
            LabeledScenarioWindow(
                "normal_heldout",
                0,
                _make_snapshot(
                    http_rps=3.0,
                    udp_pps=0.0,
                    bytes_per_sec=2400.0,
                    src_ip_entropy_norm=0.0,
                    top_ip_share=1.0,
                    burst_ratio=2.5,
                ),
            )
        )
        eval_windows.append(
            LabeledScenarioWindow(
                "http_flood",
                1,
                _make_snapshot(
                    http_rps=450.0,
                    udp_pps=0.0,
                    bytes_per_sec=190000.0,
                    src_ip_entropy_norm=0.04,
                    top_ip_share=0.96,
                    burst_ratio=4.0,
                ),
            )
        )
        eval_windows.append(
            LabeledScenarioWindow(
                "distributed_http",
                1,
                _make_snapshot(
                    http_rps=420.0,
                    udp_pps=0.0,
                    bytes_per_sec=180000.0,
                    src_ip_entropy_norm=0.95,
                    top_ip_share=0.22,
                    burst_ratio=3.5,
                ),
            )
        )
        eval_windows.append(
            LabeledScenarioWindow(
                "udp_flood",
                1,
                _make_snapshot(
                    http_rps=3.0,
                    udp_pps=500.0,
                    bytes_per_sec=140000.0,
                    src_ip_entropy_norm=0.05,
                    top_ip_share=0.95,
                    burst_ratio=2.0,
                ),
            )
        )
        eval_windows.append(
            LabeledScenarioWindow(
                "low_rate_distributed_udp",
                1,
                _make_snapshot(
                    http_rps=3.0,
                    udp_pps=70.0,
                    bytes_per_sec=84000.0,
                    src_ip_entropy_norm=0.95,
                    top_ip_share=0.22,
                    burst_ratio=2.0,
                ),
            )
        )

    detector, metrics = train_in_memory(
        seed=42,
        train_windows=clean_windows,
        eval_windows=eval_windows,
    )
    assert metrics["models"]["isolation_forest"]["f1"] >= 0.90
    assert metrics["models"]["isolation_forest"]["fpr"] <= 0.05
    assert metrics["per_scenario"]["low_rate_distributed_udp"]["flag_rate"] >= 0.90
    assert metrics["models"]["static_threshold"]["recall"] < 1.0
    assert detector.baseline_stats.stds["udp_pps"] == 0.0
    assert detector.baseline_stats.stds["src_ip_entropy_norm"] == 0.0

"""Scenario-split IsolationForest training, frozen baseline export, and offline benchmark."""

from __future__ import annotations

import json
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from aishield.ml.classifier import DEFAULT_MIN_TOP_IP_SHARE
from aishield.ml.detector import (
    DEFAULT_ANOMALY_SCORE_THRESHOLD,
    BaselineStats,
    LocalDDoSDetector,
    compute_baseline_deviations,
)
from aishield.ml.features import (
    FEATURE_NAMES,
    extract_feature_dict,
    extract_feature_vector,
    validate_finite_float,
    validate_unit_interval,
)
from aishield.telemetry.schemas import NetworkTelemetry, SourceStat, TelemetrySnapshot

ZERO_VARIANCE_EPS = 1e-6
ZERO_VARIANCE_JITTER_STD = 1e-3
DEFAULT_CONTAMINATION = 0.05


@dataclass(slots=True, frozen=True)
class LabeledScenarioWindow:
    """Single 1-second scenario window used for held-out evaluation."""

    scenario: str
    is_attack: int
    snapshot: TelemetrySnapshot

    def __post_init__(self) -> None:
        if not isinstance(self.scenario, str) or not self.scenario.strip():
            raise ValueError("scenario must be a non-empty string")
        if (
            isinstance(self.is_attack, bool)
            or not isinstance(self.is_attack, int)
            or self.is_attack not in (0, 1)
        ):
            raise ValueError(f"is_attack must be integer 0 or 1, got {self.is_attack!r}")


def _validate_positive_int(name: str, value: int, *, minimum: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}, got {value!r}")
    return value


def _validate_seed(seed: int) -> int:
    if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
        raise ValueError(f"seed must be a non-negative integer, got {seed!r}")
    return seed


def _build_snapshot(
    *,
    http_rps: float,
    udp_pps: float,
    bytes_per_sec: float,
    entropy: float,
    top_share: float,
    burst_ratio: float,
    num_sources: int = 1,
) -> TelemetrySnapshot:
    clipped_share = float(np.clip(top_share, 0.0, 1.0))
    total = max(1, int(round(http_rps + udp_pps)))
    sources: list[SourceStat] = []
    if num_sources >= 1:
        top_pkts = max(1, int(round(total * clipped_share)))
        sources.append(SourceStat(ip="10.200.0.50", packets=top_pkts, share=clipped_share))
        if num_sources > 1:
            rem_share = max(0.0, (1.0 - clipped_share) / (num_sources - 1))
            rem_pkts = max(1, (total - top_pkts) // (num_sources - 1))
            for idx in range(1, num_sources):
                sources.append(
                    SourceStat(
                        ip=f"10.200.0.{50 + idx}",
                        packets=rem_pkts,
                        share=min(1.0, float(rem_share)),
                    )
                )

    return TelemetrySnapshot(
        network=NetworkTelemetry(
            http_rps=max(0.0, float(http_rps)),
            udp_pps=max(0.0, float(udp_pps)),
            bytes_per_sec=max(0.0, float(bytes_per_sec)),
            rx_packets_per_sec=max(0.0, float(http_rps + udp_pps)),
            src_ip_entropy_norm=float(np.clip(entropy, 0.0, 1.0)),
            top_ip_share=clipped_share,
            burst_ratio=max(0.0, float(burst_ratio)),
            top_sources=sources,
        )
    )


def generate_clean_training_windows(
    *,
    seed: int = 42,
    samples_per_regime: int = 100,
) -> list[TelemetrySnapshot]:
    """Generate clean baseline scenarios (quiet probe, steady client, busy spike).

    Raises:
        ValueError: If ``seed`` is negative/bool or ``samples_per_regime < 1``.
    """
    validated_seed = _validate_seed(seed)
    count = _validate_positive_int("samples_per_regime", samples_per_regime)
    rng = np.random.default_rng(validated_seed)
    windows: list[TelemetrySnapshot] = []

    for _ in range(count):
        # Regime 1: Quiet probe traffic (ns-client only)
        rps = float(rng.uniform(1.0, 4.0))
        windows.append(
            _build_snapshot(
                http_rps=rps,
                udp_pps=0.0,
                bytes_per_sec=rps * float(rng.uniform(120.0, 220.0)),
                entropy=0.0,
                top_share=1.0,
                burst_ratio=float(rng.uniform(1.0, 2.0)),
            )
        )

    for _ in range(count):
        # Regime 2: Steady normal client load
        rps = float(rng.uniform(4.0, 15.0))
        windows.append(
            _build_snapshot(
                http_rps=rps,
                udp_pps=0.0,
                bytes_per_sec=rps * float(rng.uniform(150.0, 280.0)),
                entropy=float(rng.uniform(0.0, 0.35)),
                top_share=float(rng.uniform(0.65, 1.0)),
                burst_ratio=float(rng.uniform(1.0, 2.2)),
                num_sources=2,
            )
        )

    for _ in range(count):
        # Regime 3: Normal busy spike (legitimate burst, still well below flood)
        rps = float(rng.uniform(15.0, 35.0))
        windows.append(
            _build_snapshot(
                http_rps=rps,
                udp_pps=float(rng.uniform(0.0, 3.0)),
                bytes_per_sec=rps * float(rng.uniform(180.0, 320.0)),
                entropy=float(rng.uniform(0.20, 0.55)),
                top_share=float(rng.uniform(0.50, 0.85)),
                burst_ratio=float(rng.uniform(1.2, 2.8)),
                num_sources=2,
            )
        )

    return windows


def generate_heldout_eval_windows(
    *,
    seed: int = 1042,
    samples_per_scenario: int = 60,
) -> list[LabeledScenarioWindow]:
    """Generate independent held-out scenarios for zero-leakage evaluation.

    Raises:
        ValueError: If ``seed`` is negative/bool or ``samples_per_scenario < 1``.
    """
    validated_seed = _validate_seed(seed)
    count = _validate_positive_int("samples_per_scenario", samples_per_scenario)
    rng = np.random.default_rng(validated_seed)
    windows: list[LabeledScenarioWindow] = []

    for _ in range(count):
        rps = float(rng.uniform(2.0, 25.0))
        snap = _build_snapshot(
            http_rps=rps,
            udp_pps=float(rng.uniform(0.0, 2.0)),
            bytes_per_sec=rps * float(rng.uniform(140.0, 290.0)),
            entropy=float(rng.uniform(0.0, 0.45)),
            top_share=float(rng.uniform(0.55, 1.0)),
            burst_ratio=float(rng.uniform(1.0, 2.5)),
            num_sources=2,
        )
        windows.append(LabeledScenarioWindow("normal_heldout", 0, snap))

    for _ in range(count):
        rps = float(rng.uniform(180.0, 650.0))
        snap = _build_snapshot(
            http_rps=rps,
            udp_pps=0.0,
            bytes_per_sec=rps * float(rng.uniform(250.0, 500.0)),
            entropy=float(rng.uniform(0.0, 0.15)),
            top_share=float(rng.uniform(0.85, 1.0)),
            burst_ratio=float(rng.uniform(2.5, 7.0)),
            num_sources=1,
        )
        windows.append(LabeledScenarioWindow("http_flood", 1, snap))

    for _ in range(count):
        rps = float(rng.uniform(220.0, 750.0))
        snap = _build_snapshot(
            http_rps=rps,
            udp_pps=0.0,
            bytes_per_sec=rps * float(rng.uniform(240.0, 480.0)),
            entropy=float(rng.uniform(0.82, 1.0)),
            top_share=float(rng.uniform(0.18, 0.30)),
            burst_ratio=float(rng.uniform(2.2, 6.0)),
            num_sources=5,
        )
        windows.append(LabeledScenarioWindow("distributed_http", 1, snap))

    for _ in range(count):
        pps = float(rng.uniform(250.0, 900.0))
        snap = _build_snapshot(
            http_rps=float(rng.uniform(2.0, 10.0)),
            udp_pps=pps,
            bytes_per_sec=pps * float(rng.uniform(256.0, 512.0)),
            entropy=float(rng.uniform(0.0, 0.12)),
            top_share=float(rng.uniform(0.88, 1.0)),
            burst_ratio=float(rng.uniform(1.8, 5.5)),
            num_sources=1,
        )
        windows.append(LabeledScenarioWindow("udp_flood", 1, snap))

    for _ in range(count):
        pps = float(rng.uniform(300.0, 1000.0))
        snap = _build_snapshot(
            http_rps=float(rng.uniform(2.0, 10.0)),
            udp_pps=pps,
            bytes_per_sec=pps * float(rng.uniform(256.0, 512.0)),
            entropy=float(rng.uniform(0.85, 1.0)),
            top_share=float(rng.uniform(0.18, 0.28)),
            burst_ratio=float(rng.uniform(1.8, 5.0)),
            num_sources=5,
        )
        windows.append(LabeledScenarioWindow("distributed_udp", 1, snap))

    return windows


def _read_jsonl_records(path: Path | str, *, empty_message: str) -> list[dict[str, Any]]:
    resolved = Path(path)
    if not resolved.is_file():
        raise FileNotFoundError(f"JSONL file not found: {resolved}")

    records: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(resolved.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{resolved}:{line_no} contains invalid JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError(f"{resolved}:{line_no} must be a JSON object")
        records.append(parsed)

    if not records:
        raise ValueError(f"{empty_message}: {resolved}")
    return records


def load_clean_training_jsonl(path: Path | str) -> list[TelemetrySnapshot]:
    """Load clean TelemetrySnapshot windows from a JSONL telemetry recording.

    Raises:
        FileNotFoundError: If ``path`` does not exist or is not a file.
        ValueError: If the file is empty, contains invalid JSON, or fails validation.
    """
    records = _read_jsonl_records(path, empty_message="Training JSONL file is empty")
    snapshots: list[TelemetrySnapshot] = []
    for record in records:
        payload = record["snapshot"] if "snapshot" in record else record
        snapshots.append(TelemetrySnapshot.model_validate(payload))
    return snapshots


def load_eval_jsonl(path: Path | str) -> list[LabeledScenarioWindow]:
    """Load labeled evaluation windows (scenario, is_attack, snapshot) from JSONL.

    Raises:
        FileNotFoundError: If ``path`` does not exist or is not a file.
        ValueError: If any record lacks required keys, has invalid types/labels, or file is empty.
    """
    records = _read_jsonl_records(path, empty_message="Evaluation JSONL file is empty")
    windows: list[LabeledScenarioWindow] = []
    for idx, record in enumerate(records, start=1):
        if "scenario" not in record or "is_attack" not in record or "snapshot" not in record:
            raise ValueError(
                f"Evaluation JSONL record #{idx} must include 'scenario', 'is_attack', "
                "and 'snapshot'"
            )
        scenario = record["scenario"]
        if not isinstance(scenario, str) or not scenario.strip():
            raise ValueError(
                f"Evaluation JSONL record #{idx} field 'scenario' must be a non-empty string"
            )
        snap = TelemetrySnapshot.model_validate(record["snapshot"])
        windows.append(
            LabeledScenarioWindow(
                scenario=scenario,
                is_attack=record["is_attack"],
                snapshot=snap,
            )
        )
    return windows


def _classification_metrics(y_true: list[int], y_pred: list[int]) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    for yt, yp in zip(y_true, y_pred, strict=True):
        if yt == 1 and yp == 1:
            tp += 1
        elif yt == 0 and yp == 1:
            fp += 1
        elif yt == 0 and yp == 0:
            tn += 1
        else:
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def evaluate_models(
    detector: LocalDDoSDetector,
    eval_windows: Sequence[LabeledScenarioWindow],
) -> dict[str, Any]:
    """Benchmark IsolationForest against static threshold and Z-score baselines.

    Raises:
        ValueError: If ``eval_windows`` is empty.
    """
    if not eval_windows:
        raise ValueError("eval_windows must contain at least one labeled sample")

    y_true = [w.is_attack for w in eval_windows]

    t0 = time.perf_counter()
    if_results = [detector.analyze(w.snapshot) for w in eval_windows]
    if_elapsed_ms = (time.perf_counter() - t0) * 1000.0

    if_preds: list[int] = []
    z_preds: list[int] = []
    static_preds: list[int] = []
    scenario_stats: dict[str, dict[str, int]] = {}

    for w, res in zip(eval_windows, if_results, strict=True):
        pred = 1 if res.is_anomaly else 0
        if_preds.append(pred)
        bucket = scenario_stats.setdefault(w.scenario, {"total": 0, "flagged": 0})
        bucket["total"] += 1
        bucket["flagged"] += pred

        feat = extract_feature_dict(w.snapshot)
        devs = compute_baseline_deviations(feat, detector.baseline_stats)
        z_preds.append(1 if max(abs(devs["http_rps"]), abs(devs["udp_pps"])) > 4.0 else 0)
        static_preds.append(1 if (feat["http_rps"] > 80.0 or feat["udp_pps"] > 100.0) else 0)

    if_metrics = _classification_metrics(y_true, if_preds)
    if_metrics["avg_inference_ms"] = round(if_elapsed_ms / len(eval_windows), 4)

    per_scenario = {
        name: {
            "total": counts["total"],
            "flagged": counts["flagged"],
            "flag_rate": round(counts["flagged"] / counts["total"], 4),
        }
        for name, counts in scenario_stats.items()
    }

    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "eval_samples": len(eval_windows),
        "models": {
            "isolation_forest": if_metrics,
            "z_score": _classification_metrics(y_true, z_preds),
            "static_threshold": _classification_metrics(y_true, static_preds),
        },
        "per_scenario": per_scenario,
    }


def train_in_memory(
    *,
    seed: int = 42,
    anomaly_score_threshold: float = DEFAULT_ANOMALY_SCORE_THRESHOLD,
    min_top_ip_share: float = DEFAULT_MIN_TOP_IP_SHARE,
    train_windows: Sequence[TelemetrySnapshot] | None = None,
    eval_windows: Sequence[LabeledScenarioWindow] | None = None,
) -> tuple[LocalDDoSDetector, dict[str, Any]]:
    """Train IsolationForest on clean scenarios and evaluate on held-out scenarios.

    Raises:
        ValueError: If ``seed`` or thresholds are invalid, fewer than 2 training
            windows are provided, snapshot features are non-finite, or ``eval_windows`` is empty.
    """
    validated_seed = _validate_seed(seed)
    threshold = validate_finite_float("anomaly_score_threshold", anomaly_score_threshold)
    share_threshold = validate_unit_interval("min_top_ip_share", min_top_ip_share)

    resolved_train = (
        list(train_windows)
        if train_windows is not None
        else generate_clean_training_windows(seed=validated_seed)
    )
    if len(resolved_train) < 2:
        raise ValueError(
            f"train_windows must contain at least 2 samples, got {len(resolved_train)}"
        )

    resolved_eval = (
        list(eval_windows)
        if eval_windows is not None
        else generate_heldout_eval_windows(seed=validated_seed + 1000)
    )
    if not resolved_eval:
        raise ValueError("eval_windows must contain at least one labeled sample")

    x_train = np.vstack([extract_feature_vector(w) for w in resolved_train])

    # Add tiny deterministic jitter only to constant-value columns while fitting so
    # IsolationForest can split along features that stay constant on clean baselines.
    jitter_rng = np.random.default_rng(validated_seed)
    x_fit = x_train.copy()
    for idx in range(x_fit.shape[1]):
        if float(x_fit[:, idx].std()) < ZERO_VARIANCE_EPS:
            x_fit[:, idx] += jitter_rng.normal(0.0, ZERO_VARIANCE_JITTER_STD, size=x_fit.shape[0])

    pipeline = Pipeline(
        [
            ("scaler", StandardScaler()),
            (
                "iforest",
                IsolationForest(
                    n_estimators=150,
                    contamination=DEFAULT_CONTAMINATION,
                    random_state=validated_seed,
                ),
            ),
        ]
    )
    pipeline.fit(x_fit)

    means = {name: float(x_train[:, idx].mean()) for idx, name in enumerate(FEATURE_NAMES)}
    stds = {name: float(x_train[:, idx].std()) for idx, name in enumerate(FEATURE_NAMES)}
    baseline = BaselineStats(feature_names=list(FEATURE_NAMES), means=means, stds=stds)

    detector = LocalDDoSDetector(
        pipeline=pipeline,
        baseline_stats=baseline,
        anomaly_score_threshold=threshold,
        min_top_ip_share=share_threshold,
    )
    metrics = evaluate_models(detector, resolved_eval)
    return detector, metrics


def train_and_export(
    *,
    model_path: Path | str,
    baseline_stats_path: Path | str,
    eval_metrics_path: Path | str,
    seed: int = 42,
    anomaly_score_threshold: float = DEFAULT_ANOMALY_SCORE_THRESHOLD,
    min_top_ip_share: float = DEFAULT_MIN_TOP_IP_SHARE,
    train_jsonl: Path | str | None = None,
    eval_jsonl: Path | str | None = None,
) -> tuple[LocalDDoSDetector, dict[str, Any]]:
    """Train LocalDDoSDetector and export joblib/JSON artifacts to disk.

    Raises:
        FileNotFoundError: If ``train_jsonl`` or ``eval_jsonl`` does not exist.
        ValueError: If training/evaluation inputs or thresholds fail validation.
        OSError: If writing artifacts to disk fails.
    """
    train_windows = load_clean_training_jsonl(train_jsonl) if train_jsonl is not None else None
    eval_windows = load_eval_jsonl(eval_jsonl) if eval_jsonl is not None else None

    detector, metrics = train_in_memory(
        seed=seed,
        anomaly_score_threshold=anomaly_score_threshold,
        min_top_ip_share=min_top_ip_share,
        train_windows=train_windows,
        eval_windows=eval_windows,
    )
    detector.save(model_path, baseline_stats_path)
    resolved_metrics_path = Path(eval_metrics_path)
    resolved_metrics_path.parent.mkdir(parents=True, exist_ok=True)
    resolved_metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return detector, metrics

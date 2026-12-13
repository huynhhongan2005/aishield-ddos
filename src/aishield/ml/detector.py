"""IsolationForest anomaly detector with frozen clean-baseline Z-score indicators."""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Annotated

import joblib
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PlainSerializer,
    field_validator,
    model_validator,
)
from sklearn.pipeline import Pipeline
from sklearn.utils.validation import check_is_fitted

from aishield.a2a.models import AttackType, SeverityLevel
from aishield.ml.classifier import DEFAULT_MIN_TOP_IP_SHARE, classify_attack
from aishield.ml.features import (
    FEATURE_NAMES,
    extract_feature_dict,
    feature_dict_to_vector,
    validate_finite_float,
    validate_unit_interval,
)
from aishield.telemetry.schemas import SourceStat, TelemetrySnapshot

DEFAULT_ANOMALY_SCORE_THRESHOLD = -0.05
DEFAULT_STD_FLOOR = 1e-3
LOW_SEVERITY_MARGIN = 0.05
MEDIUM_SEVERITY_MARGIN = 0.12
HIGH_SEVERITY_MARGIN = 0.22
SEVERITY_ROUND_DECIMALS = 12

FrozenFloatMapping = Annotated[
    Mapping[str, float],
    PlainSerializer(lambda m: dict(m), return_type=dict[str, float]),
]


def _validate_feature_mapping(field_name: str, raw: object) -> dict[str, float]:
    if not isinstance(raw, Mapping):
        raise ValueError(f"{field_name} must be a mapping of feature names to floats")
    expected_keys = set(FEATURE_NAMES)
    provided_keys = set(raw.keys())
    missing = expected_keys - provided_keys
    if missing:
        raise ValueError(f"{field_name} is missing required feature(s): {sorted(missing)}")
    extra = provided_keys - expected_keys
    if extra:
        raise ValueError(f"{field_name} contains unexpected feature(s): {sorted(extra)}")
    return {
        name: validate_finite_float(f"{field_name}[{name!r}]", raw[name])
        for name in FEATURE_NAMES
    }


class BaselineStats(BaseModel):
    """Frozen mean/std statistics computed strictly on clean baseline traffic."""

    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)

    feature_names: tuple[str, ...] = FEATURE_NAMES
    means: FrozenFloatMapping
    stds: FrozenFloatMapping

    @field_validator("means", "stds", mode="before")
    @classmethod
    def _coerce_strict_mapping(cls, value: object, info) -> Mapping[str, float]:
        return _validate_feature_mapping(info.field_name, value)

    @model_validator(mode="after")
    def _freeze_and_validate_baseline(self) -> BaselineStats:
        if self.feature_names != FEATURE_NAMES:
            raise ValueError(
                f"feature_names must match {FEATURE_NAMES!r}, got {self.feature_names!r}"
            )
        for name in FEATURE_NAMES:
            if self.stds[name] < 0.0:
                raise ValueError(f"stds[{name!r}] must be >= 0.0, got {self.stds[name]!r}")
        object.__setattr__(self, "means", MappingProxyType(dict(self.means)))
        object.__setattr__(self, "stds", MappingProxyType(dict(self.stds)))
        return self


class DetectionResult(BaseModel):
    """Structured output returned by LocalDDoSDetector.analyze(snapshot)."""

    model_config = ConfigDict(allow_inf_nan=False)

    is_anomaly: bool
    anomaly_score: float
    severity: SeverityLevel
    attack_type: AttackType
    deviations: dict[str, float] = Field(default_factory=dict)
    top_sources: list[SourceStat] = Field(default_factory=list)

    @field_validator("anomaly_score", mode="before")
    @classmethod
    def _check_score(cls, value: object) -> float:
        return validate_finite_float("anomaly_score", value)

    @field_validator("deviations", mode="before")
    @classmethod
    def _check_deviations(cls, value: object) -> dict[str, float]:
        if not isinstance(value, Mapping):
            raise ValueError("deviations must be a mapping of feature names to floats")
        return {
            str(k): validate_finite_float(f"deviations[{k!r}]", v) for k, v in value.items()
        }


def compute_baseline_deviations(
    feature_dict: Mapping[str, float],
    baseline: BaselineStats,
    *,
    std_floor: float = DEFAULT_STD_FLOOR,
) -> dict[str, float]:
    """Compute finite Z-score Baseline Deviation Indicators against frozen stats.

    Missing keys in ``feature_dict`` default to ``0.0``.

    Raises:
        ValueError: If ``std_floor <= 0``, any feature value is non-finite/bool,
            or the computed Z-score overflows float64.
    """
    floor = validate_finite_float("std_floor", std_floor)
    if floor <= 0.0:
        raise ValueError(f"std_floor must be > 0.0, got {std_floor!r}")

    deviations: dict[str, float] = {}
    for name in FEATURE_NAMES:
        raw_val = feature_dict.get(name, 0.0)
        val = validate_finite_float(name, raw_val)
        mean = float(baseline.means[name])
        raw_std = float(baseline.stds[name])
        effective_std = max(raw_std, floor)
        z_score = (val - mean) / effective_std
        if not math.isfinite(z_score):
            raise ValueError(
                f"Z-score for {name!r} overflowed to non-finite value ({z_score!r})"
            )
        deviations[name] = round(z_score, 4)
    return deviations


def score_to_severity(
    anomaly_score: float,
    threshold: float = DEFAULT_ANOMALY_SCORE_THRESHOLD,
) -> SeverityLevel:
    """Map an IsolationForest ``decision_function`` score to a discrete severity label.

    Raises:
        ValueError: If ``anomaly_score`` or ``threshold`` is non-finite or a ``bool``.
    """
    score = validate_finite_float("anomaly_score", anomaly_score)
    cutoff = validate_finite_float("threshold", threshold)
    if score >= cutoff:
        return "NORMAL"
    margin = round(cutoff - score, SEVERITY_ROUND_DECIMALS)
    if margin < LOW_SEVERITY_MARGIN:
        return "LOW"
    if margin < MEDIUM_SEVERITY_MARGIN:
        return "MEDIUM"
    if margin < HIGH_SEVERITY_MARGIN:
        return "HIGH"
    return "CRITICAL"


class LocalDDoSDetector:
    """Three-stage local detector: features -> IsolationForest + Z-score -> classifier."""

    def __init__(
        self,
        *,
        pipeline: Pipeline,
        baseline_stats: BaselineStats,
        anomaly_score_threshold: float = DEFAULT_ANOMALY_SCORE_THRESHOLD,
        min_top_ip_share: float = DEFAULT_MIN_TOP_IP_SHARE,
    ) -> None:
        """Initialize the detector with a fitted 6-feature sklearn Pipeline and baseline stats.

        Raises:
            TypeError: If ``pipeline`` is not a ``Pipeline`` with ``decision_function`` or
                ``baseline_stats`` is not a ``BaselineStats`` instance.
            sklearn.exceptions.NotFittedError: If ``pipeline`` has not been fitted.
            ValueError: If ``pipeline`` expects != 6 features or numeric thresholds are invalid.
        """
        if not isinstance(pipeline, Pipeline):
            raise TypeError(f"pipeline must be a sklearn Pipeline, got {type(pipeline).__name__}")
        check_is_fitted(pipeline)
        if not callable(getattr(pipeline, "decision_function", None)):
            raise TypeError("pipeline must expose a callable decision_function")
        n_features_in = getattr(pipeline, "n_features_in_", None)
        if n_features_in is not None and n_features_in != len(FEATURE_NAMES):
            raise ValueError(
                f"pipeline expects {n_features_in} features, expected {len(FEATURE_NAMES)}"
            )
        if not isinstance(baseline_stats, BaselineStats):
            raise TypeError(
                "baseline_stats must be a BaselineStats instance, "
                f"got {type(baseline_stats).__name__}"
            )
        threshold = validate_finite_float("anomaly_score_threshold", anomaly_score_threshold)
        share_threshold = validate_unit_interval("min_top_ip_share", min_top_ip_share)

        self.pipeline = pipeline
        self.baseline_stats = baseline_stats
        self.anomaly_score_threshold = threshold
        self.min_top_ip_share = share_threshold

    def analyze(self, snapshot: TelemetrySnapshot) -> DetectionResult:
        """Score a TelemetrySnapshot without mutating the frozen baseline stats."""
        feature_dict = extract_feature_dict(snapshot)
        vector = feature_dict_to_vector(feature_dict).reshape(1, -1)
        score = validate_finite_float(
            "anomaly_score", float(self.pipeline.decision_function(vector)[0])
        )
        raw_is_anomaly = score < self.anomaly_score_threshold
        attack_type = classify_attack(
            raw_is_anomaly,
            snapshot,
            min_top_ip_share=self.min_top_ip_share,
        )
        is_anomaly = raw_is_anomaly and attack_type != "NORMAL"
        severity = (
            score_to_severity(score, self.anomaly_score_threshold) if is_anomaly else "NORMAL"
        )
        deviations = compute_baseline_deviations(feature_dict, self.baseline_stats)
        return DetectionResult(
            is_anomaly=is_anomaly,
            anomaly_score=score,
            severity=severity,
            attack_type=attack_type,
            deviations=deviations,
            top_sources=list(snapshot.network.top_sources),
        )

    def save(self, model_path: Path | str, baseline_stats_path: Path | str) -> None:
        """Persist the sklearn Pipeline and frozen baseline statistics to disk."""
        resolved_model_path = Path(model_path)
        resolved_stats_path = Path(baseline_stats_path)
        resolved_model_path.parent.mkdir(parents=True, exist_ok=True)
        resolved_stats_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.pipeline, resolved_model_path)
        resolved_stats_path.write_text(
            json.dumps(self.baseline_stats.model_dump(mode="json"), indent=2),
            encoding="utf-8",
        )

    @classmethod
    def load(
        cls,
        model_path: Path | str,
        baseline_stats_path: Path | str,
        *,
        anomaly_score_threshold: float = DEFAULT_ANOMALY_SCORE_THRESHOLD,
        min_top_ip_share: float = DEFAULT_MIN_TOP_IP_SHARE,
    ) -> LocalDDoSDetector:
        """Load a persisted LocalDDoSDetector from trusted local joblib and JSON artifacts.

        Note:
            Uses ``joblib.load`` (pickle deserialization); only load trusted local artifacts.

        Raises:
            FileNotFoundError: If ``model_path`` or ``baseline_stats_path`` does not exist.
            json.JSONDecodeError: If ``baseline_stats_path`` contains invalid JSON.
            TypeError: If the loaded object is not a valid fitted sklearn ``Pipeline``.
            ValueError: If stats or thresholds fail validation.
        """
        resolved_model_path = Path(model_path)
        resolved_stats_path = Path(baseline_stats_path)
        if not resolved_stats_path.is_file():
            raise FileNotFoundError(f"Baseline stats file not found: {resolved_stats_path}")
        if not resolved_model_path.is_file():
            raise FileNotFoundError(f"Model file not found: {resolved_model_path}")

        raw_stats = json.loads(resolved_stats_path.read_text(encoding="utf-8"))
        baseline = BaselineStats.model_validate(raw_stats)
        pipeline = joblib.load(resolved_model_path)
        return cls(
            pipeline=pipeline,
            baseline_stats=baseline,
            anomaly_score_threshold=anomaly_score_threshold,
            min_top_ip_share=min_top_ip_share,
        )

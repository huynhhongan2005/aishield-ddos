"""Local ML anomaly detection, frozen-baseline indicators, and attack classification."""

from __future__ import annotations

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
    generate_heldout_eval_windows,
    load_clean_training_jsonl,
    load_eval_jsonl,
    train_and_export,
    train_in_memory,
)

__all__ = [
    "FEATURE_NAMES",
    "BaselineStats",
    "DetectionResult",
    "LabeledScenarioWindow",
    "LocalDDoSDetector",
    "classify_attack",
    "compute_baseline_deviations",
    "evaluate_models",
    "extract_feature_dict",
    "extract_feature_vector",
    "generate_clean_training_windows",
    "generate_heldout_eval_windows",
    "load_clean_training_jsonl",
    "load_eval_jsonl",
    "score_to_severity",
    "train_and_export",
    "train_in_memory",
]

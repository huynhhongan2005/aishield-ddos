"""Train the local IsolationForest DDoS detector and export evaluation metrics."""

from __future__ import annotations

import argparse
from pathlib import Path

from aishield.config import PROJECT_ROOT, AppSettings, load_policies, load_settings
from aishield.logging_config import get_logger
from aishield.ml.classifier import DEFAULT_MIN_TOP_IP_SHARE
from aishield.ml.trainer import train_and_export

logger = get_logger("aishield.scripts.train_ml_model")


def build_parser(settings: AppSettings | None = None) -> argparse.ArgumentParser:
    """Build CLI parser with defaults from config/settings.yaml."""
    resolved_settings = settings or load_settings()
    parser = argparse.ArgumentParser(description="Train AIShield Local ML DDoS Detector")
    parser.add_argument(
        "--model-path",
        type=Path,
        default=PROJECT_ROOT / resolved_settings.ml.model_path,
    )
    parser.add_argument(
        "--baseline-stats-path",
        type=Path,
        default=PROJECT_ROOT / resolved_settings.ml.baseline_stats_path,
    )
    parser.add_argument(
        "--eval-metrics-path",
        type=Path,
        default=PROJECT_ROOT / resolved_settings.ml.eval_metrics_path,
    )
    parser.add_argument(
        "--train-jsonl",
        type=Path,
        default=None,
        help="Optional clean TelemetrySnapshot JSONL file for real-lab training.",
    )
    parser.add_argument(
        "--eval-jsonl",
        type=Path,
        default=None,
        help="Optional labeled scenario JSONL file for real-lab evaluation.",
    )
    parser.add_argument("--seed", type=int, default=42)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Train the local IsolationForest model and export artifacts + benchmark metrics."""
    settings = load_settings()
    args = build_parser(settings).parse_args(argv)
    policies = load_policies()

    min_share = DEFAULT_MIN_TOP_IP_SHARE
    for rule in policies.policies:
        if rule.attack_type == "HTTP_FLOOD" and rule.min_top_ip_share is not None:
            min_share = rule.min_top_ip_share
            break

    try:
        _detector, metrics = train_and_export(
            model_path=args.model_path,
            baseline_stats_path=args.baseline_stats_path,
            eval_metrics_path=args.eval_metrics_path,
            seed=args.seed,
            anomaly_score_threshold=settings.ml.anomaly_score_threshold,
            min_top_ip_share=min_share,
            train_jsonl=args.train_jsonl,
            eval_jsonl=args.eval_jsonl,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        logger.error("Failed to train/export ML detector: %s", exc)
        return 1

    iforest = metrics["models"]["isolation_forest"]
    logger.info(
        "Trained IsolationForest F1=%.4f Precision=%.4f Recall=%.4f FPR=%.4f -> %s",
        iforest["f1"],
        iforest["precision"],
        iforest["recall"],
        iforest["fpr"],
        args.model_path,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

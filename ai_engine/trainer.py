"""
ai_engine/trainer.py

Orchestrates: dataset loading -> feature extraction -> train/test split ->
model fitting -> evaluation -> artifact persistence (model, label encoder,
feature manifest, anomaly baseline stats).

Run directly:
    python -m ai_engine.trainer
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Tuple

import numpy as np
import pandas as pd
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split

sys.path.append(str(Path(__file__).resolve().parent.parent))

from ai_engine.classifier import SentinelClassifier  # noqa: E402
from ai_engine.feature_builder import FeatureBuilder, RawRequest  # noqa: E402
from configs.config_loader import get_config  # noqa: E402


_GENERIC_HEADER_NAMES = [
    "Accept", "Accept-Language", "Accept-Encoding", "Referer",
    "Connection", "Cache-Control", "X-Requested-With",
]


def _row_to_raw_request(row: pd.Series) -> RawRequest:
    user_agent = str(row.get("user_agent", "") or "")
    headers = {"User-Agent": user_agent} if user_agent else {}

    # header_count is stored in the dataset as the *total* header count
    # (including User-Agent). Pad out with generic placeholder header names
    # so the feature builder's header_count feature matches what was
    # recorded at data-generation time.
    target_count = int(row.get("header_count", len(headers)) or len(headers))
    remaining = max(0, target_count - len(headers))
    for name in _GENERIC_HEADER_NAMES[:remaining]:
        headers[name] = "1"

    return RawRequest(
        method=str(row.get("method", "GET")),
        path=str(row.get("path", "/")),
        query_string=str(row.get("query_string", "") or ""),
        headers=headers,
        cookies={},
        body=str(row.get("body", "") or ""),
    )


def build_feature_matrix(df: pd.DataFrame, builder: FeatureBuilder) -> Tuple[np.ndarray, List[str]]:
    vectors = [builder.to_vector(_row_to_raw_request(row)) for _, row in df.iterrows()]
    return np.array(vectors, dtype=float), builder.feature_names


def compute_anomaly_baseline(X: np.ndarray, feature_names: List[str], benign_mask: np.ndarray) -> dict:
    """Mean/std per feature computed ONLY over benign traffic. Used later by
    detection/anomaly.py to flag statistical deviation from normal behaviour."""
    benign_X = X[benign_mask]
    means = benign_X.mean(axis=0)
    stds = benign_X.std(axis=0)
    stds[stds == 0] = 1e-6  # avoid divide-by-zero for constant features
    return {
        "feature_order": feature_names,
        "mean": means.tolist(),
        "std": stds.tolist(),
    }


def main(dataset_path: str | None = None) -> None:
    cfg = get_config().data

    dataset_file = Path(dataset_path) if dataset_path else get_config().resolve_path(
        cfg.paths.synthetic_dataset_file
    )
    if not dataset_file.exists():
        raise FileNotFoundError(
            f"Dataset not found at {dataset_file}. Run "
            "`python -m datasets.generate_synthetic_dataset` first."
        )

    print(f"[trainer] loading dataset: {dataset_file}")
    df = pd.read_csv(dataset_file).fillna("")

    builder = FeatureBuilder()
    print(f"[trainer] extracting {len(builder.feature_names)} features for {len(df)} rows ...")
    X, feature_names = build_feature_matrix(df, builder)
    y = df["label"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y,
        test_size=cfg.model.test_size,
        random_state=cfg.model.random_state,
        stratify=y,
    )

    print(f"[trainer] training algorithm: {cfg.model.algorithm}")
    clf = SentinelClassifier(algorithm=cfg.model.algorithm, random_state=cfg.model.random_state)
    clf.fit(X_train, y_train)

    y_pred = clf.predict_label(X_test)
    print("\n[trainer] evaluation report (held-out test set):")
    print(classification_report(y_test, y_pred, zero_division=0))

    model_dir = get_config().resolve_path(cfg.paths.model_dir)
    model_dir.mkdir(parents=True, exist_ok=True)

    model_path = get_config().resolve_path(cfg.paths.active_model_file)
    encoder_path = get_config().resolve_path(cfg.paths.label_encoder_file)
    manifest_path = get_config().resolve_path(cfg.paths.feature_manifest_file)
    baseline_path = get_config().resolve_path(cfg.paths.baseline_stats_file)

    clf.save(model_path, encoder_path)

    manifest = {
        "feature_order": feature_names,
        "algorithm": clf.algorithm,
        "classes": clf.classes(),
        "n_train_samples": int(len(X_train)),
        "n_test_samples": int(len(X_test)),
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    benign_mask = (y == "benign")
    baseline = compute_anomaly_baseline(X, feature_names, benign_mask)
    baseline_path.write_text(json.dumps(baseline, indent=2), encoding="utf-8")

    print(f"\n[trainer] model saved to      {model_path}")
    print(f"[trainer] encoder saved to    {encoder_path}")
    print(f"[trainer] manifest saved to   {manifest_path}")
    print(f"[trainer] baseline saved to   {baseline_path}")
    print("[trainer] done.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train the SentinelAI-WAF classifier.")
    parser.add_argument("--dataset", type=str, default=None, help="Path to a custom training CSV.")
    args = parser.parse_args()
    main(dataset_path=args.dataset)

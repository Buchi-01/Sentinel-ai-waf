"""
detection/anomaly.py

Lightweight statistical anomaly detector. Rather than a second heavy ML
model, this uses a z-score deviation against a benign-traffic baseline
(mean/std per feature, computed once at training time by
ai_engine.trainer.compute_anomaly_baseline and stored in
models/anomaly_baseline.json). This gives SentinelAI-WAF a fast, always-on
"does this look statistically unusual?" signal that is independent of the
classifier -- useful for catching novel attack variants the classifier
was never trained on.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import List, Optional

import numpy as np

from ai_engine.feature_builder import FeatureBuilder, RawRequest
from configs.config_loader import get_config


class AnomalyResult:
    def __init__(self, score: float, top_deviant_features: List[str]):
        self.score = score
        self.top_deviant_features = top_deviant_features

    def to_dict(self) -> dict:
        return {"anomaly_score": round(self.score, 2), "top_deviant_features": self.top_deviant_features}


class AnomalyDetector:
    """Z-score based behavioural anomaly scorer, 0-100 scale."""

    def __init__(self) -> None:
        cfg = get_config().data
        baseline_path = get_config().resolve_path(cfg.paths.baseline_stats_file)
        self.builder = FeatureBuilder()
        self._loaded = False

        if baseline_path.exists():
            baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
            self.feature_order = baseline["feature_order"]
            self.mean = np.array(baseline["mean"], dtype=float)
            self.std = np.array(baseline["std"], dtype=float)
            self._loaded = True
        else:
            # Safe no-op fallback until the model/baseline has been trained.
            self.feature_order = self.builder.feature_names
            self.mean = np.zeros(len(self.feature_order))
            self.std = np.ones(len(self.feature_order))

    def evaluate(self, request: RawRequest) -> AnomalyResult:
        vector = np.array(self.builder.to_vector(request), dtype=float)
        z_scores = np.abs((vector - self.mean) / self.std)

        # Average absolute z-score, capped and rescaled onto a 0-100 range.
        # A z-score of ~6 or higher across the board is treated as maximally anomalous.
        raw_score = float(np.clip(z_scores.mean() / 6.0, 0.0, 1.0) * 100)

        top_idx = np.argsort(z_scores)[::-1][:3]
        top_features = [self.feature_order[i] for i in top_idx if z_scores[i] > 2.0]

        return AnomalyResult(score=raw_score, top_deviant_features=top_features)

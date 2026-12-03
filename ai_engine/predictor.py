"""
ai_engine/predictor.py

Inference-time wrapper: loads the trained artifacts once at process startup
and exposes a single `predict(raw_request)` call that the API middleware
uses on every incoming request. Kept deliberately separate from trainer.py
so the FastAPI process never needs scikit-learn's training-only code paths
imported at request time.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional

import numpy as np

from ai_engine.classifier import SentinelClassifier
from ai_engine.feature_builder import FeatureBuilder, RawRequest
from configs.config_loader import get_config


class PredictionResult:
    def __init__(self, predicted_class: str, confidence: float, class_probabilities: Dict[str, float]):
        self.predicted_class = predicted_class
        self.confidence = confidence
        self.class_probabilities = class_probabilities

    @property
    def is_malicious(self) -> bool:
        return self.predicted_class != "benign"

    def to_dict(self) -> dict:
        return {
            "predicted_class": self.predicted_class,
            "confidence": round(self.confidence, 4),
            "class_probabilities": {k: round(v, 4) for k, v in self.class_probabilities.items()},
        }


class SentinelPredictor:
    """Singleton-style loader for the active model + supporting artifacts."""

    def __init__(self) -> None:
        cfg = get_config().data
        model_path = get_config().resolve_path(cfg.paths.active_model_file)
        encoder_path = get_config().resolve_path(cfg.paths.label_encoder_file)
        manifest_path = get_config().resolve_path(cfg.paths.feature_manifest_file)

        if not (model_path.exists() and encoder_path.exists()):
            raise FileNotFoundError(
                "No trained model found. Run `python -m ai_engine.trainer` first "
                f"(expected {model_path})."
            )

        self.builder = FeatureBuilder()
        self.classifier = SentinelClassifier.load(model_path, encoder_path, algorithm=cfg.model.algorithm)

        if manifest_path.exists():
            self.manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        else:
            self.manifest = {"feature_order": self.builder.feature_names}

    def predict(self, request: RawRequest) -> PredictionResult:
        vector = np.array([self.builder.to_vector(request)], dtype=float)
        probs = self.classifier.predict_proba(vector)[0]
        classes = self.classifier.classes()
        class_probabilities = {cls: float(p) for cls, p in zip(classes, probs)}
        best_idx = int(np.argmax(probs))
        return PredictionResult(
            predicted_class=classes[best_idx],
            confidence=float(probs[best_idx]),
            class_probabilities=class_probabilities,
        )

    def feature_vector(self, request: RawRequest) -> List[float]:
        return self.builder.to_vector(request)


_predictor_instance: Optional[SentinelPredictor] = None


def get_predictor() -> SentinelPredictor:
    """Lazily instantiate and cache the predictor for the lifetime of the process."""
    global _predictor_instance
    if _predictor_instance is None:
        _predictor_instance = SentinelPredictor()
    return _predictor_instance

"""
ai_engine/classifier.py

Thin, swappable wrapper around the underlying gradient-boosted model. Keeping
this separate from trainer.py / predictor.py means the rest of the codebase
never needs to know whether LightGBM or a scikit-learn fallback is being
used underneath.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Sequence

import joblib
import numpy as np

try:
    import lightgbm as lgb
    LIGHTGBM_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only when lgb is missing
    LIGHTGBM_AVAILABLE = False

from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder


class SentinelClassifier:
    """Wraps a multiclass model + label encoder behind a single, stable API."""

    def __init__(self, algorithm: str = "lightgbm", random_state: int = 42) -> None:
        self.algorithm = algorithm if LIGHTGBM_AVAILABLE else "random_forest"
        self.random_state = random_state
        self.label_encoder = LabelEncoder()
        self.model = self._build_model()
        self._is_fitted = False

    def _build_model(self):
        if self.algorithm == "lightgbm":
            return lgb.LGBMClassifier(
                n_estimators=300,
                learning_rate=0.05,
                max_depth=-1,
                num_leaves=31,
                objective="multiclass",
                random_state=self.random_state,
                verbosity=-1,
            )
        # Fallback keeps the project fully runnable even if lightgbm's
        # native binary wheel can't be installed in a given environment.
        return RandomForestClassifier(
            n_estimators=400,
            max_depth=None,
            random_state=self.random_state,
            n_jobs=-1,
            class_weight="balanced",
        )

    def fit(self, X: np.ndarray, y_labels: Sequence[str]) -> "SentinelClassifier":
        y_encoded = self.label_encoder.fit_transform(list(y_labels))
        self.model.fit(X, y_encoded)
        self._is_fitted = True
        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        if not self._is_fitted:
            raise RuntimeError("SentinelClassifier.fit() must be called before inference.")
        return self.model.predict_proba(X)

    def predict_label(self, X: np.ndarray) -> List[str]:
        probs = self.predict_proba(X)
        idx = np.argmax(probs, axis=1)
        return list(self.label_encoder.inverse_transform(idx))

    def classes(self) -> List[str]:
        return list(self.label_encoder.classes_)

    def save(self, model_path: str | Path, encoder_path: str | Path) -> None:
        joblib.dump(self.model, model_path)
        joblib.dump(self.label_encoder, encoder_path)

    @classmethod
    def load(cls, model_path: str | Path, encoder_path: str | Path, algorithm: str = "lightgbm") -> "SentinelClassifier":
        instance = cls(algorithm=algorithm)
        instance.model = joblib.load(model_path)
        instance.label_encoder = joblib.load(encoder_path)
        instance._is_fitted = True
        return instance

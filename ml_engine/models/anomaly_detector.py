"""
PIDDS - Isolation Forest Anomaly Detector
Unsupervised ML model that learns what normal traffic looks like
and scores deviations. No labeled data required.
Higher score = more anomalous = more dangerous.
"""

import os
import logging
import numpy as np
import joblib
from datetime import datetime
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from ml_engine.features.extractor import FeatureExtractor, FEATURE_DIM
from capture.core.ip_profile import IPProfile

logger = logging.getLogger(__name__)

MODEL_DIR   = "ml_engine/models/saved"
MODEL_PATH  = f"{MODEL_DIR}/isolation_forest.joblib"
SCALER_PATH = f"{MODEL_DIR}/scaler.joblib"
META_PATH   = f"{MODEL_DIR}/meta.joblib"


class AnomalyDetector:

    def __init__(self):
        self.extractor          = FeatureExtractor()
        self.model              = None
        self.scaler             = None
        self.is_trained         = False
        self.training_samples   = 0
        self.trained_at         = None
        self._score_min         = -0.5
        self._score_max         =  0.0

    def train(self, profiles: list, contamination: float = 0.1) -> dict:
        if len(profiles) < 10:
            raise ValueError(f"Need at least 10 profiles. Got {len(profiles)}.")

        X           = self.extractor.extract_batch(profiles)
        self.scaler = StandardScaler()
        X_scaled    = self.scaler.fit_transform(X)

        self.model  = IsolationForest(
            n_estimators    = 200,
            max_samples     = "auto",
            contamination   = contamination,
            max_features    = 1.0,
            bootstrap       = False,
            random_state    = 42,
            n_jobs          = -1,
        )
        self.model.fit(X_scaled)

        # Store training score bounds for consistent single-sample normalization
        training_raw        = self.model.score_samples(X_scaled)
        self._score_min     = float(training_raw.min())
        self._score_max     = float(training_raw.max())

        self.is_trained         = True
        self.training_samples   = len(profiles)
        self.trained_at         = datetime.utcnow()

        scores = self._normalize_scores(training_raw)

        return {
            "samples":          len(profiles),
            "features":         FEATURE_DIM,
            "contamination":    contamination,
            "score_mean":       float(np.mean(scores)),
            "score_std":        float(np.std(scores)),
            "score_p95":        float(np.percentile(scores, 95)),
            "trained_at":       self.trained_at.isoformat(),
        }

    def score(self, profile) -> float:
        if not self.is_trained:
            return profile.anomaly_score
        features    = self.extractor.extract(profile).reshape(1, -1)
        X_scaled    = self.scaler.transform(features)
        raw         = self.model.score_samples(X_scaled)
        return float(self._normalize_scores(raw)[0])

    def score_batch(self, profiles: list) -> np.ndarray:
        if not self.is_trained:
            return np.array([p.anomaly_score for p in profiles])
        X           = self.extractor.extract_batch(profiles)
        X_scaled    = self.scaler.transform(X)
        raw         = self.model.score_samples(X_scaled)
        return self._normalize_scores(raw)

    def save(self) -> bool:
        if not self.is_trained:
            return False
        os.makedirs(MODEL_DIR, exist_ok=True)
        joblib.dump(self.model,  MODEL_PATH)
        joblib.dump(self.scaler, SCALER_PATH)
        joblib.dump({
            "training_samples": self.training_samples,
            "trained_at":       self.trained_at,
            "feature_dim":      FEATURE_DIM,
            "score_min":        self._score_min,
            "score_max":        self._score_max,
        }, META_PATH)
        return True

    def load(self) -> bool:
        if not all(os.path.exists(p) for p in [MODEL_PATH, SCALER_PATH, META_PATH]):
            return False
        self.model          = joblib.load(MODEL_PATH)
        self.scaler         = joblib.load(SCALER_PATH)
        meta                = joblib.load(META_PATH)
        self.training_samples   = meta["training_samples"]
        self.trained_at         = meta["trained_at"]
        self._score_min         = meta.get("score_min", -0.5)
        self._score_max         = meta.get("score_max",  0.0)
        self.is_trained         = True
        return True

    def _normalize_scores(self, raw_scores: np.ndarray) -> np.ndarray:
        """
        Normalize using training distribution bounds.
        Isolation Forest: more negative = more anomalous.
        We flip so 1.0 = most anomalous.
        """
        flipped = -raw_scores
        min_val = -self._score_max
        max_val = -self._score_min
        if max_val == min_val:
            return np.zeros_like(flipped)
        normalized = (flipped - min_val) / (max_val - min_val)
        return np.clip(normalized, 0.0, 1.0)

    @property
    def status(self) -> dict:
        return {
            "is_trained":       self.is_trained,
            "training_samples": self.training_samples,
            "trained_at":       self.trained_at.isoformat() if self.trained_at else None,
            "model_exists":     os.path.exists(MODEL_PATH),
        }

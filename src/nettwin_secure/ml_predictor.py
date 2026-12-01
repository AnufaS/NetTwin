"""
NetTwin Secure - Machine Learning Predictor
Loads persisted scikit-learn models and generates inference predictions
for candidate network digital twins. Never overrides mandatory security rules.
"""

import os
import json
from dataclasses import dataclass
from typing import Dict, Any, Optional
import joblib
import pandas as pd
from .network_model import NetworkDigitalTwin
from .feature_extractor import FeatureExtractor


@dataclass
class MLPredictionResult:
    is_safe_predicted: bool
    safety_confidence: float
    predicted_latency: float
    predicted_availability: float
    model_version: str = "NetTwin-RF-GB-v1.0"
    models_available: bool = True


class MLPredictor:
    """
    Applies trained models for forward inference.
    If models are not found, reports gracefully without crashing.
    """

    def __init__(self, models_dir: str):
        self.models_dir = models_dir
        self.clf = None
        self.reg_lat = None
        self.reg_avail = None
        self.metadata = {}
        self.load_models()

    def load_models(self) -> bool:
        clf_path = os.path.join(self.models_dir, "safety_classifier.joblib")
        lat_path = os.path.join(self.models_dir, "latency_regressor.joblib")
        avail_path = os.path.join(self.models_dir, "availability_regressor.joblib")
        meta_path = os.path.join(self.models_dir, "evaluation_metadata.json")

        if os.path.exists(clf_path) and os.path.exists(lat_path) and os.path.exists(avail_path):
            try:
                self.clf = joblib.load(clf_path)
                self.reg_lat = joblib.load(lat_path)
                self.reg_avail = joblib.load(avail_path)
                if os.path.exists(meta_path):
                    with open(meta_path, "r", encoding="utf-8") as f:
                        self.metadata = json.load(f)
                return True
            except Exception:
                return False
        return False

    @property
    def is_available(self) -> bool:
        return (self.clf is not None and self.reg_lat is not None and self.reg_avail is not None)

    def predict(self, twin: NetworkDigitalTwin) -> MLPredictionResult:
        if not self.is_available:
            return MLPredictionResult(
                is_safe_predicted=False,
                safety_confidence=0.0,
                predicted_latency=999.0,
                predicted_availability=0.0,
                models_available=False
            )

        features = FeatureExtractor.extract_features(twin)
        df_feat = pd.DataFrame([features])
        feat_cols = self.metadata.get("feature_names", FeatureExtractor.FEATURE_NAMES)
        # align columns
        df_feat = df_feat[[col for col in feat_cols if col in df_feat.columns]]

        # Safety prediction
        safe_prob = self.clf.predict_proba(df_feat)[0]
        # probability of safe class (1)
        prob_safe = float(safe_prob[1]) if len(safe_prob) > 1 else float(safe_prob[0])
        pred_safe = bool(self.clf.predict(df_feat)[0] == 1)

        pred_lat = float(self.reg_lat.predict(df_feat)[0])
        pred_avail = float(self.reg_avail.predict(df_feat)[0])

        return MLPredictionResult(
            is_safe_predicted=pred_safe,
            safety_confidence=round(prob_safe, 4),
            predicted_latency=round(pred_lat, 2),
            predicted_availability=round(pred_avail, 4),
            models_available=True
        )

"""
NetTwin Secure - Machine Learning Trainer
Trains Random Forest Classifier (safety prediction), Random Forest Regressor (latency prediction),
and Gradient Boosting Regressor (availability prediction). Evaluates metrics without hardcoding.
"""

import os
import json
from typing import Dict, Any, Tuple
import joblib
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier, RandomForestRegressor, GradientBoostingRegressor
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, mean_absolute_error, mean_squared_error, r2_score
)
from .feature_extractor import FeatureExtractor


class MLTrainer:
    """
    Trains and validates production-grade scikit-learn models for:
    1. Configuration Safety Classification (is_safe)
    2. Network Latency Regression (modeled_latency)
    3. Availability/Disruption Regression (modeled_availability)
    """

    def __init__(self, models_dir: str, random_seed: int = 42):
        self.models_dir = models_dir
        self.random_seed = random_seed
        os.makedirs(self.models_dir, exist_ok=True)

    def train_models(self, df: pd.DataFrame, test_size: float = 0.25) -> Dict[str, Any]:
        """
        Trains models on DataFrame and returns comprehensive evaluation metrics.
        Persists artifacts (.joblib) to models directory.
        """
        feature_cols = [c for c in FeatureExtractor.FEATURE_NAMES if c in df.columns]

        X = df[feature_cols]
        y_safe = df["is_safe"]
        y_lat = df["modeled_latency"]
        y_avail = df["modeled_availability"]

        # One shared split so every model sees the same rows with matching labels.
        stratify = y_safe if y_safe.nunique() > 1 and y_safe.value_counts().min() >= 2 else None
        X_train, X_test, y_s_train, y_s_test, y_l_train, y_l_test, y_a_train, y_a_test = train_test_split(
            X, y_safe, y_lat, y_avail,
            test_size=test_size, random_state=self.random_seed, stratify=stratify
        )

        # 1. Classification: Safety Model
        clf = RandomForestClassifier(n_estimators=100, max_depth=8, random_state=self.random_seed)
        clf.fit(X_train, y_s_train)
        y_s_pred = clf.predict(X_test)

        acc = float(accuracy_score(y_s_test, y_s_pred))
        prec = float(precision_score(y_s_test, y_s_pred, zero_division=0))
        rec = float(recall_score(y_s_test, y_s_pred, zero_division=0))
        f1 = float(f1_score(y_s_test, y_s_pred, zero_division=0))
        cm = confusion_matrix(y_s_test, y_s_pred).tolist()

        # 2. Regression: Latency Model
        reg_lat = RandomForestRegressor(n_estimators=100, max_depth=8, random_state=self.random_seed)
        reg_lat.fit(X_train, y_l_train)
        y_l_pred = reg_lat.predict(X_test)

        lat_mae = float(mean_absolute_error(y_l_test, y_l_pred))
        lat_rmse = float(np.sqrt(mean_squared_error(y_l_test, y_l_pred)))
        lat_r2 = float(r2_score(y_l_test, y_l_pred))

        # 3. Regression: Availability Model
        reg_avail = GradientBoostingRegressor(n_estimators=100, max_depth=6, random_state=self.random_seed)
        reg_avail.fit(X_train, y_a_train)
        y_a_pred = reg_avail.predict(X_test)

        avail_mae = float(mean_absolute_error(y_a_test, y_a_pred))
        avail_rmse = float(np.sqrt(mean_squared_error(y_a_test, y_a_pred)))
        avail_r2 = float(r2_score(y_a_test, y_a_pred))

        # Persist trained models and metadata
        joblib.dump(clf, os.path.join(self.models_dir, "safety_classifier.joblib"))
        joblib.dump(reg_lat, os.path.join(self.models_dir, "latency_regressor.joblib"))
        joblib.dump(reg_avail, os.path.join(self.models_dir, "availability_regressor.joblib"))

        metadata = {
            "feature_names": feature_cols,
            "train_samples": int(len(X_train)),
            "test_samples": int(len(X_test)),
            "classification_metrics": {
                "accuracy": round(acc, 4),
                "precision": round(prec, 4),
                "recall": round(rec, 4),
                "f1_score": round(f1, 4),
                "confusion_matrix": cm
            },
            "latency_metrics": {
                "mae": round(lat_mae, 4),
                "rmse": round(lat_rmse, 4),
                "r2_score": round(lat_r2, 4)
            },
            "availability_metrics": {
                "mae": round(avail_mae, 4),
                "rmse": round(avail_rmse, 4),
                "r2_score": round(avail_r2, 4)
            }
        }

        with open(os.path.join(self.models_dir, "evaluation_metadata.json"), "w", encoding="utf-8") as f:
            json.dump(metadata, f, indent=2)

        return metadata

#!/usr/bin/env python3
"""
Script to evaluate trained ML models and display performance metrics.
"""

import sys
import os
import json

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from nettwin_secure.settings import MODELS_DIR


def main():
    meta_path = os.path.join(str(MODELS_DIR), "evaluation_metadata.json")
    if not os.path.exists(meta_path):
        print(f"[-] No model evaluation metadata found at: {meta_path}")
        print("    Please run 'python scripts/train_models.py' first.")
        sys.exit(1)

    with open(meta_path, "r", encoding="utf-8") as f:
        meta = json.load(f)

    print("=" * 60)
    print("      NETTWIN SECURE — ML MODEL EVALUATION REPORT")
    print("=" * 60)
    print(f"Features:      {', '.join(meta['feature_names'])}")
    print(f"Split:         {meta['train_samples']} Train samples | {meta['test_samples']} Test samples")
    print("-" * 60)
    print("1. SAFETY CLASSIFICATION (Random Forest)")
    c = meta["classification_metrics"]
    print(f"   Accuracy:         {c['accuracy']*100:.2f}%")
    print(f"   Precision:        {c['precision']:.4f}")
    print(f"   Recall:           {c['recall']:.4f}")
    print(f"   F1-Score:         {c['f1_score']:.4f}")
    print(f"   Confusion Matrix: {c['confusion_matrix']}")
    print("-" * 60)
    print("2. LATENCY REGRESSION (Random Forest Regressor)")
    l = meta["latency_metrics"]
    print(f"   MAE:              {l['mae']:.2f} ms")
    print(f"   RMSE:             {l['rmse']:.2f} ms")
    print(f"   R² Score:         {l['r2_score']:.4f}")
    print("-" * 60)
    print("3. AVAILABILITY REGRESSION (Gradient Boosting)")
    a = meta["availability_metrics"]
    print(f"   MAE:              {a['mae']:.4f}")
    print(f"   RMSE:             {a['rmse']:.4f}")
    print(f"   R² Score:         {a['r2_score']:.4f}")
    print("=" * 60)


if __name__ == "__main__":
    main()

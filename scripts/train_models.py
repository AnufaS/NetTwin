#!/usr/bin/env python3
"""
Script to train classification and regression machine learning models.
"""

import sys
import os
import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from nettwin_secure.settings import DATA_DIR, MODELS_DIR, DEFAULT_NETWORK_PATH
from nettwin_secure.network_model import NetworkDigitalTwin
from nettwin_secure.dataset_generator import DatasetGenerator
from nettwin_secure.ml_trainer import MLTrainer


def main():
    csv_path = os.path.join(str(DATA_DIR), "nettwin_dataset.csv")
    if not os.path.exists(csv_path):
        print("[*] Dataset not found. Generating now...")
        twin = NetworkDigitalTwin.load_from_yaml(str(DEFAULT_NETWORK_PATH))
        gen = DatasetGenerator(twin)
        df = gen.generate_dataset(num_samples=120, output_csv_path=csv_path)
    else:
        df = pd.read_csv(csv_path)

    print(f"[*] Training ML models using dataset with {len(df)} samples...")
    trainer = MLTrainer(str(MODELS_DIR))
    meta = trainer.train_models(df)

    print("\n[+] Training Complete!")
    print(f"    - Classifier Accuracy: {meta['classification_metrics']['accuracy']*100:.2f}% (F1: {meta['classification_metrics']['f1_score']:.4f})")
    print(f"    - Latency Regressor MAE: {meta['latency_metrics']['mae']:.2f} ms")
    print(f"    - Availability Regressor MAE: {meta['availability_metrics']['mae']:.4f}")
    print(f"[+] Models saved in: {MODELS_DIR}")


if __name__ == "__main__":
    main()

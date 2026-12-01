#!/usr/bin/env python3
"""
Script to generate labeled synthetic network configuration dataset.
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from nettwin_secure.settings import DEFAULT_NETWORK_PATH, DATA_DIR
from nettwin_secure.network_model import NetworkDigitalTwin
from nettwin_secure.dataset_generator import DatasetGenerator


def main():
    print("[*] Loading base digital twin...")
    twin = NetworkDigitalTwin.load_from_yaml(str(DEFAULT_NETWORK_PATH))
    csv_out = os.path.join(str(DATA_DIR), "nettwin_dataset.csv")

    print(f"[*] Generating reproducible dataset (120 configurations)...")
    generator = DatasetGenerator(twin, random_seed=1337)
    df = generator.generate_dataset(num_samples=120, output_csv_path=csv_out)

    print(f"[+] Dataset generated successfully with {len(df)} samples.")
    print(f"[+] Saved to: {csv_out}")


if __name__ == "__main__":
    main()

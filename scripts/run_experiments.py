#!/usr/bin/env python3
"""
Script to execute the 3-approach comparative research experiments:
  Approach A: Deterministic verification & simulation without ML optimization
  Approach B: ML-assisted prediction without optimization
  Approach C: Complete proposed system with verification, simulation, ML prediction, and constrained optimization
"""

import sys
import os
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from tabulate import tabulate
from nettwin_secure.settings import DEFAULT_NETWORK_PATH, MODELS_DIR
from nettwin_secure.network_model import NetworkDigitalTwin, FirewallRule
from nettwin_secure.security_analyzer import SecurityAnalyzer
from nettwin_secure.simulation_engine import NetworkSimulationEngine
from nettwin_secure.ml_predictor import MLPredictor
from nettwin_secure.optimizer import ConfigurationOptimizer


def main():
    print("=" * 72)
    print(" NETTWIN SECURE — THREE-WAY COMPARATIVE RESEARCH EXPERIMENT")
    print("=" * 72)

    twin = NetworkDigitalTwin.load_from_yaml(str(DEFAULT_NETWORK_PATH))
    analyzer = SecurityAnalyzer()
    sim_engine = NetworkSimulationEngine()
    predictor = MLPredictor(str(MODELS_DIR))
    optimizer = ConfigurationOptimizer()

    # 1. Approach A: Rule-Based Only (No ML, No Optimizer)
    t0 = time.time()
    findings_a = analyzer.analyze_network_security(twin)
    sim_a = sim_engine.simulate_network(twin)
    dur_a = time.time() - t0

    # 2. Approach B: ML-Assisted Prediction (No Optimization)
    t0 = time.time()
    findings_b = analyzer.analyze_network_security(twin)
    sim_b = sim_engine.simulate_network(twin)
    pred_b = predictor.predict(twin) if predictor.is_available else None
    dur_b = time.time() - t0

    # 3. Approach C: Complete NetTwin System (Verification + Simulation + ML + Constrained Opt)
    t0 = time.time()
    opt_c = optimizer.optimize(twin)
    best_twin = opt_c.best_candidate.twin if opt_c.best_candidate else twin
    findings_c = analyzer.analyze_network_security(best_twin)
    sim_c = sim_engine.simulate_network(best_twin)
    pred_c = predictor.predict(best_twin) if predictor.is_available else None
    dur_c = time.time() - t0

    table_data = [
        [
            "Approach A: Rule-Based Only",
            len([f for f in findings_a if f.severity in ("CRITICAL", "HIGH")]),
            "N/A",
            f"{sim_a.average_path_latency} ms",
            f"{sim_a.availability_ratio*100:.1f}%",
            1,
            f"{dur_a*1000:.2f} ms",
            "Baseline safety check without automated risk-latency tuning"
        ],
        [
            "Approach B: ML-Assisted",
            len([f for f in findings_b if f.severity in ("CRITICAL", "HIGH")]),
            f"{pred_b.safety_confidence*100:.1f}%" if pred_b else "N/A",
            f"{sim_b.average_path_latency} ms",
            f"{sim_b.availability_ratio*100:.1f}%",
            1,
            f"{dur_b*1000:.2f} ms",
            "Added rapid ML safety & latency inference"
        ],
        [
            "Approach C: Full NetTwin System",
            len([f for f in findings_c if f.severity in ("CRITICAL", "HIGH")]),
            f"{pred_c.safety_confidence*100:.1f}%" if pred_c else "N/A",
            f"{sim_c.average_path_latency} ms",
            f"{sim_c.availability_ratio*100:.1f}%",
            opt_c.total_candidates_evaluated,
            f"{dur_c*1000:.2f} ms",
            f"Constrained optimization: Selected {opt_c.best_candidate.candidate_id if opt_c.best_candidate else 'None'} ({opt_c.feasible_candidates_count} feasible)"
        ]
    ]

    headers = ["Approach", "Violations", "ML Conf", "Latency", "Avail", "Candidates", "Exec Time", "Outcome"]
    print(tabulate(table_data, headers=headers, tablefmt="grid"))
    print("\n[+] Comparative research evaluation completed successfully.")


if __name__ == "__main__":
    main()

# NetTwin Secure — ML-Powered Digital Twin for Secure Network Configuration

[![Python](https://img.shields.io/badge/Python-3.9%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/Tests-25%20Passed-brightgreen.svg)]()
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey.svg)]()

> **Final-Year B.Tech / M.Sc Cybersecurity Research Project**
> A console-based cyber range, digital twin simulation, and machine learning framework for proactive network configuration security verification.

---

## 1. Project Overview & Motivation

Modern enterprise networks face constant configuration churn—firewall rules are added for urgent troubleshooting, link routes are updated, and services are migrated. Misconfigurations are the leading cause of security breaches, enabling lateral movement and exposing internal databases to public networks.

**NetTwin Secure** creates a virtual, software-defined replica (digital twin) of an enterprise network using NetworkX. It enables network operators to:
1. Simulate proposed configuration changes safely inside an isolated virtual twin.
2. Formally verify mandatory zero-trust and segmentation policies (e.g. Employee-to-Database isolation).
3. Calculate end-to-end modeled latency, bottleneck bandwidth, and critical tier availability.
4. Predict configuration risk and performance using scikit-learn Machine Learning models.
5. Use an Optuna-powered risk-aware optimizer to discover safe configurations that minimize latency and disruption.
6. Generate structured TXT, JSON, and SQLite audit reports.

---

## 2. Key Features

- **Pure Console Interface:** 100% interactive terminal menus and CLI flags. Zero requirement for web browsers, dashboards, React, or external cloud APIs.
- **Strict Default-Deny Semantics:** Implements prioritized firewall evaluation with implicit catch-all deny.
- **Candidate Isolation:** All proposed changes are evaluated on in-memory deep-copied twins without touching production or host OS firewall rules.
- **Deterministic Precedence:** Machine learning predictions act strictly as advisory telemetry and **never override deterministic security policies**.
- **Risk-Aware Constrained Optimization:** Balances latency, disruption risk, and residual risk while enforcing hard zero-violation constraints.
- **Cross-Platform:** Runs natively on Windows 10/11 and Linux.

---

## 3. Technology Stack

- **Python 3.9+** — Core development platform
- **NetworkX** — Graph-based network digital twin and topology modeling
- **scikit-learn** — Random Forest and Gradient Boosting classification and regression
- **Pandas & NumPy** — Numerical processing and synthetic dataset management
- **Optuna** — Risk-aware constrained configuration optimization
- **PyYAML** — Human-readable network topology and security policy definitions
- **SQLite** — Embedded configuration snapshot and audit history storage
- **Tabulate & Rich** — Formatted ASCII terminal tables and indicators
- **Matplotlib** — Non-blocking topology visualization PNG generation
- **pytest** — Automated test suite (25 unit and integration tests)

---

## 4. Project Directory Structure

```
NetTwin-Secure/
├── main.py                         # Application CLI entrypoint
├── requirements.txt                # Core dependencies
├── requirements-optional.txt       # Optional extensions (Mininet, PyG)
├── pyproject.toml                  # Packaging and pytest configuration
├── README.md                       # Comprehensive project documentation
├── QUICKSTART.md                   # Exact execution commands for Win/Linux
├── LICENSE                         # MIT License
├── .gitignore                      # Git ignore patterns
├── config/
│   ├── default_network.yaml        # Default 12-node enterprise topology
│   ├── security_policies.yaml      # 7 mandatory security policies
│   ├── optimizer.yaml              # Optimization weights and constraints
│   └── model_config.yaml           # ML hyperparameters and features
├── src/
│   └── nettwin_secure/
│       ├── __init__.py
│       ├── settings.py             # System paths and directories
│       ├── network_model.py        # Digital twin NetworkX graph model
│       ├── validators.py           # Configuration integrity checking
│       ├── security_analyzer.py    # Deterministic policy verification
│       ├── simulation_engine.py    # Latency, bandwidth, and availability
│       ├── feature_extractor.py    # 20-feature topology vectorizer
│       ├── dataset_generator.py    # Ground-truth labeled data generator
│       ├── ml_trainer.py           # Scikit-learn training pipeline
│       ├── ml_predictor.py         # Forward inference module
│       ├── optimizer.py            # Optuna risk-aware constrained optimizer
│       ├── recommendation_engine.py# Explainable operator recommendations
│       ├── scenario_runner.py      # 8 Predefined security threat scenarios
│       ├── report_generator.py     # Plain text & JSON audit reporting
│       ├── database.py             # SQLite persistence engine
│       ├── audit_logger.py         # Action logging wrapper
│       ├── cli.py                  # 12-option interactive menu & flags
│       └── utils.py                # Terminal formatting helpers
├── data/
│   └── generated/                  # Synthesized CSV datasets
├── models/                         # Persisted .joblib models & metadata
├── database/                       # SQLite database file
├── reports/                        # Exported TXT, JSON, and PNG reports
├── tests/                          # 25 pytest tests (5 test files)
├── scripts/                        # Standalone evaluation & training scripts
└── docs/                           # In-depth academic documentation
```

---

## 5. Quickstart & Commands

### Running the Interactive Console
```bash
python main.py
```

Menu options:

| # | Option | What it does |
| :-- | :--- | :--- |
| 1 | View topology | Nodes, links and a PNG diagram of the network |
| 2 | Configuration | Reload default, load a custom YAML, inspect firewall rules, zones and routes |
| 3 | Simulate current network | Latency, bandwidth, availability and disruption score |
| 4 | Analyze security policies | Checks the network against the mandatory security policies |
| 5 | Propose a change | Test a firewall rule, link change or node toggle in an isolated copy, then deploy only if safe |
| 6 | Run security scenarios | Eight predefined attack and misconfiguration scenarios |
| 7 | Find safest optimization | Risk-aware search with zero security violations |
| 8 | ML models | Predict, train, evaluate, generate dataset |
| 9 | History & rollback | Restore the previous configuration |
| 10 | Generate reports | TXT and JSON security assessment reports |
| 11 | View audit records | Latest entries from the SQLite audit trail |
| 12 | Run full demonstration | End-to-end demo of all of the above |
| 0 | Exit | |

### Running the Complete Automated Demo
```bash
python main.py --demo
```

### Running the 25-Test Pytest Suite
```bash
pytest -v
```

### Running the 3-Approach Comparative Experiment
```bash
python scripts/run_experiments.py
```

---

## 6. Academic Research Comparison

Results from running `python scripts/run_experiments.py`:

| Approach | Policy Violations | ML Safety Confidence | Latency | Availability | Candidates Evaluated | Decision Outcome |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Approach A: Rule-Based Only** | 0 | N/A | 5.53 ms | 100.0% | 1 | Baseline verification without automated latency tuning |
| **Approach B: ML-Assisted** | 0 | 99.8% | 5.53 ms | 100.0% | 1 | Rapid ML advisory safety and latency estimation |
| **Approach C: Full NetTwin System** | 0 | 100.0% | **3.32 ms** | 100.0% | 35 | Constrained optimization found optimal candidate with 0 policy breaches |

Notes on Approach C:
- **Candidates:** the script uses the optimizer's default of 35 Optuna trials. The interactive menu reads `config/optimizer.yaml` instead, which sets 40 trials.
- **Latency:** 3.32 ms is the lowest latency the search space allows (0.6 x the 5.53 ms baseline). The Optuna sampler is not seeded, so a run may land slightly above it.
- **Without Optuna:** if `optuna` is not installed, the optimizer falls back to a fixed 24-candidate grid search. That run selects 3.87 ms with 97.8% ML confidence; the other columns are unchanged.

---

## 7. License
This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

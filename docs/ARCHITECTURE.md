# NetTwin Secure — Architecture Specification

## 1. Executive Architecture Overview

NetTwin Secure provides a high-fidelity software-defined digital twin of an enterprise computer network. It operates as an offline cyber-range and pre-deployment policy verification sandbox. Network operators, SecOps engineers, and researchers can propose configuration candidates—including firewall rules, routing table changes, link bandwidth/latency adjustments, and service shutdowns—and thoroughly evaluate them before any real-world changes take place.

```
       +-----------------------------------------------------------+
       |                  NetTwin Interactive Console              |
       |                (CLI Menus & Argument Dispatch)            |
       +-----------------------------+-----------------------------+
                                     |
           +-------------------------+-------------------------+
           |                                                   |
           v                                                   v
+-----------------------+                           +---------------------+
| Configuration Engine  |                           |  Scenario Runner    |
| (Candidate Isolation) |                           | (8 Core Scenarios)  |
+-----------+-----------+                           +----------+----------+
            |                                                  |
            +------------------------+-------------------------+
                                     |
                                     v
                  +-------------------------------------+
                  |   Network Digital Twin (NetworkX)   |
                  | Nodes, Links, Zones, Rules, Routes  |
                  +------------------+------------------+
                                     |
        +----------------------------+---------------------------+
        |                            |                           |
        v                            v                           v
+--------------------+      +--------------------+      +--------------------+
| Deterministic      |      | Network Simulation |      | Feature Extractor  |
| Security Analyzer  |      | Engine             |      | & ML Predictor     |
| (Default-Deny,     |      | (Latency, Avail,   |      | (Random Forest &   |
| Zero Violations)   |      | Disruption Score)  |      | Gradient Boosting) |
+---------+----------+      +---------+----------+      +---------+----------+
          |                           |                           |
          +---------------------------+---------------------------+
                                      |
                                      v
                        +----------------------------+
                        | Risk-Aware Optimizer       |
                        | (Optuna Constrained Search)|
                        +--------------+-------------+
                                       |
                                       v
                        +----------------------------+
                        | Explainable Recommendation |
                        | & Reporting Engine         |
                        | (TXT, JSON, SQLite Audit)  |
                        +----------------------------+
```

## 2. Core Architectural Components

### 2.1 Network Digital Twin (`network_model.py`)
- **Graph Topology:** Directed graph (`networkx.DiGraph`) storing nodes as vertices and directional communication channels as weighted edges.
- **Node Attributes:** ID, name, hardware type, IP address, security zone, criticality tier, open service ports, and online status.
- **Link Attributes:** Directional source/destination pair, capacity bandwidth (Mbps), transmission latency (ms), packet loss probability, and operational status (`up`/`down`).
- **Isolation Guarantee:** Cloned copies (`twin.clone()`) are deep-copied in RAM. Modifying a candidate clone has zero effect on the baseline network.

### 2.2 Deterministic Security Analyzer (`security_analyzer.py`)
- Evaluates traffic packets along two orthogonal axes:
  1. **Authorization:** First-matching firewall rule in ascending priority order (1 = highest priority). Enforces strict **Default-Deny** if no explicit rule matches.
  2. **Reachability:** Evaluates topological paths in NetworkX using active, non-failed links.
- Confirmed policy breaches are strictly distinguished from heuristic risk telemetry.

### 2.3 Network Simulation Engine (`simulation_engine.py`)
- Fully software-based, deterministic simulator.
- Calculates end-to-end modeled latency by accumulating active shortest-path link weights.
- Determines bottleneck capacity by taking the minimum bandwidth along the path.
- Computes critical flow availability ratio across core enterprise pairs (`emp->web`, `ext->web`, `web->app`, `app->db`, `admin->core`).

### 2.4 Machine Learning Engine (`ml_trainer.py`, `ml_predictor.py`)
- **Safety Classification:** Scikit-learn `RandomForestClassifier` predicting candidate safety.
- **Latency Regression:** `RandomForestRegressor` predicting end-to-end average latency.
- **Availability Regression:** `GradientBoostingRegressor` predicting availability ratios.
- **Fail-Safe Hierarchy:** ML predictions act purely as secondary advisory telemetry. **An ML confidence score can never override a deterministic policy violation.**

### 2.5 Risk-Aware Configuration Optimizer (`optimizer.py`)
- Employs Optuna Tree-structured Parzen Estimator (TPE) algorithm.
- Objective function:
  $$\text{Score} = \alpha \cdot \text{Normalized Latency} + \beta \cdot \text{Disruption Risk} + \gamma \cdot \text{Residual Risk}$$
- Hard rejection criteria:
  - Any mandatory policy violation (`num_violations > 0`)
  - Any critical business service offline (`critical_services_online == False`)
  - Availability ratio below required threshold ($< 0.90$)

### 2.6 Persistence and Audit Logging (`database.py`)
- Embedded SQLite database storing configuration history, experiment runs, individual security findings, optimizer candidates, and operator audit trails.

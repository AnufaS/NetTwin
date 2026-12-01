# NetTwin Secure — Simulation and Verification Methodology

## 1. Digital Twin Simulation Workflow

The simulation life-cycle follows a 10-step safe evaluation pipeline:

```
[Current Baseline] 
        |
        v (clone)
[Candidate Twin] ---> [Schema Validation] ---> (Fail? Abort with Error)
        |
        v
[Deterministic Security Verification] ---> (Breaches? Flag Violations)
        |
        v
[Topological Shortest-Path Routing]
        |
        v
[Latency & Bottleneck Bandwidth Calculation]
        |
        v
[Critical Tier Availability Ratio Calculation]
        |
        v
[ML Advisory Inference (Safety & Performance)]
        |
        v
[Risk-Aware Constrained Optimization Gating]
        |
        v
[Explainable Recommendation & Audit Report Generation]
```

---

## 2. Mathematical Formulations and Assumptions

### 2.1 Modeled Path Latency
For an authorized flow between source $s$ and destination $d$, the end-to-end modeled transmission latency is:
$$\text{Latency}(s, d) = \sum_{e \in \mathcal{P}^*(s, d)} \text{latency}(e)$$
where $\mathcal{P}^*(s, d)$ represents the shortest weighted path over active links ($\text{status} = \text{up}$). If no path exists, the flow latency is bounded to 999.0 ms.

### 2.2 Bottleneck Bandwidth
The available capacity along path $\mathcal{P}^*(s, d)$ is constrained by its narrowest pipe:
$$\text{Bandwidth}_{\text{bottleneck}}(s, d) = \min_{e \in \mathcal{P}^*(s, d)} \text{bandwidth}(e)$$

### 2.3 Critical Availability Ratio
Given a set of $M$ mandatory business flows $\mathcal{F} = \{(s_1, d_1), \dots, (s_M, d_M)\}$:
$$\text{Availability Ratio} = \frac{1}{M} \sum_{k=1}^M \mathbb{I}\Big[\text{PathExists}(s_k, d_k) \land \text{NodeEnabled}(s_k) \land \text{NodeEnabled}(d_k)\Big]$$

### 2.4 Service Disruption Score
$$\text{Disruption Score} = \max\Big(0.0, \min\big(1.0, 1.0 - \text{Availability Ratio} + \mathcal{P}_{\text{outage}}\big)\Big)$$
where $\mathcal{P}_{\text{outage}} = 0.30$ if any core business server (`web_srv`, `app_srv`, `db_srv`) is marked offline.

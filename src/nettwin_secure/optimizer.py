"""
NetTwin Secure - Risk-Aware Configuration Optimizer
Uses Optuna (with deterministic fallback) to discover optimal configurations.
Minimizes:
    Score = alpha * normalized_latency + beta * disruption_risk + gamma * residual_risk
Subject to hard security constraints:
    - Mandatory security violations == 0
    - Critical services reachable == True
    - Availability >= min_availability
Rejects unsafe candidates before selecting recommendations.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Any, Tuple
import yaml
from .network_model import NetworkDigitalTwin, FirewallRule, NetworkLink
from .security_analyzer import SecurityAnalyzer
from .simulation_engine import NetworkSimulationEngine
from .ml_predictor import MLPredictor


@dataclass
class OptimizationCandidate:
    candidate_id: str
    description: str
    twin: NetworkDigitalTwin
    mandatory_violations: int
    is_feasible: bool
    rejection_reason: Optional[str]
    latency: float
    availability: float
    disruption_risk: float
    residual_risk: float
    objective_score: float


@dataclass
class OptimizationResult:
    best_candidate: Optional[OptimizationCandidate]
    total_candidates_evaluated: int
    feasible_candidates_count: int
    infeasible_candidates_count: int
    all_candidates: List[OptimizationCandidate]
    optimizer_used: str  # "Optuna-Tree-Parzen-Estimator" or "Deterministic-Constrained-Grid-Search"
    objective_weights: Dict[str, float]


class ConfigurationOptimizer:
    """
    Risk-aware configuration optimizer balancing latency, availability, and residual risk.
    Guarantees that no candidate violating mandatory policies is recommended.
    """

    def __init__(self, optimizer_config_path: Optional[str] = None, models_dir: Optional[str] = None):
        self.alpha = 0.25
        self.beta = 0.35
        self.gamma = 0.40
        self.n_trials = 35
        self.min_availability = 0.90
        self.max_latency_ms = 50.0

        if optimizer_config_path:
            self._load_config(optimizer_config_path)

        self.analyzer = SecurityAnalyzer()
        self.sim_engine = NetworkSimulationEngine()
        self.predictor = MLPredictor(models_dir) if models_dir else None

    def _load_config(self, path: str):
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f).get("optimizer", {})
            self.n_trials = data.get("n_trials", 35)
            weights = data.get("weights", {})
            self.alpha = weights.get("alpha", 0.25)
            self.beta = weights.get("beta", 0.35)
            self.gamma = weights.get("gamma", 0.40)
            constraints = data.get("constraints", {})
            self.min_availability = constraints.get("min_critical_availability", 0.90)
            self.max_latency_ms = constraints.get("max_latency_ms", 50.0)

    def evaluate_candidate(self, candidate_twin: NetworkDigitalTwin, candidate_id: str, description: str) -> OptimizationCandidate:
        """Evaluates candidate against deterministic security and simulation."""
        findings = self.analyzer.analyze_network_security(candidate_twin)
        critical_violations = [f for f in findings if f.severity in ("CRITICAL", "HIGH")]
        num_violations = len(critical_violations)

        sim_metrics = self.sim_engine.simulate_network(candidate_twin)

        # Check hard constraints
        is_feasible = True
        rejection_reasons = []

        if num_violations > 0:
            is_feasible = False
            rejection_reasons.append(f"Violates {num_violations} mandatory security policies: {critical_violations[0].title}")

        if not sim_metrics.critical_services_online:
            is_feasible = False
            rejection_reasons.append("Critical enterprise business tier (Web/App/DB) is offline")

        if sim_metrics.availability_ratio < self.min_availability:
            is_feasible = False
            rejection_reasons.append(f"Availability {sim_metrics.availability_ratio} below required threshold {self.min_availability}")

        # Latency normalization (assuming 0 to 100 ms range)
        norm_latency = min(1.0, sim_metrics.average_path_latency / 50.0)
        disruption_risk = sim_metrics.service_disruption_score
        residual_risk = (num_violations * 1.0) + (len(findings) * 0.1)

        # Objective formula:
        if is_feasible:
            score = (self.alpha * norm_latency) + (self.beta * disruption_risk) + (self.gamma * (residual_risk / 10.0))
        else:
            # Heavy penalty for infeasible candidates
            score = 9999.0 + (num_violations * 100.0)

        return OptimizationCandidate(
            candidate_id=candidate_id,
            description=description,
            twin=candidate_twin,
            mandatory_violations=num_violations,
            is_feasible=is_feasible,
            rejection_reason="; ".join(rejection_reasons) if rejection_reasons else None,
            latency=sim_metrics.average_path_latency,
            availability=sim_metrics.availability_ratio,
            disruption_risk=round(disruption_risk, 3),
            residual_risk=round(residual_risk, 3),
            objective_score=round(score, 4)
        )

    def optimize(self, base_twin: NetworkDigitalTwin) -> OptimizationResult:
        """
        Runs optimization using Optuna when available, otherwise falls back
        to a deterministic search over candidate parameter variations.
        """
        use_optuna = True
        try:
            import optuna
            optuna.logging.set_verbosity(optuna.logging.WARNING)
        except ImportError:
            use_optuna = False

        all_candidates: List[OptimizationCandidate] = []

        if use_optuna:
            import optuna

            def objective(trial: optuna.Trial) -> float:
                candidate = base_twin.clone()

                # Tune bandwidth scaling
                bw_scale = trial.suggest_float("bw_scale", 0.5, 3.0)
                # Tune latency scaling (e.g. routing optimization / QoS)
                lat_scale = trial.suggest_float("lat_scale", 0.6, 1.4)
                # Test introducing an unsafe bypass rule
                add_unsafe_rule = trial.suggest_categorical("add_unsafe_rule", [False, False, False, True])
                # Test reordering firewall rules
                reorder_rules = trial.suggest_categorical("reorder_rules", [False, True])

                for l in candidate.links:
                    l.bandwidth = round(l.bandwidth * bw_scale, 1)
                    l.latency = round(max(0.1, l.latency * lat_scale), 2)

                if add_unsafe_rule:
                    candidate.add_firewall_rule(FirewallRule(
                        id=f"TRIAL-UNSAFE-{trial.number}",
                        priority=1,
                        src_zone="Employee",
                        dst_zone="Database",
                        src_node="ANY",
                        dst_node="db_srv",
                        protocol="TCP",
                        dst_port=5432,
                        action="ALLOW",
                        description="Direct DB access trial"
                    ))

                if reorder_rules:
                    for r in candidate.firewall_rules:
                        if r.id == "FW-005":
                            r.priority = 15

                candidate.rebuild_graph()
                c_eval = self.evaluate_candidate(
                    candidate,
                    f"OPTUNA-TRIAL-{trial.number:03d}",
                    f"Tuned: BW_x{bw_scale:.1f}, Lat_x{lat_scale:.1f}, UnsafeRule={add_unsafe_rule}"
                )
                all_candidates.append(c_eval)
                return c_eval.objective_score

            study = optuna.create_study(direction="minimize")
            study.optimize(objective, n_trials=self.n_trials)
            optimizer_name = "Optuna-Tree-Parzen-Estimator"

        else:
            # Deterministic Fallback Grid
            optimizer_name = "Deterministic-Constrained-Grid-Search"
            trial_id = 0
            for bw_scale in [0.8, 1.0, 1.5, 2.0]:
                for lat_scale in [0.7, 1.0, 1.2]:
                    for add_unsafe in [False, True]:
                        candidate = base_twin.clone()
                        for l in candidate.links:
                            l.bandwidth = round(l.bandwidth * bw_scale, 1)
                            l.latency = round(max(0.1, l.latency * lat_scale), 2)
                        if add_unsafe:
                            candidate.add_firewall_rule(FirewallRule(
                                id=f"GRID-UNSAFE-{trial_id}",
                                priority=1,
                                src_zone="Employee",
                                dst_zone="Database",
                                src_node="ANY",
                                dst_node="db_srv",
                                protocol="TCP",
                                dst_port=5432,
                                action="ALLOW",
                                description="Direct DB access grid candidate"
                            ))
                        candidate.rebuild_graph()
                        c_eval = self.evaluate_candidate(
                            candidate,
                            f"GRID-CANDIDATE-{trial_id:03d}",
                            f"Grid: BW_x{bw_scale}, Lat_x{lat_scale}, Unsafe={add_unsafe}"
                        )
                        all_candidates.append(c_eval)
                        trial_id += 1

        feasible = [c for c in all_candidates if c.is_feasible]
        infeasible = [c for c in all_candidates if not c.is_feasible]

        best = None
        if feasible:
            feasible.sort(key=lambda c: c.objective_score)
            best = feasible[0]

        return OptimizationResult(
            best_candidate=best,
            total_candidates_evaluated=len(all_candidates),
            feasible_candidates_count=len(feasible),
            infeasible_candidates_count=len(infeasible),
            all_candidates=all_candidates,
            optimizer_used=optimizer_name,
            objective_weights={"alpha": self.alpha, "beta": self.beta, "gamma": self.gamma}
        )

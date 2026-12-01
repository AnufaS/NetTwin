"""
NetTwin Secure - Configuration Change Engine
Manages safe candidate generation, firewall mutations, link parameter updates,
service toggles, validation, rollback, and candidate comparison.
Never touches the host operating system or production routing tables.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple, Any
from .network_model import NetworkDigitalTwin, FirewallRule, NetworkLink, NetworkNode
from .validators import ConfigurationValidator
from .security_analyzer import SecurityAnalyzer, SecurityFinding
from .simulation_engine import NetworkSimulationEngine, SimulationMetrics
from .ml_predictor import MLPredictor, MLPredictionResult
from .recommendation_engine import RecommendationEngine, ConfigurationRecommendation


@dataclass
class ChangeEvaluationResult:
    original_twin: NetworkDigitalTwin
    candidate_twin: NetworkDigitalTwin
    change_description: str
    is_valid: bool
    validation_errors: List[str]
    findings: List[SecurityFinding]
    sim_metrics: SimulationMetrics
    ml_prediction: Optional[MLPredictionResult]
    recommendation: ConfigurationRecommendation
    is_accepted: bool


class ConfigurationEngine:
    """
    Manages non-destructive candidate changes, safety gating,
    and history rollback.
    """

    def __init__(self, current_twin: NetworkDigitalTwin, models_dir: Optional[str] = None):
        self.current_twin = current_twin
        self.history_stack: List[NetworkDigitalTwin] = []
        self.analyzer = SecurityAnalyzer()
        self.sim_engine = NetworkSimulationEngine()
        self.predictor = MLPredictor(models_dir) if models_dir else None

    def propose_firewall_rule(self, rule: FirewallRule, description: str = "") -> ChangeEvaluationResult:
        candidate = self.current_twin.clone()
        candidate.add_firewall_rule(rule)
        candidate.rebuild_graph()
        return self._evaluate_and_record(candidate, description or f"Add firewall rule {rule.id}")

    def remove_firewall_rule(self, rule_id: str) -> ChangeEvaluationResult:
        candidate = self.current_twin.clone()
        candidate.firewall_rules = [r for r in candidate.firewall_rules if r.id != rule_id]
        candidate.rebuild_graph()
        return self._evaluate_and_record(candidate, f"Remove firewall rule {rule_id}")

    def modify_link(self, src: str, dst: str, bandwidth: Optional[float] = None, latency: Optional[float] = None, status: Optional[str] = None) -> ChangeEvaluationResult:
        candidate = self.current_twin.clone()
        desc = []
        for link in candidate.links:
            if link.source == src and link.destination == dst:
                if bandwidth is not None:
                    link.bandwidth = bandwidth
                    desc.append(f"bw={bandwidth}")
                if latency is not None:
                    link.latency = latency
                    desc.append(f"lat={latency}")
                if status is not None:
                    link.status = status
                    desc.append(f"status={status}")
        candidate.rebuild_graph()
        return self._evaluate_and_record(candidate, f"Modify link {src}->{dst} ({', '.join(desc)})")

    def toggle_node_service(self, node_id: str, enabled: bool) -> ChangeEvaluationResult:
        candidate = self.current_twin.clone()
        if node_id in candidate.nodes:
            candidate.nodes[node_id].enabled = enabled
        candidate.rebuild_graph()
        state_str = "Enable" if enabled else "Disable"
        return self._evaluate_and_record(candidate, f"{state_str} node {node_id}")

    def _evaluate_and_record(self, candidate: NetworkDigitalTwin, description: str) -> ChangeEvaluationResult:
        # Step 1: Validate Configuration Integrity
        is_valid, val_errors = ConfigurationValidator.validate_digital_twin(candidate)
        if not is_valid:
            sim_dummy = self.sim_engine.simulate_network(self.current_twin)
            rec = ConfigurationRecommendation(
                title="Configuration Schema Invalid",
                status="REJECTED",
                rejection_reason=f"Validation failed: {val_errors[0]}",
                evidence_summary=val_errors,
                remediation_steps=["Correct schema errors before re-submitting candidate."],
                performance_impact="N/A",
                ml_confidence=0.0,
                explanation="Configuration failed basic structural validation."
            )
            return ChangeEvaluationResult(
                original_twin=self.current_twin,
                candidate_twin=candidate,
                change_description=description,
                is_valid=False,
                validation_errors=val_errors,
                findings=[],
                sim_metrics=sim_dummy,
                ml_prediction=None,
                recommendation=rec,
                is_accepted=False
            )

        # Step 2: Deterministic Security Verification
        findings = self.analyzer.analyze_network_security(candidate)

        # Step 3: Simulation
        sim_metrics = self.sim_engine.simulate_network(candidate)

        # Step 4: ML Prediction
        ml_pred = self.predictor.predict(candidate) if self.predictor else None

        # Step 5: Explainable Recommendation
        rec = RecommendationEngine.generate_recommendation(candidate, findings, sim_metrics, ml_pred)

        is_accepted = (rec.status == "SAFE_TO_DEPLOY")

        return ChangeEvaluationResult(
            original_twin=self.current_twin,
            candidate_twin=candidate,
            change_description=description,
            is_valid=True,
            validation_errors=[],
            findings=findings,
            sim_metrics=sim_metrics,
            ml_prediction=ml_pred,
            recommendation=rec,
            is_accepted=is_accepted
        )

    def apply_candidate(self, candidate: NetworkDigitalTwin):
        """Pushes current twin to history stack and adopts candidate."""
        self.history_stack.append(self.current_twin.clone())
        self.current_twin = candidate.clone()

    def rollback(self) -> Optional[NetworkDigitalTwin]:
        """Rolls back to the most recent historical configuration."""
        if not self.history_stack:
            return None
        self.current_twin = self.history_stack.pop()
        return self.current_twin

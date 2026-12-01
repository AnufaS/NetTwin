"""
NetTwin Secure - Explainable Recommendation Engine
Produces explainable, evidence-backed security remediations and configuration recommendations.
"""

from dataclasses import dataclass
from typing import List, Optional
from .network_model import NetworkDigitalTwin
from .security_analyzer import SecurityFinding, SecurityAnalyzer
from .simulation_engine import SimulationMetrics, NetworkSimulationEngine
from .ml_predictor import MLPredictor, MLPredictionResult


@dataclass
class ConfigurationRecommendation:
    title: str
    status: str  # SAFE_TO_DEPLOY, REJECTED, REQUIRES_REMEDIATION
    rejection_reason: Optional[str]
    evidence_summary: List[str]
    remediation_steps: List[str]
    performance_impact: str
    ml_confidence: Optional[float]
    explanation: str


class RecommendationEngine:
    """
    Translates deterministic security findings and simulation metrics into
    explainable, actionable recommendations for network operators.
    """

    @classmethod
    def generate_recommendation(
        cls,
        candidate_twin: NetworkDigitalTwin,
        findings: List[SecurityFinding],
        sim_metrics: SimulationMetrics,
        ml_prediction: Optional[MLPredictionResult] = None
    ) -> ConfigurationRecommendation:

        critical_high = [f for f in findings if f.severity in ("CRITICAL", "HIGH")]

        if critical_high:
            status = "REJECTED"
            primary_finding = critical_high[0]
            rejection_reason = f"Candidate violates mandatory security policy: {primary_finding.title}"

            evidence = [f.evidence for f in critical_high]
            remediations = [f.remediation for f in critical_high]

            explanation = (
                f"Candidate cannot be deployed because it triggers {len(critical_high)} mandatory policy violations. "
                f"Specifically: {primary_finding.explanation} Deploying this configuration would jeopardize "
                f"enterprise network isolation and expose internal assets to lateral movement or unauthorized access."
            )
        elif not sim_metrics.critical_services_online:
            status = "REJECTED"
            rejection_reason = "Critical enterprise services are offline in the simulated candidate."
            evidence = ["One or more core business nodes (web_srv, app_srv, db_srv) are disabled or unreachable."]
            remediations = ["Restore disabled nodes or routing paths to restore business tier continuity."]
            explanation = "While no firewall policies were breached, network availability dropped to an unviable state."
        else:
            status = "SAFE_TO_DEPLOY"
            rejection_reason = None
            evidence = ["Passed all mandatory policy checks (POL-001 through POL-007)."]
            remediations = ["No security remediation required. Configuration is policy compliant."]
            explanation = (
                f"The candidate satisfies all zero-trust segmentation constraints. "
                f"Modeled average latency is {sim_metrics.average_path_latency} ms with {sim_metrics.availability_ratio*100:.1f}% critical service availability."
            )

        perf_summary = (
            f"Latency: {sim_metrics.average_path_latency} ms | "
            f"Bottleneck Bandwidth: {sim_metrics.bottleneck_bandwidth} Mbps | "
            f"Availability: {sim_metrics.availability_ratio*100:.1f}% | "
            f"Disruption Risk: {sim_metrics.service_disruption_score}"
        )

        ml_conf = ml_prediction.safety_confidence if ml_prediction and ml_prediction.models_available else None

        return ConfigurationRecommendation(
            title="NetTwin Configuration Safety Assessment",
            status=status,
            rejection_reason=rejection_reason,
            evidence_summary=evidence,
            remediation_steps=remediations,
            performance_impact=perf_summary,
            ml_confidence=ml_conf,
            explanation=explanation
        )

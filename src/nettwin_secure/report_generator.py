"""
NetTwin Secure - Report Generator
Generates comprehensive plain text (TXT) and JSON security assessment reports.
Includes network summaries, security findings, latency & availability,
ML predictions, optimization candidates, and calculation assumptions.
"""

import os
import json
from datetime import datetime
from typing import Dict, Any, List, Optional
from .network_model import NetworkDigitalTwin
from .security_analyzer import SecurityFinding
from .simulation_engine import SimulationMetrics
from .ml_predictor import MLPredictionResult
from .optimizer import OptimizationResult


class ReportGenerator:
    """
    Renders structured audit reports formatted for executive presentation,
    technical audit reviews, and compliance documentation.
    """

    @classmethod
    def generate_json_report(
        cls,
        twin: NetworkDigitalTwin,
        findings: List[SecurityFinding],
        sim_metrics: SimulationMetrics,
        ml_prediction: Optional[MLPredictionResult] = None,
        opt_result: Optional[OptimizationResult] = None,
        output_filepath: Optional[str] = None
    ) -> Dict[str, Any]:

        report_data = {
            "project": "NetTwin Secure — ML-Powered Digital Twin for Secure Network Configuration",
            "timestamp": datetime.utcnow().isoformat(),
            "digital_twin": {
                "name": twin.name,
                "version": twin.version,
                "description": twin.description,
                "total_nodes": len(twin.nodes),
                "total_links": len(twin.links),
                "total_firewall_rules": len(twin.firewall_rules),
                "zones": twin.get_zones()
            },
            "security_analysis": {
                "total_findings": len(findings),
                "critical_violations": len([f for f in findings if f.severity == "CRITICAL"]),
                "high_violations": len([f for f in findings if f.severity == "HIGH"]),
                "medium_findings": len([f for f in findings if f.severity == "MEDIUM"]),
                "findings": [
                    {
                        "severity": f.severity,
                        "title": f.title,
                        "source": f.affected_source,
                        "destination": f.affected_destination,
                        "rule_id": f.relevant_rule_id,
                        "evidence": f.evidence,
                        "explanation": f.explanation,
                        "remediation": f.remediation,
                        "is_confirmed_violation": f.is_confirmed_violation
                    }
                    for f in findings
                ]
            },
            "network_simulation": {
                "backend": sim_metrics.backend_type,
                "average_path_latency_ms": sim_metrics.average_path_latency,
                "max_path_latency_ms": sim_metrics.max_path_latency,
                "bottleneck_bandwidth_mbps": sim_metrics.bottleneck_bandwidth,
                "critical_availability_ratio": sim_metrics.availability_ratio,
                "service_disruption_score": sim_metrics.service_disruption_score,
                "critical_services_online": sim_metrics.critical_services_online
            },
            "machine_learning_inference": {
                "available": ml_prediction.models_available if ml_prediction else False,
                "model_version": ml_prediction.model_version if ml_prediction else "N/A",
                "is_safe_predicted": ml_prediction.is_safe_predicted if ml_prediction else None,
                "safety_confidence": ml_prediction.safety_confidence if ml_prediction else None,
                "predicted_latency_ms": ml_prediction.predicted_latency if ml_prediction else None,
                "predicted_availability": ml_prediction.predicted_availability if ml_prediction else None
            },
            "optimization_summary": {
                "optimizer_used": opt_result.optimizer_used if opt_result else "N/A",
                "total_evaluated": opt_result.total_candidates_evaluated if opt_result else 0,
                "feasible_found": opt_result.feasible_candidates_count if opt_result else 0,
                "infeasible_rejected": opt_result.infeasible_candidates_count if opt_result else 0,
                "best_candidate_id": opt_result.best_candidate.candidate_id if opt_result and opt_result.best_candidate else None,
                "best_candidate_score": opt_result.best_candidate.objective_score if opt_result and opt_result.best_candidate else None
            },
            "assumptions_and_limitations": [
                "Latency is modeled by summing shortest active link path latencies in NetworkX.",
                "Bandwidth bottleneck reflects minimum link capacity along shortest path.",
                "Simulation metrics reflect virtualized digital twin models and do not directly modify host OS network stacks.",
                "Machine learning confidence scores are non-authoritative and subordinate to deterministic firewall rules."
            ]
        }

        if output_filepath:
            os.makedirs(os.path.dirname(os.path.abspath(output_filepath)), exist_ok=True)
            with open(output_filepath, "w", encoding="utf-8") as f:
                json.dump(report_data, f, indent=2)

        return report_data

    @classmethod
    def generate_txt_report(
        cls,
        twin: NetworkDigitalTwin,
        findings: List[SecurityFinding],
        sim_metrics: SimulationMetrics,
        ml_prediction: Optional[MLPredictionResult] = None,
        opt_result: Optional[OptimizationResult] = None,
        output_filepath: Optional[str] = None
    ) -> str:

        lines = [
            "=" * 78,
            "           NETTWIN SECURE — COMPREHENSIVE SECURITY ASSESSMENT REPORT",
            "=" * 78,
            f"Generated At (UTC): {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')}",
            f"Digital Twin Model: {twin.name} (v{twin.version})",
            f"Description:        {twin.description}",
            "-" * 78,
            "1. TOPOLOGY & INVENTORY SUMMARY",
            f"   Total Nodes:           {len(twin.nodes)} ({sum(1 for n in twin.nodes.values() if n.enabled)} online)",
            f"   Total Links:           {len(twin.links)} ({sum(1 for l in twin.links if l.status == 'up')} active)",
            f"   Firewall Rules Count:  {len(twin.firewall_rules)}",
            f"   Security Zones:        {', '.join(twin.get_zones())}",
            "-" * 78,
            "2. DETERMINISTIC SECURITY POLICY VERIFICATION",
            f"   Total Findings Detected:  {len(findings)}",
            f"   Critical Violations:      {len([f for f in findings if f.severity == 'CRITICAL'])}",
            f"   High Risk Violations:     {len([f for f in findings if f.severity == 'HIGH'])}",
            f"   Medium / Audit Findings:  {len([f for f in findings if f.severity == 'MEDIUM'])}",
            ""
        ]

        if not findings:
            lines.append("   [PASSED] All mandatory security policies satisfied. Zero violations detected.")
        else:
            for idx, f in enumerate(findings, 1):
                lines.append(f"   [{idx}] [{f.severity}] {f.title}")
                lines.append(f"       Source:      {f.affected_source} -> Destination: {f.affected_destination}")
                lines.append(f"       Rule ID:     {f.relevant_rule_id or 'None / Segment Breach'}")
                lines.append(f"       Evidence:    {f.evidence}")
                lines.append(f"       Impact:      {f.explanation}")
                lines.append(f"       Remediation: {f.remediation}")
                lines.append("")

        lines.extend([
            "-" * 78,
            "3. NETWORK PERFORMANCE & SIMULATION METRICS",
            f"   Simulation Backend:          {sim_metrics.backend_type}",
            f"   Average End-to-End Latency:  {sim_metrics.average_path_latency} ms",
            f"   Maximum Path Latency:        {sim_metrics.max_path_latency} ms",
            f"   Bottleneck Path Bandwidth:   {sim_metrics.bottleneck_bandwidth} Mbps",
            f"   Critical Tier Availability:  {sim_metrics.availability_ratio * 100:.1f}% ({sim_metrics.reachable_pair_count}/{sim_metrics.total_evaluated_pairs} flows connected)",
            f"   Service Disruption Score:    {sim_metrics.service_disruption_score} (0.0=Optimal, 1.0=Disrupted)",
            f"   Core Business Tier Online:   {'YES' if sim_metrics.critical_services_online else 'NO (CRITICAL OUTAGE)'}",
            "-" * 78,
            "4. MACHINE LEARNING INFERENCE PREDICTIONS",
        ])

        if ml_prediction and ml_prediction.models_available:
            lines.extend([
                f"   Model Version:               {ml_prediction.model_version}",
                f"   Predicted Safe State:        {'SAFE' if ml_prediction.is_safe_predicted else 'UNSAFE / RISKY'}",
                f"   Safety Confidence Score:     {ml_prediction.safety_confidence * 100:.2f}%",
                f"   ML-Estimated Latency:        {ml_prediction.predicted_latency} ms",
                f"   ML-Estimated Availability:   {ml_prediction.predicted_availability * 100:.2f}%",
                "   [Note: ML predictions provide advisory telemetry and never override hard policy rules.]"
            ])
        else:
            lines.append("   ML Models currently unavailable or not yet trained on local system.")

        lines.extend([
            "-" * 78,
            "5. RISK-AWARE OPTIMIZATION SUMMARY",
        ])

        if opt_result:
            lines.extend([
                f"   Optimization Engine:         {opt_result.optimizer_used}",
                f"   Candidates Evaluated:        {opt_result.total_candidates_evaluated}",
                f"   Feasible Candidates:         {opt_result.feasible_candidates_count}",
                f"   Infeasible Candidates:       {opt_result.infeasible_candidates_count} (Rejected for security/availability breaches)"
            ])
            if opt_result.best_candidate:
                b = opt_result.best_candidate
                lines.extend([
                    f"   Recommended Candidate:       {b.candidate_id}",
                    f"   Candidate Profile:           {b.description}",
                    f"   Objective Score:             {b.objective_score} (Weights: alpha={opt_result.objective_weights['alpha']}, beta={opt_result.objective_weights['beta']}, gamma={opt_result.objective_weights['gamma']})",
                    f"   Modeled Latency:             {b.latency} ms | Availability: {b.availability*100:.1f}%",
                    f"   Residual Risk Index:         {b.residual_risk}"
                ])
            else:
                lines.append("   Result: NO FEASIBLE CONFIGURATION FOUND under current hard security constraints.")
        else:
            lines.append("   Optimization was not invoked during this evaluation session.")

        lines.extend([
            "=" * 78,
            "END OF REPORT — NETTWIN SECURE DIGITAL TWIN ENGINE",
            "=" * 78,
            ""
        ])

        report_txt = "\n".join(lines)

        if output_filepath:
            os.makedirs(os.path.dirname(os.path.abspath(output_filepath)), exist_ok=True)
            with open(output_filepath, "w", encoding="utf-8") as f:
                f.write(report_txt)

        return report_txt

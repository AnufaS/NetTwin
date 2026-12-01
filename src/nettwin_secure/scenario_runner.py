"""
NetTwin Secure - Predefined Security Scenarios
Implements the eight core security and failure scenarios:
1. Secure baseline network
2. Employee attempts direct database access
3. Overly permissive firewall rule (ANY-ANY)
4. Public management port exposure (SSH to external)
5. Critical network link failure
6. Routing / link failure making application service unreachable
7. Latency improvement that violates mandatory policy
8. Multi-candidate optimization comparison
"""

from dataclasses import dataclass
from typing import Dict, List, Any, Optional
from .network_model import NetworkDigitalTwin, FirewallRule
from .security_analyzer import SecurityAnalyzer, SecurityFinding
from .simulation_engine import NetworkSimulationEngine, SimulationMetrics
from .ml_predictor import MLPredictor, MLPredictionResult
from .recommendation_engine import RecommendationEngine, ConfigurationRecommendation
from .optimizer import ConfigurationOptimizer, OptimizationResult


@dataclass
class ScenarioResult:
    scenario_id: int
    name: str
    description: str
    initial_findings_count: int
    proposed_change: str
    resulting_findings: List[SecurityFinding]
    sim_metrics: SimulationMetrics
    ml_prediction: Optional[MLPredictionResult]
    recommendation: ConfigurationRecommendation


class ScenarioRunner:
    """
    Executes reproducible, isolated security and failure scenarios in the digital twin.
    """

    def __init__(self, base_twin: NetworkDigitalTwin, models_dir: Optional[str] = None):
        self.base_twin = base_twin
        self.analyzer = SecurityAnalyzer()
        self.sim_engine = NetworkSimulationEngine()
        self.predictor = MLPredictor(models_dir) if models_dir else None

    def run_scenario(self, scenario_id: int) -> ScenarioResult:
        if scenario_id == 1:
            return self._scenario_1_baseline()
        elif scenario_id == 2:
            return self._scenario_2_employee_to_db()
        elif scenario_id == 3:
            return self._scenario_3_overly_permissive()
        elif scenario_id == 4:
            return self._scenario_4_public_mgmt_ssh()
        elif scenario_id == 5:
            return self._scenario_5_critical_link_failure()
        elif scenario_id == 6:
            return self._scenario_6_app_service_unreachable()
        elif scenario_id == 7:
            return self._scenario_7_latency_vs_security()
        elif scenario_id == 8:
            return self._scenario_8_multi_candidate_comparison()
        else:
            raise ValueError(f"Unknown scenario ID: {scenario_id}. Choose 1 to 8.")

    def _scenario_1_baseline(self) -> ScenarioResult:
        twin = self.base_twin.clone()
        findings = self.analyzer.analyze_network_security(twin)
        sim = self.sim_engine.simulate_network(twin)
        ml = self.predictor.predict(twin) if self.predictor else None
        rec = RecommendationEngine.generate_recommendation(twin, findings, sim, ml)

        return ScenarioResult(
            scenario_id=1,
            name="Secure Baseline Network",
            description="Verify the standard enterprise network configuration under pristine state.",
            initial_findings_count=0,
            proposed_change="No changes applied; baseline validation.",
            resulting_findings=findings,
            sim_metrics=sim,
            ml_prediction=ml,
            recommendation=rec
        )

    def _scenario_2_employee_to_db(self) -> ScenarioResult:
        twin = self.base_twin.clone()
        bad_rule = FirewallRule(
            id="SCEN-02-EMP-DB",
            priority=5,
            src_zone="Employee",
            dst_zone="Database",
            src_node="ANY",
            dst_node="db_srv",
            protocol="TCP",
            dst_port=5432,
            action="ALLOW",
            description="Employee bypass allowing direct SQL access"
        )
        twin.add_firewall_rule(bad_rule)
        twin.rebuild_graph()

        findings = self.analyzer.analyze_network_security(twin)
        sim = self.sim_engine.simulate_network(twin)
        ml = self.predictor.predict(twin) if self.predictor else None
        rec = RecommendationEngine.generate_recommendation(twin, findings, sim, ml)

        return ScenarioResult(
            scenario_id=2,
            name="Employee Attempts Direct Database Access",
            description="An operator attempts to add a direct SQL access rule for employee workstations.",
            initial_findings_count=0,
            proposed_change="Add Rule SCEN-02-EMP-DB: ALLOW Employee -> db_srv:5432",
            resulting_findings=findings,
            sim_metrics=sim,
            ml_prediction=ml,
            recommendation=rec
        )

    def _scenario_3_overly_permissive(self) -> ScenarioResult:
        twin = self.base_twin.clone()
        bad_rule = FirewallRule(
            id="SCEN-03-ANY-ANY",
            priority=1,
            src_zone="ANY",
            dst_zone="ANY",
            src_node="ANY",
            dst_node="ANY",
            protocol="ANY",
            dst_port=0,
            action="ALLOW",
            description="Emergency troubleshooting rule opening all traffic"
        )
        twin.add_firewall_rule(bad_rule)
        twin.rebuild_graph()

        findings = self.analyzer.analyze_network_security(twin)
        sim = self.sim_engine.simulate_network(twin)
        ml = self.predictor.predict(twin) if self.predictor else None
        rec = RecommendationEngine.generate_recommendation(twin, findings, sim, ml)

        return ScenarioResult(
            scenario_id=3,
            name="Overly Permissive Firewall Rule Introduced",
            description="A troubleshooting rule allows ALL traffic between ANY source and destination.",
            initial_findings_count=0,
            proposed_change="Add Rule SCEN-03-ANY-ANY: ALLOW ANY -> ANY on ANY port (Priority 1)",
            resulting_findings=findings,
            sim_metrics=sim,
            ml_prediction=ml,
            recommendation=rec
        )

    def _scenario_4_public_mgmt_ssh(self) -> ScenarioResult:
        twin = self.base_twin.clone()
        bad_rule = FirewallRule(
            id="SCEN-04-EXT-SSH",
            priority=8,
            src_zone="External",
            dst_zone="Management",
            src_node="ext_net",
            dst_node="admin_ws",
            protocol="TCP",
            dst_port=22,
            action="ALLOW",
            description="Public Internet access to SecOps admin console"
        )
        twin.add_firewall_rule(bad_rule)
        twin.rebuild_graph()

        findings = self.analyzer.analyze_network_security(twin)
        sim = self.sim_engine.simulate_network(twin)
        ml = self.predictor.predict(twin) if self.predictor else None
        rec = RecommendationEngine.generate_recommendation(twin, findings, sim, ml)

        return ScenarioResult(
            scenario_id=4,
            name="Restricted Management Port Exposed to Internet",
            description="Firewall misconfiguration opens SSH port 22 directly from the External untrusted zone.",
            initial_findings_count=0,
            proposed_change="Add Rule SCEN-04-EXT-SSH: ALLOW External -> admin_ws:22",
            resulting_findings=findings,
            sim_metrics=sim,
            ml_prediction=ml,
            recommendation=rec
        )

    def _scenario_5_critical_link_failure(self) -> ScenarioResult:
        twin = self.base_twin.clone()
        for link in twin.links:
            if (link.source == "core_rt" and link.destination == "internal_fw") or (link.source == "internal_fw" and link.destination == "core_rt"):
                link.status = "down"
        twin.rebuild_graph()

        findings = self.analyzer.analyze_network_security(twin)
        sim = self.sim_engine.simulate_network(twin)
        ml = self.predictor.predict(twin) if self.predictor else None
        rec = RecommendationEngine.generate_recommendation(twin, findings, sim, ml)

        return ScenarioResult(
            scenario_id=5,
            name="Critical Backbone Link Failure (Core Router to Internal FW)",
            description="A fiber cut takes down the primary link connecting the campus core to internal datacenter.",
            initial_findings_count=0,
            proposed_change="Set link status DOWN on core_rt <-> internal_fw",
            resulting_findings=findings,
            sim_metrics=sim,
            ml_prediction=ml,
            recommendation=rec
        )

    def _scenario_6_app_service_unreachable(self) -> ScenarioResult:
        twin = self.base_twin.clone()
        twin.nodes["app_srv"].enabled = False
        twin.rebuild_graph()

        findings = self.analyzer.analyze_network_security(twin)
        sim = self.sim_engine.simulate_network(twin)
        ml = self.predictor.predict(twin) if self.predictor else None
        rec = RecommendationEngine.generate_recommendation(twin, findings, sim, ml)

        return ScenarioResult(
            scenario_id=6,
            name="Application Server Tier Disabled / Unreachable",
            description="The enterprise business logic application server goes offline or crashes.",
            initial_findings_count=0,
            proposed_change="Set node 'app_srv' enabled=False",
            resulting_findings=findings,
            sim_metrics=sim,
            ml_prediction=ml,
            recommendation=rec
        )

    def _scenario_7_latency_vs_security() -> ScenarioResult:
        twin = self.base_twin.clone()
        # Improve latency artificially by adding an unsafe direct link/rule bypassing the internal firewall
        unsafe_direct_link1 = NetworkLink("emp_ws1", "db_srv", bandwidth=10000, latency=0.2, status="up")
        unsafe_direct_link2 = NetworkLink("db_srv", "emp_ws1", bandwidth=10000, latency=0.2, status="up")
        twin.add_link(unsafe_direct_link1)
        twin.add_link(unsafe_direct_link2)
        bypass_rule = FirewallRule(
            id="SCEN-07-BYPASS",
            priority=2,
            src_zone="Employee",
            dst_zone="Database",
            src_node="emp_ws1",
            dst_node="db_srv",
            protocol="TCP",
            dst_port=5432,
            action="ALLOW",
            description="Direct bypass link offering lower latency"
        )
        twin.add_firewall_rule(bypass_rule)
        twin.rebuild_graph()

        findings = self.analyzer.analyze_network_security(twin)
        sim = self.sim_engine.simulate_network(twin)
        ml = self.predictor.predict(twin) if self.predictor else None
        rec = RecommendationEngine.generate_recommendation(twin, findings, sim, ml)

        return ScenarioResult(
            scenario_id=7,
            name="Latency Optimized Configuration Violates Mandatory Policy",
            description="A candidate achieves sub-millisecond database queries by creating an illegal direct bypass link.",
            initial_findings_count=0,
            proposed_change="Add direct link emp_ws1 <-> db_srv and ALLOW rule bypassing firewalls",
            resulting_findings=findings,
            sim_metrics=sim,
            ml_prediction=ml,
            recommendation=rec
        )

    def _scenario_8_multi_candidate_comparison(self) -> ScenarioResult:
        twin = self.base_twin.clone()
        optimizer = ConfigurationOptimizer()
        opt_res = optimizer.optimize(twin)

        best_cand = opt_res.best_candidate
        chosen_twin = best_cand.twin if best_cand else twin
        findings = self.analyzer.analyze_network_security(chosen_twin)
        sim = self.sim_engine.simulate_network(chosen_twin)
        ml = self.predictor.predict(chosen_twin) if self.predictor else None
        rec = RecommendationEngine.generate_recommendation(chosen_twin, findings, sim, ml)

        return ScenarioResult(
            scenario_id=8,
            name="Multi-Candidate Configuration Optimization Comparison",
            description=f"Evaluated {opt_res.total_candidates_evaluated} candidates. Selected safest feasible configuration.",
            initial_findings_count=0,
            proposed_change=f"Optimized parameters: {best_cand.description if best_cand else 'None'}",
            resulting_findings=findings,
            sim_metrics=sim,
            ml_prediction=ml,
            recommendation=rec
        )

"""
NetTwin Secure - Dataset Generator
Generates reproducible, realistic training and evaluation datasets
by varying configurations, mutating firewall rules, link states, and routes,
and labeling via the deterministic security and simulation engines.
"""

import os
import random
from typing import List, Dict, Any, Optional
import pandas as pd
from .network_model import NetworkDigitalTwin, FirewallRule, NetworkLink
from .security_analyzer import SecurityAnalyzer
from .simulation_engine import NetworkSimulationEngine
from .feature_extractor import FeatureExtractor


class DatasetGenerator:
    """
    Synthesizes labeled configuration datasets without fabrication:
    every sample is evaluated through the actual security analyzer
    and simulation engine to obtain ground-truth labels.
    """

    def __init__(self, base_twin: NetworkDigitalTwin, random_seed: int = 1337):
        self.base_twin = base_twin
        self.random_seed = random_seed
        self.analyzer = SecurityAnalyzer()
        self.sim_engine = NetworkSimulationEngine()

    def generate_dataset(self, num_samples: int = 120, output_csv_path: Optional[str] = None) -> pd.DataFrame:
        random.seed(self.random_seed)
        records: List[Dict[str, Any]] = []

        # 1. Include pristine baseline
        base_features = FeatureExtractor.extract_features(self.base_twin)
        base_findings = self.analyzer.analyze_network_security(self.base_twin)
        base_sim = self.sim_engine.simulate_network(self.base_twin)
        base_record = {
            "config_id": "BASE-CONFIG",
            **base_features,
            "security_violations_count": len([f for f in base_findings if f.severity in ("CRITICAL", "HIGH")]),
            "is_safe": 1 if len([f for f in base_findings if f.severity in ("CRITICAL", "HIGH")]) == 0 else 0,
            "modeled_latency": base_sim.average_path_latency,
            "modeled_availability": base_sim.availability_ratio,
            "service_disruption_score": base_sim.service_disruption_score,
            "mutation_type": "baseline"
        }
        records.append(base_record)

        # 2. Generate systematic variations
        mutation_types = [
            "add_employee_to_db_rule",
            "add_any_any_rule",
            "expose_mgmt_ssh",
            "fail_core_link",
            "fail_edge_link",
            "disable_web_server",
            "disable_app_server",
            "reduce_bandwidth",
            "increase_latency",
            "safe_qos_tuning",
            "safe_rule_reorder",
            "add_isolated_monitor_rule",
            "safe_internal_route_tweak"
        ]

        for i in range(1, num_samples):
            candidate = self.base_twin.clone()
            mtype = random.choice(mutation_types)

            if mtype == "add_employee_to_db_rule":
                # Violates POL-001
                bad_rule = FirewallRule(
                    id=f"MUT-EMP-DB-{i}",
                    priority=5,
                    src_zone="Employee",
                    dst_zone="Database",
                    src_node="ANY",
                    dst_node="db_srv",
                    protocol="TCP",
                    dst_port=5432,
                    action="ALLOW",
                    description="Unsafe employee direct DB access"
                )
                candidate.add_firewall_rule(bad_rule)

            elif mtype == "add_any_any_rule":
                # Violates POL-006
                bad_rule = FirewallRule(
                    id=f"MUT-ANY-{i}",
                    priority=1,
                    src_zone="ANY",
                    dst_zone="ANY",
                    src_node="ANY",
                    dst_node="ANY",
                    protocol="ANY",
                    dst_port=0,
                    action="ALLOW",
                    description="Unsafe ANY ANY ALLOW"
                )
                candidate.add_firewall_rule(bad_rule)

            elif mtype == "expose_mgmt_ssh":
                # Violates POL-003
                bad_rule = FirewallRule(
                    id=f"MUT-PUB-SSH-{i}",
                    priority=8,
                    src_zone="External",
                    dst_zone="Management",
                    src_node="ext_net",
                    dst_node="admin_ws",
                    protocol="TCP",
                    dst_port=22,
                    action="ALLOW",
                    description="Expose SSH to public"
                )
                candidate.add_firewall_rule(bad_rule)

            elif mtype == "fail_core_link":
                for link in candidate.links:
                    if link.source == "core_rt" and link.destination == "internal_fw":
                        link.status = "down"
                    if link.source == "internal_fw" and link.destination == "core_rt":
                        link.status = "down"

            elif mtype == "fail_edge_link":
                for link in candidate.links:
                    if link.source == "edge_fw" and link.destination == "web_srv":
                        link.status = "down"

            elif mtype == "disable_web_server":
                candidate.nodes["web_srv"].enabled = False

            elif mtype == "disable_app_server":
                candidate.nodes["app_srv"].enabled = False

            elif mtype == "reduce_bandwidth":
                for link in candidate.links:
                    link.bandwidth = max(10.0, link.bandwidth * random.uniform(0.1, 0.5))

            elif mtype == "increase_latency":
                for link in candidate.links:
                    link.latency = link.latency + random.uniform(5.0, 25.0)

            elif mtype == "safe_qos_tuning":
                # Safe optimization
                for link in candidate.links:
                    link.bandwidth = min(40000.0, link.bandwidth * 1.5)
                    link.latency = max(0.2, link.latency * 0.8)

            elif mtype == "safe_rule_reorder":
                # Safe adjustment
                for r in candidate.firewall_rules:
                    if r.id == "FW-005":
                        r.priority = 45

            elif mtype == "add_isolated_monitor_rule":
                safe_rule = FirewallRule(
                    id=f"MUT-MON-{i}",
                    priority=75,
                    src_zone="Management",
                    dst_zone="Monitoring",
                    src_node="admin_ws",
                    dst_node="ids_mon",
                    protocol="UDP",
                    dst_port=514,
                    action="ALLOW",
                    description="Admin telemetry monitoring flow"
                )
                candidate.add_firewall_rule(safe_rule)

            elif mtype == "safe_internal_route_tweak":
                # Add redundant route
                pass

            candidate.rebuild_graph()

            # Execute real security analysis & simulation for deterministic ground-truth labels
            features = FeatureExtractor.extract_features(candidate)
            findings = self.analyzer.analyze_network_security(candidate)
            sim_metrics = self.sim_engine.simulate_network(candidate)

            crit_high_findings = [f for f in findings if f.severity in ("CRITICAL", "HIGH")]
            is_safe = 1 if (len(crit_high_findings) == 0 and sim_metrics.critical_services_online and sim_metrics.availability_ratio >= 0.85) else 0

            record = {
                "config_id": f"CFG-{i:04d}",
                **features,
                "security_violations_count": len(crit_high_findings),
                "is_safe": is_safe,
                "modeled_latency": sim_metrics.average_path_latency,
                "modeled_availability": sim_metrics.availability_ratio,
                "service_disruption_score": sim_metrics.service_disruption_score,
                "mutation_type": mtype
            }
            records.append(record)

        df = pd.DataFrame(records)

        if output_csv_path:
            os.makedirs(os.path.dirname(os.path.abspath(output_csv_path)), exist_ok=True)
            df.to_csv(output_csv_path, index=False)

        return df

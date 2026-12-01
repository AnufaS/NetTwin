"""
NetTwin Secure - Feature Extractor
Transforms network digital twin topologies, configurations, and rules into numerical ML feature vectors.
"""

from typing import Dict, Any, List
import numpy as np
from .network_model import NetworkDigitalTwin


class FeatureExtractor:
    """
    Extracts structured numerical and categorical features from a digital twin
    for machine learning classification and regression pipelines.
    """

    FEATURE_NAMES = [
        "num_nodes",
        "num_links",
        "active_nodes",
        "active_links",
        "num_firewall_rules",
        "num_allow_rules",
        "num_deny_rules",
        "num_routes",
        "open_ports_count",
        "edge_density",
        "has_any_to_any_rule",
        "employee_db_rule_present",
        "external_mgmt_rule_present",
        "critical_nodes_enabled_ratio",
        "avg_link_latency",
        "avg_link_bandwidth",
        "max_link_packet_loss",
        "db_in_degree",
        "app_in_degree",
        "web_in_degree"
    ]

    @classmethod
    def extract_features(cls, twin: NetworkDigitalTwin) -> Dict[str, float]:
        """Extracts feature dictionary from a given NetworkDigitalTwin instance."""
        num_nodes = len(twin.nodes)
        num_links = len(twin.links)
        active_nodes = sum(1 for n in twin.nodes.values() if n.enabled)
        active_links = sum(1 for l in twin.links if l.status == "up")

        rules = [r for r in twin.firewall_rules if r.enabled]
        num_rules = len(rules)
        num_allow = sum(1 for r in rules if r.action == "ALLOW")
        num_deny = sum(1 for r in rules if r.action == "DENY")
        num_routes = len([rt for rt in twin.routes if rt.enabled])

        open_ports = sum(len(n.ports) for n in twin.nodes.values() if n.enabled)

        # Graph edge density
        max_possible_edges = num_nodes * (num_nodes - 1) if num_nodes > 1 else 1
        edge_density = active_links / max_possible_edges

        # Security rule patterns
        has_any_any = 1.0 if any(r.src_zone == "ANY" and r.dst_zone == "ANY" and r.action == "ALLOW" for r in rules) else 0.0
        emp_db = 1.0 if any((r.src_zone == "Employee" or r.src_node in ("emp_ws1", "emp_ws2")) and
                            (r.dst_zone == "Database" or r.dst_node == "db_srv") and
                            r.action == "ALLOW" for r in rules) else 0.0
        ext_mgmt = 1.0 if any(r.src_zone == "External" and r.dst_port in (22, 3389, 8443, 8080) and r.action == "ALLOW" for r in rules) else 0.0

        # Critical nodes enabled ratio
        critical_nodes = [n for n in twin.nodes.values() if n.criticality in ("critical", "high")]
        crit_ratio = (sum(1 for n in critical_nodes if n.enabled) / len(critical_nodes)) if critical_nodes else 1.0

        # Link metrics
        active_l_objs = [l for l in twin.links if l.status == "up"]
        avg_lat = float(np.mean([l.latency for l in active_l_objs])) if active_l_objs else 999.0
        avg_bw = float(np.mean([l.bandwidth for l in active_l_objs])) if active_l_objs else 0.0
        max_loss = float(max([l.packet_loss for l in active_l_objs])) if active_l_objs else 1.0

        # In-degrees for key services in twin.graph
        db_in = float(twin.graph.in_degree("db_srv")) if "db_srv" in twin.graph else 0.0
        app_in = float(twin.graph.in_degree("app_srv")) if "app_srv" in twin.graph else 0.0
        web_in = float(twin.graph.in_degree("web_srv")) if "web_srv" in twin.graph else 0.0

        return {
            "num_nodes": float(num_nodes),
            "num_links": float(num_links),
            "active_nodes": float(active_nodes),
            "active_links": float(active_links),
            "num_firewall_rules": float(num_rules),
            "num_allow_rules": float(num_allow),
            "num_deny_rules": float(num_deny),
            "num_routes": float(num_routes),
            "open_ports_count": float(open_ports),
            "edge_density": round(float(edge_density), 4),
            "has_any_to_any_rule": has_any_any,
            "employee_db_rule_present": emp_db,
            "external_mgmt_rule_present": ext_mgmt,
            "critical_nodes_enabled_ratio": round(float(crit_ratio), 4),
            "avg_link_latency": round(avg_lat, 2),
            "avg_link_bandwidth": round(avg_bw, 1),
            "max_link_packet_loss": round(max_loss, 4),
            "db_in_degree": db_in,
            "app_in_degree": app_in,
            "web_in_degree": web_in
        }

    @classmethod
    def extract_vector(cls, twin: NetworkDigitalTwin) -> List[float]:
        feat_dict = cls.extract_features(twin)
        return [feat_dict[fname] for fname in cls.FEATURE_NAMES]

"""
NetTwin Secure - Deterministic Security Verification Engine
Implements strict firewall rule ordering, default-deny semantic evaluation,
mandatory security constraints, and policy finding detection.
"""

from dataclasses import dataclass
from typing import List, Dict, Any, Optional, Tuple
import yaml
import networkx as nx
from .network_model import NetworkDigitalTwin, FirewallRule, NetworkNode


@dataclass
class SecurityFinding:
    severity: str          # CRITICAL, HIGH, MEDIUM, LOW, INFO
    title: str
    affected_source: str
    affected_destination: str
    relevant_rule_id: Optional[str]
    path: Optional[List[str]]
    evidence: str
    explanation: str
    remediation: str
    is_confirmed_violation: bool = True  # True if deterministic policy breach, False if heuristic/ML finding


class SecurityAnalyzer:
    """
    Evaluates firewall rules, ACLs, zone segmentations, and mandatory security policies.
    Enforces default-deny semantics and priority evaluation.
    """

    def __init__(self, policy_config_path: Optional[str] = None):
        self.mandatory_policies = []
        if policy_config_path:
            self.load_policies(policy_config_path)

    def load_policies(self, policy_config_path: str):
        with open(policy_config_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
            self.mandatory_policies = data.get("mandatory_policies", [])

    def evaluate_packet(self, twin: NetworkDigitalTwin, src_id: str, dst_id: str, protocol: str = "TCP", dst_port: int = 80) -> Tuple[str, Optional[FirewallRule]]:
        """
        Determines whether traffic from src_id to dst_id is permitted by firewall rules.
        Follows priority ordering (ascending) and strict default-deny.
        Returns ("ALLOW" / "DENY", matching_rule).
        """
        src_node = twin.nodes.get(src_id)
        dst_node = twin.nodes.get(dst_id)

        if not src_node or not dst_node:
            return ("DENY", None)

        if not src_node.enabled or not dst_node.enabled:
            return ("DENY", None)

        for rule in twin.firewall_rules:
            if not rule.enabled:
                continue

            # Check Zone Match
            if rule.src_zone != "ANY" and rule.src_zone != src_node.zone:
                continue
            if rule.dst_zone != "ANY" and rule.dst_zone != dst_node.zone:
                continue

            # Check Node Match
            if rule.src_node != "ANY" and rule.src_node != src_id:
                continue
            if rule.dst_node != "ANY" and rule.dst_node != dst_id:
                continue

            # Check Protocol Match
            if rule.protocol != "ANY" and rule.protocol != protocol:
                continue

            # Check Port Match
            if rule.dst_port != 0 and rule.dst_port != dst_port:
                continue

            # First matching rule wins
            return (rule.action, rule)

        # Default Deny if no rule matched
        return ("DENY", None)

    def is_traffic_authorized_and_reachable(self, twin: NetworkDigitalTwin, src_id: str, dst_id: str, protocol: str = "TCP", dst_port: int = 80) -> Tuple[bool, str, Optional[List[str]]]:
        """
        Checks both:
        1. Firewall Authorization (Default Deny)
        2. Physical/Logical Graph Reachability
        Returns (is_permitted_and_reachable, reason, path).
        """
        # Step 1: Authorization
        action, rule = self.evaluate_packet(twin, src_id, dst_id, protocol, dst_port)
        if action != "ALLOW":
            rule_id = rule.id if rule else "DEFAULT_DENY"
            return (False, f"Blocked by firewall policy ({rule_id})", None)

        # Step 2: Graph Reachability
        if not nx.has_path(twin.graph, src_id, dst_id):
            return (False, "Authorized by policy, but no physical/active route path exists in topology", None)

        try:
            path = nx.shortest_path(twin.graph, src_id, dst_id, weight="latency")
            return (True, f"Authorized by rule {rule.id} and path available", path)
        except Exception:
            return (False, "Path calculation error", None)

    def analyze_network_security(self, twin: NetworkDigitalTwin) -> List[SecurityFinding]:
        """
        Performs full deterministic security verification against mandatory policies.
        Detects:
        - Direct employee-to-database access
        - External-to-database access
        - Restricted management port public exposure
        - Overly permissive rules (ANY/ANY ALLOW)
        - Shadowed/conflicting rules
        - Lateral movement from DMZ to internal database
        - Critical service reachability
        """
        findings: List[SecurityFinding] = []

        # 1. Check for Overly Permissive Rules
        for rule in twin.firewall_rules:
            if not rule.enabled:
                continue
            if rule.action == "ALLOW" and rule.src_zone == "ANY" and rule.dst_zone == "ANY" and rule.src_node == "ANY" and rule.dst_node == "ANY":
                findings.append(SecurityFinding(
                    severity="CRITICAL",
                    title="Overly Permissive Firewall Rule (Any-to-Any)",
                    affected_source="ANY",
                    affected_destination="ANY",
                    relevant_rule_id=rule.id,
                    path=None,
                    evidence=f"Rule {rule.id} grants unrestricted ALLOW from ANY to ANY on port {rule.dst_port}.",
                    explanation="Broad wildcard ALLOW rules eliminate network perimeter security boundaries and bypass zone defense-in-depth.",
                    remediation="Scope the rule to explicit source/destination IP addresses or zones and specific destination service ports."
                ))

        # 2. Check Mandatory Policy: Employee to Database Direct Access
        employee_nodes = twin.get_nodes_in_zone("Employee")
        db_nodes = twin.get_nodes_in_zone("Database")

        for emp in employee_nodes:
            for db in db_nodes:
                for port in (db.ports or [5432]):
                    action, rule = self.evaluate_packet(twin, emp.id, db.id, "TCP", port)
                    if action == "ALLOW":
                        path = None
                        if nx.has_path(twin.graph, emp.id, db.id):
                            path = nx.shortest_path(twin.graph, emp.id, db.id)
                        findings.append(SecurityFinding(
                            severity="CRITICAL",
                            title="Direct Employee-to-Database Access Permitted",
                            affected_source=emp.id,
                            affected_destination=db.id,
                            relevant_rule_id=rule.id if rule else None,
                            path=path,
                            evidence=f"Firewall rule '{rule.id if rule else 'UNKNOWN'}' allows {emp.id} ({emp.zone}) -> {db.id} ({db.zone}) on port {port}.",
                            explanation="Violates mandatory enterprise segmentation policy POL-001. Workstations must never have direct SQL access to databases.",
                            remediation=f"Delete or modify rule '{rule.id if rule else ''}' to deny Employee zone traffic to Database zone. Enforce 3-tier App routing."
                        ))

        # 3. Check Mandatory Policy: External to Database Direct Access
        ext_nodes = twin.get_nodes_in_zone("External")
        for ext in ext_nodes:
            for db in db_nodes:
                for port in (db.ports or [5432]):
                    action, rule = self.evaluate_packet(twin, ext.id, db.id, "TCP", port)
                    if action == "ALLOW":
                        path = None
                        if nx.has_path(twin.graph, ext.id, db.id):
                            path = nx.shortest_path(twin.graph, ext.id, db.id)
                        findings.append(SecurityFinding(
                            severity="CRITICAL",
                            title="Direct External-to-Database Access Permitted",
                            affected_source=ext.id,
                            affected_destination=db.id,
                            relevant_rule_id=rule.id if rule else None,
                            path=path,
                            evidence=f"External host {ext.id} is authorized to reach database {db.id} on port {port}.",
                            explanation="Violates mandatory security policy POL-002. Direct public database exposure creates critical risk of data exfiltration and ransomware.",
                            remediation="Immediately drop perimeter traffic targeting internal database subnets."
                        ))

        # 4. Check Mandatory Policy: Public Management Port Exposure
        mgmt_ports = [22, 3389, 8443, 23, 8080]
        for ext in ext_nodes:
            for node_id, node in twin.nodes.items():
                if node.zone == "External":
                    continue
                for port in mgmt_ports:
                    action, rule = self.evaluate_packet(twin, ext.id, node_id, "TCP", port)
                    if action == "ALLOW":
                        findings.append(SecurityFinding(
                            severity="HIGH",
                            title="Public Exposure of Sensitive Management Port",
                            affected_source=ext.id,
                            affected_destination=node_id,
                            relevant_rule_id=rule.id if rule else None,
                            path=nx.shortest_path(twin.graph, ext.id, node_id) if nx.has_path(twin.graph, ext.id, node_id) else None,
                            evidence=f"Rule '{rule.id if rule else ''}' permits External access to {node_id} on management port {port}.",
                            explanation="Violates policy POL-003. Administrative management services must only be accessible from isolated Management subnets or via VPN.",
                            remediation=f"Restrict access to port {port} on {node_id} exclusively to the Management security zone."
                        ))

        # 5. Check Lateral Movement: DMZ to Database
        dmz_nodes = twin.get_nodes_in_zone("DMZ")
        for dmz in dmz_nodes:
            for db in db_nodes:
                for port in (db.ports or [5432]):
                    action, rule = self.evaluate_packet(twin, dmz.id, db.id, "TCP", port)
                    if action == "ALLOW":
                        findings.append(SecurityFinding(
                            severity="HIGH",
                            title="Unauthorized Lateral Movement (DMZ to Database)",
                            affected_source=dmz.id,
                            affected_destination=db.id,
                            relevant_rule_id=rule.id if rule else None,
                            path=nx.shortest_path(twin.graph, dmz.id, db.id) if nx.has_path(twin.graph, dmz.id, db.id) else None,
                            evidence=f"DMZ node {dmz.id} can directly reach database {db.id} on port {port}.",
                            explanation="Violates policy POL-004. Compromise of a DMZ web server should not allow immediate access to backend data stores.",
                            remediation="Isolate DMZ from Database tier; route queries strictly through the Application tier."
                        ))

        # 6. Check Shadowed Rules (Rules that can never be reached due to prior broader rules)
        active_rules = [r for r in twin.firewall_rules if r.enabled]
        for i in range(len(active_rules)):
            r1 = active_rules[i]
            for j in range(i + 1, len(active_rules)):
                r2 = active_rules[j]
                # If r1 supersedes r2
                if (r1.src_zone in (r2.src_zone, "ANY") and
                    r1.dst_zone in (r2.dst_zone, "ANY") and
                    r1.src_node in (r2.src_node, "ANY") and
                    r1.dst_node in (r2.dst_node, "ANY") and
                    r1.protocol in (r2.protocol, "ANY") and
                    (r1.dst_port == 0 or r1.dst_port == r2.dst_port)):
                    if r1.action != r2.action:
                        findings.append(SecurityFinding(
                            severity="MEDIUM",
                            title=f"Conflicting / Shadowed Firewall Rule ({r2.id})",
                            affected_source=r2.src_node,
                            affected_destination=r2.dst_node,
                            relevant_rule_id=r2.id,
                            path=None,
                            evidence=f"Rule {r2.id} (priority {r2.priority}, action {r2.action}) is shadowed by prior rule {r1.id} (priority {r1.priority}, action {r1.action}).",
                            explanation="Higher priority rule matches the same or broader traffic set with an opposing action, causing this rule to never be evaluated.",
                            remediation="Review rule priorities and consolidate firewall policy logic."
                        ))
                    break

        # 7. Check Critical Service Reachability
        critical_nodes = [n for n in twin.nodes.values() if n.criticality == "critical" and n.type in ("web_server", "app_server", "database_server")]
        for cnode in critical_nodes:
            if not cnode.enabled:
                findings.append(SecurityFinding(
                    severity="HIGH",
                    title=f"Critical Service Node Disabled ({cnode.id})",
                    affected_source="SYSTEM",
                    affected_destination=cnode.id,
                    relevant_rule_id=None,
                    path=None,
                    evidence=f"Node {cnode.id} is marked as disabled in digital twin configuration.",
                    explanation="Critical enterprise business tier is offline, causing full service disruption.",
                    remediation=f"Restore and enable node {cnode.id}."
                ))

        return findings

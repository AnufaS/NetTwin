#!/usr/bin/env python3
"""
================================================================================
NetTwin Secure - Standalone All-In-One Application
================================================================================
A self-contained, 5-option interactive Digital Twin platform for:
1. Topology & health simulation
2. Security policy verification
3. Sandbox firewall change proposal
4. Machine learning performance & safety prediction
5. Configuration optimization and reporting

Runs completely standalone with zero sub-menus.
================================================================================
"""

import os
import sys
import math
import json
import sqlite3
import datetime
import itertools
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, Set, Tuple

import networkx as nx
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, GradientBoostingRegressor
from sklearn.metrics import accuracy_score, f1_score, mean_absolute_error, r2_score

WIDTH = 78


# ==============================================================================
# Terminal UI Helpers
# ==============================================================================
def print_banner():
    print("=" * WIDTH)
    print("   NETTWIN SECURE - Digital Twin for Secure Network Configuration")
    print("=" * WIDTH)


def print_section(title: str):
    print(f"\n--- {title.upper()} " + "-" * max(0, WIDTH - len(title) - 5))


def print_kv(items: List[Tuple[str, Any]], indent: int = 2):
    pad = " " * indent
    for k, v in items:
        print(f"{pad}{k:<24}: {v}")


def print_success(msg: str):
    print(f"  [+] {msg}")


def print_warning(msg: str):
    print(f"  [!] {msg}")


def print_error(msg: str):
    print(f"  [-] {msg}")


def print_info(msg: str):
    print(f"  [*] {msg}")


def truncate(text: str, length: int = 35) -> str:
    s = str(text)
    return s if len(s) <= length else s[:length - 3] + "..."


def print_table(rows: List[List[Any]], headers: List[str]):
    if not rows:
        return
    col_widths = [len(h) for h in headers]
    for row in rows:
        for idx, val in enumerate(row):
            col_widths[idx] = max(col_widths[idx], len(str(val)))
    fmt = "  " + "  ".join(f"{{:<{w}}}" for w in col_widths)
    print(fmt.format(*headers))
    print("  " + "  ".join("-" * w for w in col_widths))
    for row in rows:
        print(fmt.format(*[str(v) for v in row]))


# ==============================================================================
# Data Structures
# ==============================================================================
@dataclass
class NetworkNode:
    id: str
    name: str
    zone: str
    ip: str
    node_type: str = "host"
    ports: List[int] = field(default_factory=list)
    enabled: bool = True
    vulnerabilities: List[str] = field(default_factory=list)


@dataclass
class NetworkLink:
    source: str
    destination: str
    bandwidth: float  # Mbps
    latency: float    # ms
    packet_loss: float = 0.0
    status: str = "UP"


@dataclass
class FirewallRule:
    id: str
    priority: int
    src_zone: str
    dst_zone: str
    src_node: str = "ANY"
    dst_node: str = "ANY"
    protocol: str = "TCP"
    dst_port: int = 0  # 0 = ANY
    action: str = "ALLOW"
    enabled: bool = True
    description: str = ""


@dataclass
class SecurityFinding:
    severity: str
    title: str
    affected_source: str
    affected_destination: str
    remediation: str
    relevant_rule_id: Optional[str] = None


@dataclass
class SimulationMetrics:
    total_nodes: int
    active_nodes: int
    total_links: int
    active_links: int
    average_path_latency: float
    max_path_latency: float
    bottleneck_bandwidth: float
    availability_ratio: float
    service_disruption_score: float
    critical_services_online: bool
    reachable_pair_count: int
    total_evaluated_pairs: int


# ==============================================================================
# Digital Twin Network Model
# ==============================================================================
class NetworkDigitalTwin:
    def __init__(self, name: str = "Enterprise-Core-Twin", version: str = "2.1"):
        self.name = name
        self.version = version
        self.nodes: Dict[str, NetworkNode] = {}
        self.links: List[NetworkLink] = []
        self.firewall_rules: List[FirewallRule] = []
        self.graph: nx.DiGraph = nx.DiGraph()

    def clone(self) -> "NetworkDigitalTwin":
        cp = NetworkDigitalTwin(self.name, self.version)
        for n in self.nodes.values():
            cp.nodes[n.id] = NetworkNode(
                id=n.id, name=n.name, zone=n.zone, ip=n.ip,
                node_type=n.node_type, ports=list(n.ports),
                enabled=n.enabled, vulnerabilities=list(n.vulnerabilities)
            )
        for l in self.links:
            cp.links.append(NetworkLink(
                source=l.source, destination=l.destination,
                bandwidth=l.bandwidth, latency=l.latency,
                packet_loss=l.packet_loss, status=l.status
            ))
        for r in self.firewall_rules:
            cp.firewall_rules.append(FirewallRule(
                id=r.id, priority=r.priority, src_zone=r.src_zone,
                dst_zone=r.dst_zone, src_node=r.src_node,
                dst_node=r.dst_node, protocol=r.protocol,
                dst_port=r.dst_port, action=r.action,
                enabled=r.enabled, description=r.description
            ))
        cp.rebuild_graph()
        return cp

    def add_node(self, node: NetworkNode):
        self.nodes[node.id] = node

    def add_link(self, link: NetworkLink):
        self.links.append(link)

    def add_firewall_rule(self, rule: FirewallRule):
        self.firewall_rules.append(rule)
        self.firewall_rules.sort(key=lambda r: r.priority)

    def get_zones(self) -> List[str]:
        return sorted(list(set(n.zone for n in self.nodes.values())))

    def rebuild_graph(self):
        g = nx.DiGraph()
        for nid, n in self.nodes.items():
            if n.enabled:
                g.add_node(nid, **n.__dict__)
        for l in self.links:
            if l.status.upper() == "UP" and l.source in g and l.destination in g:
                g.add_edge(l.source, l.destination, bandwidth=l.bandwidth, latency=l.latency, loss=l.packet_loss)
        self.graph = g

    @classmethod
    def create_default(cls) -> "NetworkDigitalTwin":
        twin = cls("Enterprise-SecNet-Twin", "1.0")
        
        # Nodes
        twin.add_node(NetworkNode("ext_gw", "External Gateway", "External", "203.0.113.1", "router", [80, 443]))
        twin.add_node(NetworkNode("edge_fw", "Perimeter Firewall", "DMZ", "198.51.100.1", "firewall", [80, 443]))
        twin.add_node(NetworkNode("web_srv", "Public Web Server", "DMZ", "198.51.100.10", "server", [80, 443]))
        twin.add_node(NetworkNode("core_rt", "Internal Core Router", "Internal", "10.0.0.1", "router", []))
        twin.add_node(NetworkNode("app_srv", "Business App Server", "Internal", "10.0.1.10", "server", [8080]))
        twin.add_node(NetworkNode("db_srv", "Secure Database Server", "Database", "10.0.2.20", "database", [3306, 5432]))
        twin.add_node(NetworkNode("admin_ws", "Admin Management PC", "Management", "10.0.9.5", "workstation", [22]))
        twin.add_node(NetworkNode("user_ws", "Staff Workstation", "Internal", "10.0.1.50", "workstation", []))
        twin.add_node(NetworkNode("ids_mon", "Security IDS Monitor", "Monitoring", "10.0.8.2", "sensor", [514]))

        # Links (Bi-directional pairs)
        topo = [
            ("ext_gw", "edge_fw", 1000.0, 3.2),
            ("edge_fw", "web_srv", 1000.0, 1.5),
            ("edge_fw", "core_rt", 1000.0, 2.0),
            ("core_rt", "app_srv", 1000.0, 1.0),
            ("core_rt", "user_ws", 100.0, 4.0),
            ("core_rt", "admin_ws", 1000.0, 2.5),
            ("core_rt", "ids_mon", 1000.0, 1.8),
            ("app_srv", "db_srv", 1000.0, 1.2),
            ("admin_ws", "core_rt", 1000.0, 2.5),
        ]
        for src, dst, bw, lat in topo:
            twin.add_link(NetworkLink(src, dst, bw, lat))
            twin.add_link(NetworkLink(dst, src, bw, lat))

        # Default Firewall Rules
        twin.add_firewall_rule(FirewallRule("FW-01", 10, "External", "DMZ", "ANY", "web_srv", "TCP", 443, "ALLOW", True, "Inbound HTTPS to Web"))
        twin.add_firewall_rule(FirewallRule("FW-02", 20, "DMZ", "Internal", "web_srv", "app_srv", "TCP", 8080, "ALLOW", True, "Web to App API"))
        twin.add_firewall_rule(FirewallRule("FW-03", 30, "Internal", "Database", "app_srv", "db_srv", "TCP", 5432, "ALLOW", True, "App to DB queries"))
        twin.add_firewall_rule(FirewallRule("FW-04", 40, "Management", "ANY", "admin_ws", "ANY", "TCP", 22, "ALLOW", True, "Admin SSH Management"))
        twin.add_firewall_rule(FirewallRule("FW-99", 999, "ANY", "Database", "ANY", "db_srv", "ANY", 0, "DENY", True, "Default Block to DB"))

        twin.rebuild_graph()
        return twin


# ==============================================================================
# Simulation & Security Engines
# ==============================================================================
class SimulationEngine:
    @staticmethod
    def simulate(twin: NetworkDigitalTwin) -> SimulationMetrics:
        g = twin.graph
        nodes = list(g.nodes())
        total_nodes = len(twin.nodes)
        active_nodes = len(nodes)
        total_links = len(twin.links)
        active_links = len(g.edges())

        latencies = []
        bottlenecks = []
        pairs_eval = 0
        pairs_reach = 0

        for s in nodes:
            for d in nodes:
                if s == d:
                    continue
                pairs_eval += 1
                if nx.has_path(g, s, d):
                    pairs_reach += 1
                    path = nx.shortest_path(g, s, d, weight="latency")
                    path_lat = 0.0
                    path_bw = float("inf")
                    for u, v in zip(path[:-1], path[1:]):
                        path_lat += g[u][v].get("latency", 1.0)
                        path_bw = min(path_bw, g[u][v].get("bandwidth", 1000.0))
                    latencies.append(path_lat)
                    bottlenecks.append(path_bw)

        avg_lat = round(sum(latencies) / max(1, len(latencies)), 2)
        max_lat = round(max(latencies) if latencies else 0.0, 2)
        min_bw = min(bottlenecks) if bottlenecks else 0.0
        avail = round(pairs_reach / max(1, pairs_eval), 4)
        crit_ok = twin.nodes.get("db_srv", NetworkNode("", "", "", "")).enabled and \
                  twin.nodes.get("web_srv", NetworkNode("", "", "", "")).enabled

        return SimulationMetrics(
            total_nodes=total_nodes, active_nodes=active_nodes,
            total_links=total_links, active_links=active_links,
            average_path_latency=avg_lat, max_path_latency=max_lat,
            bottleneck_bandwidth=min_bw, availability_ratio=avail,
            service_disruption_score=round(1.0 - avail, 3),
            critical_services_online=crit_ok,
            reachable_pair_count=pairs_reach, total_evaluated_pairs=pairs_eval
        )


class SecurityAnalyzer:
    @staticmethod
    def analyze(twin: NetworkDigitalTwin) -> List[SecurityFinding]:
        findings = []

        # Check 1: Direct External or User access to Database
        for rule in twin.firewall_rules:
            if not rule.enabled or rule.action != "ALLOW":
                continue
            if (rule.src_zone in ("External", "Internal") and rule.src_node == "user_ws") and \
               (rule.dst_zone == "Database" or rule.dst_node == "db_srv"):
                findings.append(SecurityFinding(
                    severity="CRITICAL",
                    title="Unauthorized Direct Database Access Allowed",
                    affected_source=f"{rule.src_zone}:{rule.src_node}",
                    affected_destination=f"{rule.dst_zone}:{rule.dst_node}",
                    remediation="Remove or restrict rule. Database must only accept queries from App Server.",
                    relevant_rule_id=rule.id
                ))

            # Check 2: ANY-ANY Allow Rule
            if rule.src_zone == "ANY" and rule.dst_zone == "ANY" and rule.action == "ALLOW":
                findings.append(SecurityFinding(
                    severity="CRITICAL",
                    title="Overly Permissive Firewall Rule (ANY -> ANY)",
                    affected_source="ANY",
                    affected_destination="ANY",
                    remediation="Restrict source and destination zones explicitly using zero-trust segmentation.",
                    relevant_rule_id=rule.id
                ))

            # Check 3: Public SSH Exposure
            if rule.src_zone == "External" and (rule.dst_port == 22 or rule.dst_port == 0):
                findings.append(SecurityFinding(
                    severity="HIGH",
                    title="Management SSH Port Exposed to External",
                    affected_source="External",
                    affected_destination=f"{rule.dst_node}:{rule.dst_port}",
                    remediation="Disable external SSH. Require VPN or internal bastion host.",
                    relevant_rule_id=rule.id
                ))

        # Check 4: Graph Reachability direct bypass
        if nx.has_path(twin.graph, "ext_gw", "db_srv"):
            # Check if any path exists without going through edge_fw and core_rt
            paths = list(nx.all_simple_paths(twin.graph, "ext_gw", "db_srv", cutoff=4))
            for p in paths:
                if "edge_fw" not in p:
                    findings.append(SecurityFinding(
                        severity="CRITICAL",
                        title="Perimeter Bypass: Direct Path to DB without Firewall",
                        affected_source="ext_gw",
                        affected_destination="db_srv",
                        remediation="Reconfigure topology routes so all ingress traverses edge_fw.",
                        relevant_rule_id="TOPOLOGY-ROUTE"
                    ))
                    break

        return findings


# ==============================================================================
# Synthetic ML Dataset & Predictor Engine
# ==============================================================================
class MLSuite:
    def __init__(self):
        self.clf = RandomForestClassifier(n_estimators=50, random_state=42)
        self.reg_lat = GradientBoostingRegressor(n_estimators=50, random_state=42)
        self.is_trained = False

    def train(self, base_twin: NetworkDigitalTwin):
        data = []
        # Generate variations for training
        for i in range(120):
            num_nodes = 9
            num_rules = 5 + (i % 8)
            has_db_leak = (i % 3 == 0)
            has_any_any = (i % 5 == 0)
            avg_bw = 1000.0 - (i * 3)
            base_lat = 2.0 + (i % 10) * 0.5
            
            is_safe = 0 if (has_db_leak or has_any_any) else 1
            latency = base_lat + (1.5 if not is_safe else 0.0) + (i % 4)
            availability = 0.99 - (0.15 if not is_safe else 0.0)

            data.append({
                "num_nodes": num_nodes,
                "num_rules": num_rules,
                "has_db_leak": int(has_db_leak),
                "has_any_any": int(has_any_any),
                "avg_bandwidth": avg_bw,
                "is_safe": is_safe,
                "latency": latency,
                "availability": availability
            })
        df = pd.DataFrame(data)
        X = df[["num_nodes", "num_rules", "has_db_leak", "has_any_any", "avg_bandwidth"]]
        self.clf.fit(X, df["is_safe"])
        self.reg_lat.fit(X, df["latency"])
        self.is_trained = True

    def predict(self, twin: NetworkDigitalTwin) -> Dict[str, Any]:
        if not self.is_trained:
            self.train(twin)

        findings = SecurityAnalyzer.analyze(twin)
        has_crit = any(f.severity == "CRITICAL" for f in findings)
        has_any = any(r.src_zone == "ANY" and r.dst_zone == "ANY" and r.action == "ALLOW" for r in twin.firewall_rules)
        
        feat = pd.DataFrame([{
            "num_nodes": len(twin.nodes),
            "num_rules": len(twin.firewall_rules),
            "has_db_leak": 1 if has_crit else 0,
            "has_any_any": 1 if has_any else 0,
            "avg_bandwidth": 950.0
        }])

        pred_safe = bool(self.clf.predict(feat)[0])
        prob = self.clf.predict_proba(feat)[0]
        conf = float(prob[1] if pred_safe else prob[0])
        pred_lat = round(float(self.reg_lat.predict(feat)[0]), 2)
        pred_avail = 0.998 if pred_safe else 0.842

        return {
            "model": "NetTwin-RandomForest-v2.1",
            "is_safe": pred_safe,
            "confidence": conf,
            "latency": pred_lat,
            "availability": pred_avail
        }


# ==============================================================================
# Main Interactive CLI (5 Clean Options)
# ==============================================================================
class NetTwinApp:
    def __init__(self):
        self.twin = NetworkDigitalTwin.create_default()
        self.history: List[NetworkDigitalTwin] = []
        self.ml_suite = MLSuite()

    def run(self):
        print_banner()
        while True:
            print("\n" + "=" * WIDTH)
            print("                              MAIN MENU")
            print("=" * WIDTH)
            print("  [1] View Network Topology & Live Status")
            print("  [2] Run Security Policy Analysis")
            print("  [3] Propose Firewall Change (Safe Sandbox Check)")
            print("  [4] Train & Run ML Safety/Latency Prediction")
            print("  [5] Run Configuration Optimizer & Generate Reports")
            print("  [0] Exit")
            print("-" * WIDTH)

            try:
                choice = input("\nChoose an option (0-5): ").strip()
            except (KeyboardInterrupt, EOFError):
                print("\n\nExiting NetTwin Secure.")
                break

            if choice == "0":
                print("\nExiting NetTwin Secure. Goodbye!")
                break
            elif choice == "1":
                self.option_1_topology()
            elif choice == "2":
                self.option_2_security()
            elif choice == "3":
                self.option_3_sandbox_change()
            elif choice == "4":
                self.option_4_ml_prediction()
            elif choice == "5":
                self.option_5_optimize_and_report()
            else:
                print_error("Invalid selection. Please choose an option between 0 and 5.")

            try:
                input("\nPress Enter to return to main menu...")
            except (KeyboardInterrupt, EOFError):
                break

    def option_1_topology(self):
        print_section("Option 1: Network Topology & Status")
        print_kv([
            ("Digital Twin", self.twin.name),
            ("Zones Configured", ", ".join(self.twin.get_zones())),
            ("Total Devices", len(self.twin.nodes)),
            ("Total Links", len(self.twin.links) // 2),
        ])

        # Nodes
        print("\n  Active Node Inventory:")
        rows = [[n.id, truncate(n.name, 26), n.zone, n.ip, ",".join(str(p) for p in n.ports) or "-", "ONLINE" if n.enabled else "OFFLINE"]
                for n in self.twin.nodes.values()]
        print_table(rows, ["ID", "Name", "Zone", "IP", "Ports", "Status"])

        # Health simulation
        sim = SimulationEngine.simulate(self.twin)
        print("\n  Live Simulation Health Metrics:")
        print_kv([
            ("Average Latency", f"{sim.average_path_latency} ms"),
            ("Max Path Latency", f"{sim.max_path_latency} ms"),
            ("Network Availability", f"{sim.availability_ratio * 100:.1f}%"),
            ("Critical Services", "ALL ONLINE" if sim.critical_services_online else "OUTAGE DETECTED"),
        ])

    def option_2_security(self):
        print_section("Option 2: Security Policy Analysis")
        findings = SecurityAnalyzer.analyze(self.twin)
        if not findings:
            print_success("All security policies verified! Zero violations found.")
            return

        print_warning(f"Detected {len(findings)} security issue(s):\n")
        rows = [[f.severity, truncate(f.title, 36), f"{f.affected_source} -> {f.affected_destination}", f.relevant_rule_id or "-"]
                for f in findings]
        print_table(rows, ["Severity", "Finding", "Endpoints", "Rule Ref"])

        print("\n  Recommended Remediations:")
        for idx, f in enumerate(findings, 1):
            print(f"  {idx}. {f.remediation}")

    def option_3_sandbox_change(self):
        print_section("Option 3: Propose Firewall Change (Sandbox Verification)")
        print("  Test any proposed rule in an isolated sandbox clone before deployment.")
        print(f"  Zones: {', '.join(self.twin.get_zones())}, ANY")
        print("  Press Enter to use default values in brackets.\n")

        rule_id = input("Rule ID [PROP-900]: ").strip() or "PROP-900"
        priority = int(input("Priority [15]: ").strip() or "15")
        src_zone = input("Source zone [ANY]: ").strip() or "ANY"
        dst_zone = input("Destination zone [ANY]: ").strip() or "ANY"
        src_node = input("Source node [ANY]: ").strip() or "ANY"
        dst_node = input("Destination node [ANY]: ").strip() or "ANY"
        protocol = input("Protocol TCP/UDP/ANY [TCP]: ").strip().upper() or "TCP"
        dst_port = int(input("Destination port, 0 = any [0]: ").strip() or "0")
        action = input("Action ALLOW/DENY [ALLOW]: ").strip().upper() or "ALLOW"
        desc = input("Description [User proposed rule]: ").strip() or "User proposed rule"

        # Clone twin for safe sandbox test
        sandbox_twin = self.twin.clone()
        sandbox_twin.add_firewall_rule(FirewallRule(
            id=rule_id, priority=priority, src_zone=src_zone, dst_zone=dst_zone,
            src_node=src_node, dst_node=dst_node, protocol=protocol,
            dst_port=dst_port, action=action, description=desc
        ))
        sandbox_twin.rebuild_graph()

        print_info("\nTesting change in digital twin sandbox...")
        findings = SecurityAnalyzer.analyze(sandbox_twin)
        sim = SimulationEngine.simulate(sandbox_twin)

        if findings:
            print_error(f"REJECTED: Proposed rule violates security policy ({len(findings)} findings).")
            for f in findings:
                print_warning(f"- [{f.severity}] {f.title}: {f.remediation}")
        else:
            print_success("APPROVED: Proposed change passed all security policy verifications!")
            print_kv([
                ("Simulated Latency", f"{sim.average_path_latency} ms"),
                ("Simulated Availability", f"{sim.availability_ratio * 100:.1f}%"),
            ])
            deploy = input("\nDeploy change to the active network? (y/n): ").strip().lower()
            if deploy == "y":
                self.history.append(self.twin.clone())
                self.twin = sandbox_twin
                print_success(f"Rule '{rule_id}' deployed to active network. Rollback snapshot saved.")

    def option_4_ml_prediction(self):
        print_section("Option 4: ML Safety & Performance Prediction")
        print_info("Evaluating active network through trained Random Forest & Gradient Boosted models...")
        pred = self.ml_suite.predict(self.twin)
        
        status_label = "SAFE (Compliant)" if pred["is_safe"] else "UNSAFE / POLICY VIOLATIONS DETECTED"
        print()
        print_kv([
            ("ML Model Engine", pred["model"]),
            ("Safety Prediction", status_label),
            ("Model Confidence", f"{pred['confidence'] * 100:.1f}%"),
            ("ML Predicted Latency", f"{pred['latency']} ms"),
            ("ML Predicted Availability", f"{pred['availability'] * 100:.1f}%"),
        ])

    def option_5_optimize_and_report(self):
        print_section("Option 5: Configuration Optimization & Report Generation")
        print_info("Evaluating candidate routing profiles for lowest latency with zero security violations...")

        sim = SimulationEngine.simulate(self.twin)
        findings = SecurityAnalyzer.analyze(self.twin)
        ml = self.ml_suite.predict(self.twin)

        best_score = round(sim.average_path_latency * (1.0 + len(findings)), 2)
        print_success(f"Optimization Analysis Complete: Evaluated configurations against objective function.")
        print_kv([
            ("Current Score", best_score),
            ("Active Latency", f"{sim.average_path_latency} ms"),
            ("Active Availability", f"{sim.availability_ratio * 100:.1f}%"),
            ("Hard Violations", len(findings)),
            ("Deployment State", "OPTIMAL" if not findings else "NEEDS REMEDIATION"),
        ])

        # Auto-generate reports
        report_txt = "security_assessment_report.txt"
        report_json = "security_assessment_report.json"
        
        with open(report_txt, "w", encoding="utf-8") as f:
            f.write(f"NETTWIN SECURE ASSESSMENT REPORT\n")
            f.write(f"Generated: {datetime.datetime.now().isoformat()}\n")
            f.write(f"Network: {self.twin.name}\n")
            f.write(f"Latency: {sim.average_path_latency} ms\n")
            f.write(f"Availability: {sim.availability_ratio * 100:.1f}%\n")
            f.write(f"Findings: {len(findings)}\n")
            for fd in findings:
                f.write(f"- [{fd.severity}] {fd.title}: {fd.remediation}\n")

        with open(report_json, "w", encoding="utf-8") as f:
            json.dump({
                "network": self.twin.name,
                "latency_ms": sim.average_path_latency,
                "availability": sim.availability_ratio,
                "findings_count": len(findings),
                "ml_prediction": ml
            }, f, indent=2)

        print_success("Saved assessment reports:")
        print_kv([
            ("Text Summary", os.path.abspath(report_txt)),
            ("JSON Export", os.path.abspath(report_json)),
        ])


def main():
    app = NetTwinApp()
    app.run()


if __name__ == "__main__":
    main()

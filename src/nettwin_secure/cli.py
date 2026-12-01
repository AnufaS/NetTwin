"""
NetTwin Secure - Clean 5-Option Console CLI & Command Dispatcher
Direct 5-option interactive console menu with NO sub-options.
"""

import json
import os
import argparse
import pandas as pd

from .settings import (
    DEFAULT_NETWORK_PATH, SECURITY_POLICIES_PATH, OPTIMIZER_CONFIG_PATH,
    MODEL_CONFIG_PATH, DATA_DIR, MODELS_DIR, REPORTS_DIR, SQLITE_DB_PATH
)
from .network_model import NetworkDigitalTwin, NetworkNode, NetworkLink, FirewallRule, RouteDefinition
from .validators import ConfigurationValidator
from .security_analyzer import SecurityAnalyzer
from .simulation_engine import NetworkSimulationEngine
from .feature_extractor import FeatureExtractor
from .dataset_generator import DatasetGenerator
from .ml_trainer import MLTrainer
from .ml_predictor import MLPredictor
from .optimizer import ConfigurationOptimizer
from .recommendation_engine import RecommendationEngine
from .scenario_runner import ScenarioRunner
from .report_generator import ReportGenerator
from .database import AuditDatabase
from .audit_logger import AuditLogger
from .utils import (
    WIDTH, print_banner, print_table, print_section, print_step, print_kv,
    print_success, print_warning, print_error, print_info, truncate
)

MENU_OPTIONS = [
    (1, "View Network Topology & Status"),
    (2, "Run Security Policy Analysis"),
    (3, "Propose Firewall Change (Safe Sandbox Check)"),
    (4, "Train & Run ML Safety/Latency Prediction"),
    (5, "Run Configuration Optimizer & Auto-Generate Reports"),
    (0, "Exit"),
]


class NetTwinCLI:
    def __init__(self):
        self.twin = NetworkDigitalTwin.load_from_yaml(str(DEFAULT_NETWORK_PATH))
        self.history_stack = []
        self.analyzer = SecurityAnalyzer(str(SECURITY_POLICIES_PATH))
        self.sim_engine = NetworkSimulationEngine()
        self.db = AuditDatabase(str(SQLITE_DB_PATH))
        self.logger = AuditLogger(str(SQLITE_DB_PATH))
        self.predictor = MLPredictor(str(MODELS_DIR))
        self.optimizer = ConfigurationOptimizer(str(OPTIMIZER_CONFIG_PATH), str(MODELS_DIR))

    @staticmethod
    def print_menu():
        print()
        print_section("Main Menu")
        for num, label in MENU_OPTIONS:
            print(f"  [{num}] {label}")
        print("-" * WIDTH)

    def run_menu(self):
        print_banner()
        actions = {
            "1": self.option_view_topology,
            "2": self.option_analyze_security,
            "3": self.option_propose_firewall,
            "4": self.option_ml_workflow,
            "5": self.option_optimize_and_report,
        }
        show_menu = True
        while True:
            if show_menu:
                self.print_menu()
            show_menu = True
            try:
                choice = input("\nChoose an option (0-5): ").strip()
            except (KeyboardInterrupt, EOFError):
                print("\n\nGoodbye!")
                break

            if choice == "0":
                print("\nGoodbye!")
                break
            action = actions.get(choice)
            if action is None:
                print_error("Invalid selection. Choose a number from 0 to 5.")
                show_menu = False
                continue

            try:
                action()
            except ValueError:
                print_error("Invalid input. A number was expected.")
            except (KeyboardInterrupt, EOFError):
                print("\n\nCancelled.")
            except Exception as e:
                print_error(f"Unexpected error: {e}")

            try:
                input("\nPress Enter to continue...")
            except (KeyboardInterrupt, EOFError):
                print()
                break

    # Option 1: View Topology & Status
    def option_view_topology(self):
        print_section("Option 1: Network Topology & Status")
        print_kv([
            ("Network", f"{self.twin.name} (v{self.twin.version})"),
            ("Zones", ", ".join(self.twin.get_zones())),
        ])

        nodes_data = [
            [n.id, truncate(n.name, 34), n.zone, n.ip,
             ",".join(str(p) for p in n.ports) or "-",
             "online" if n.enabled else "OFFLINE"]
            for n in self.twin.nodes.values()
        ]
        print("\n  Nodes")
        print_table(nodes_data, ["ID", "Name", "Zone", "IP", "Ports", "Status"])

        def props(l):
            return (l.bandwidth, l.latency, l.packet_loss, l.status)

        by_pair = {(l.source, l.destination): l for l in self.twin.links}
        links_data, seen = [], set()
        for (src, dst), l in by_pair.items():
            if (src, dst) in seen:
                continue
            seen.add((src, dst))
            rev = by_pair.get((dst, src))
            if rev is not None and props(rev) == props(l):
                seen.add((dst, src))
                label = f"{src} <-> {dst}"
            else:
                label = f"{src} -> {dst}"
            links_data.append([
                label, f"{l.bandwidth:g} Mbps", f"{l.latency:g} ms",
                f"{l.packet_loss * 100:.1f}%", l.status.lower(),
            ])
        print("\n  Links")
        print_table(links_data, ["Connection", "Bandwidth", "Latency", "Loss", "Status"])

        # Run quick baseline simulation check
        sim = self.sim_engine.simulate_network(self.twin)
        print("\n  Live Simulation Health")
        print_kv([
            ("Avg Latency", f"{sim.average_path_latency} ms"),
            ("Availability", f"{sim.availability_ratio * 100:.1f}%"),
            ("Critical Services", "ONLINE" if sim.critical_services_online else "OUTAGE DETECTED"),
        ])

        plot_path = os.path.join(str(REPORTS_DIR), "network_topology.png")
        try:
            self.twin.render_topology_plot(plot_path)
            print_info(f"\nDiagram saved to {plot_path}")
        except Exception as e:
            print_warning(f"Could not save topology diagram: {e}")

    # Option 2: Run Security Policy Analysis
    def option_analyze_security(self):
        print_section("Option 2: Security Policy Analysis")
        findings = self.analyzer.analyze_network_security(self.twin)
        if not findings:
            print_success("All mandatory policies satisfied. No security violations found!")
            return

        print_warning(f"{len(findings)} security finding(s) detected:\n")
        table_data = [
            [f.severity, truncate(f.title, 44),
             f"{f.affected_source}>{f.affected_destination}", f.relevant_rule_id or "-"]
            for f in findings
        ]
        print_table(table_data, ["Severity", "Finding", "Endpoints", "Rule"])
        print("\n  Remediation Actions")
        for i, text in enumerate(dict.fromkeys(f.remediation for f in findings), 1):
            print(f"  {i}. {text}")

    # Option 3: Propose Firewall Change (Safe Sandbox Check)
    def option_propose_firewall(self):
        print_section("Option 3: Propose Firewall Change (Sandbox Verification)")
        print(f"  Available Zones: {', '.join(self.twin.get_zones())}, ANY")
        print("  Press Enter to accept default values in brackets.\n")
        
        rule_id = input("Rule ID [PROP-001]: ").strip() or "PROP-001"
        priority = int(input("Priority [15]: ").strip() or "15")
        src_zone = input("Source zone [ANY]: ").strip() or "ANY"
        dst_zone = input("Destination zone [ANY]: ").strip() or "ANY"
        src_node = input("Source node [ANY]: ").strip() or "ANY"
        dst_node = input("Destination node [ANY]: ").strip() or "ANY"
        protocol = input("Protocol TCP/UDP/ANY [TCP]: ").strip().upper() or "TCP"
        dst_port = int(input("Destination port, 0 = any [0]: ").strip() or "0")
        action = input("Action ALLOW/DENY [ALLOW]: ").strip().upper() or "ALLOW"
        desc = input("Description [User proposed rule]: ").strip() or "User proposed rule"

        candidate = self.twin.clone()
        new_rule = FirewallRule(
            id=rule_id,
            priority=priority,
            src_zone=src_zone,
            dst_zone=dst_zone,
            src_node=src_node,
            dst_node=dst_node,
            protocol=protocol,
            dst_port=dst_port,
            action=action,
            description=desc
        )
        candidate.add_firewall_rule(new_rule)
        candidate.rebuild_graph()

        print_info("\nEvaluating proposed rule in isolated digital twin sandbox...")
        findings = self.analyzer.analyze_network_security(candidate)
        sim = self.sim_engine.simulate_network(candidate)
        ml = self.predictor.predict(candidate) if self.predictor.is_available else None
        rec = RecommendationEngine.generate_recommendation(candidate, findings, sim, ml)

        print()
        if rec.status == "SAFE_TO_DEPLOY":
            print_success(f"{rec.status}: {rec.explanation}")
            deploy = input("\nDeploy change to the active network? (y/n): ").strip().lower()
            if deploy == "y":
                self.history_stack.append(self.twin.clone())
                self.twin = candidate
                self.logger.log_action("FIREWALL_RULE_ADDED", f"Added rule {rule_id}")
                print_success("Deployed successfully. Snapshot saved for rollback.")
        else:
            print_error(f"{rec.status}: {rec.rejection_reason}")
            for step in dict.fromkeys(rec.remediation_steps):
                print_info(f"- {step}")

    # Option 4: Train & Run ML Safety/Latency Prediction (Automatic, Direct)
    def option_ml_workflow(self):
        print_section("Option 4: ML Safety & Performance Prediction")
        
        # If models are not trained yet, automatically train them without sub-options
        if not self.predictor.is_available:
            print_info("No trained models detected. Automatically generating dataset and training...")
            csv_path = os.path.join(str(DATA_DIR), "nettwin_dataset.csv")
            gen = DatasetGenerator(self.twin)
            df = gen.generate_dataset(num_samples=120, output_csv_path=csv_path)
            trainer = MLTrainer(str(MODELS_DIR))
            meta = trainer.train_models(df)
            self.predictor.load_models()
            print_success("Models trained successfully!")
        
        print_info("Running ML inference on active network configuration...")
        pred = self.predictor.predict(self.twin)
        print_kv([
            ("Model Version", pred.model_version),
            ("Safety Prediction", "SAFE" if pred.is_safe_predicted else "UNSAFE / RISKY"),
            ("Confidence", f"{pred.safety_confidence * 100:.1f}%"),
            ("Predicted Latency", f"{pred.predicted_latency} ms"),
            ("Predicted Availability", f"{pred.predicted_availability * 100:.1f}%"),
        ])

    # Option 5: Run Configuration Optimizer & Generate Reports
    def option_optimize_and_report(self):
        print_section("Option 5: Configuration Optimization & Report Generation")
        print_info("Finding optimal configuration with minimal latency and zero violations...")
        
        opt_res = self.optimizer.optimize(self.twin)
        print_kv([
            ("Engine", opt_res.optimizer_used),
            ("Candidates Evaluated", f"{opt_res.total_candidates_evaluated}"),
            ("Feasible Candidates", f"{opt_res.feasible_candidates_count}"),
            ("Infeasible Candidates", f"{opt_res.infeasible_candidates_count}"),
        ])
        print()
        if opt_res.best_candidate:
            b = opt_res.best_candidate
            print_success(f"Best Configuration: {b.candidate_id}")
            print_kv([
                ("Description", b.description),
                ("Score", b.objective_score),
                ("Latency", f"{b.latency} ms"),
                ("Availability", f"{b.availability * 100:.1f}%"),
                ("Violations", b.mandatory_violations),
            ], indent=4)
        else:
            print_warning("No candidate met all hard constraints.")

        print_info("\nGenerating security assessment and topology reports...")
        findings = self.analyzer.analyze_network_security(self.twin)
        sim = self.sim_engine.simulate_network(self.twin)
        ml_pred = self.predictor.predict(self.twin) if self.predictor.is_available else None

        txt_path = os.path.join(str(REPORTS_DIR), "security_assessment_report.txt")
        json_path = os.path.join(str(REPORTS_DIR), "security_assessment_report.json")
        plot_path = os.path.join(str(REPORTS_DIR), "network_topology.png")

        ReportGenerator.generate_txt_report(self.twin, findings, sim, ml_pred, opt_res, txt_path)
        ReportGenerator.generate_json_report(self.twin, findings, sim, ml_pred, opt_res, json_path)
        try:
            self.twin.render_topology_plot(plot_path)
        except Exception:
            pass

        print_success("Reports generated successfully:")
        print_kv([
            ("Text Report", txt_path),
            ("JSON Report", json_path),
            ("Topology Diagram", plot_path),
        ], indent=4)

    # CLI automated flag demonstration
    def run_demonstration(self):
        print_section("Automated Demonstration")
        self.option_view_topology()
        self.option_analyze_security()
        self.option_ml_workflow()
        self.option_optimize_and_report()


def main():
    parser = argparse.ArgumentParser(description="NetTwin Secure — ML-Powered Digital Twin for Secure Network Configuration")
    parser.add_argument("--demo", action="store_true", help="Run the complete automated demonstration without user input")
    parser.add_argument("--verify", action="store_true", help="Verify network security policies")
    parser.add_argument("--train", action="store_true", help="Generate dataset and train ML models")
    parser.add_argument("--evaluate", action="store_true", help="Evaluate trained ML models")
    parser.add_argument("--report", action="store_true", help="Generate security assessment reports")
    parser.add_argument("--topology", action="store_true", help="Display network topology summary")
    parser.add_argument("--optimize", action="store_true", help="Run configuration optimizer")

    args = parser.parse_args()
    cli = NetTwinCLI()
    if any(vars(args).values()):
        print_banner()

    if args.demo:
        cli.run_demonstration()
    elif args.verify:
        cli.option_analyze_security()
    elif args.train or args.evaluate:
        cli.option_ml_workflow()
    elif args.report or args.optimize:
        cli.option_optimize_and_report()
    elif args.topology:
        cli.option_view_topology()
    else:
        cli.run_menu()


if __name__ == "__main__":
    main()

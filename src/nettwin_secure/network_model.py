"""
NetTwin Secure - Network Digital Twin Model
Uses NetworkX directed graphs to represent nodes, links, security zones, and services.
"""

from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Any, Tuple
import copy
import yaml
import json
import networkx as nx


@dataclass
class NetworkNode:
    id: str
    name: str
    type: str  # workstation, admin_workstation, external, firewall, router, switch, web_server, app_server, database_server, ids_monitoring
    ip: str
    zone: str  # External, Employee, Management, DMZ, Application, Database, Monitoring
    criticality: str = "medium"  # low, medium, high, critical
    enabled: bool = True
    services: List[str] = field(default_factory=list)
    ports: List[int] = field(default_factory=list)


@dataclass
class NetworkLink:
    source: str
    destination: str
    bandwidth: float = 1000.0  # Mbps
    latency: float = 1.0       # ms
    packet_loss: float = 0.0   # ratio 0.0 - 1.0
    status: str = "up"         # up / down


@dataclass
class FirewallRule:
    id: str
    priority: int
    src_zone: str
    dst_zone: str
    src_node: str = "ANY"
    dst_node: str = "ANY"
    protocol: str = "TCP"  # TCP, UDP, ANY
    dst_port: int = 0      # 0 indicates any port
    action: str = "ALLOW"  # ALLOW / DENY
    enabled: bool = True
    description: str = ""


@dataclass
class RouteDefinition:
    id: str
    source: str
    destination: str
    path: List[str]
    enabled: bool = True


class NetworkDigitalTwin:
    """
    In-memory virtual representation of the computer network.
    Maintains nodes, links, firewall rules, routes, and NetworkX graph structure.
    """

    def __init__(self, name: str = "NetTwin-Model", version: str = "1.0.0", description: str = ""):
        self.name = name
        self.version = version
        self.description = description
        self.nodes: Dict[str, NetworkNode] = {}
        self.links: List[NetworkLink] = []
        self.firewall_rules: List[FirewallRule] = []
        self.routes: List[RouteDefinition] = []
        self.graph = nx.DiGraph()

    def add_node(self, node: NetworkNode):
        self.nodes[node.id] = node
        self.graph.add_node(
            node.id,
            name=node.name,
            type=node.type,
            ip=node.ip,
            zone=node.zone,
            criticality=node.criticality,
            enabled=node.enabled,
            services=node.services,
            ports=node.ports
        )

    def add_link(self, link: NetworkLink):
        self.links.append(link)
        if link.status == "up":
            self.graph.add_edge(
                link.source,
                link.destination,
                bandwidth=link.bandwidth,
                latency=link.latency,
                packet_loss=link.packet_loss,
                status=link.status
            )

    def add_firewall_rule(self, rule: FirewallRule):
        self.firewall_rules.append(rule)
        # Sort firewall rules by priority ascending (lower number = higher priority)
        self.firewall_rules.sort(key=lambda r: r.priority)

    def add_route(self, route: RouteDefinition):
        self.routes.append(route)

    def rebuild_graph(self):
        """Re-synchronizes NetworkX graph from current nodes and active links."""
        self.graph = nx.DiGraph()
        for node_id, node in self.nodes.items():
            self.graph.add_node(
                node_id,
                name=node.name,
                type=node.type,
                ip=node.ip,
                zone=node.zone,
                criticality=node.criticality,
                enabled=node.enabled,
                services=node.services,
                ports=node.ports
            )
        for link in self.links:
            if link.status == "up" and self.nodes.get(link.source, NetworkNode(link.source, "", "", "", "")).enabled and self.nodes.get(link.destination, NetworkNode(link.destination, "", "", "", "")).enabled:
                self.graph.add_edge(
                    link.source,
                    link.destination,
                    bandwidth=link.bandwidth,
                    latency=link.latency,
                    packet_loss=link.packet_loss,
                    status=link.status
                )

    def clone(self) -> 'NetworkDigitalTwin':
        """Deep copies the digital twin for safe, isolated candidate evaluations."""
        cloned = NetworkDigitalTwin(self.name, self.version, self.description)
        cloned.nodes = {k: copy.deepcopy(v) for k, v in self.nodes.items()}
        cloned.links = [copy.deepcopy(l) for l in self.links]
        cloned.firewall_rules = [copy.deepcopy(r) for r in self.firewall_rules]
        cloned.routes = [copy.deepcopy(rt) for rt in self.routes]
        cloned.rebuild_graph()
        return cloned

    def to_dict(self) -> Dict[str, Any]:
        return {
            "network_name": self.name,
            "version": self.version,
            "description": self.description,
            "nodes": [asdict(n) for n in self.nodes.values()],
            "links": [asdict(l) for l in self.links],
            "firewall_rules": [asdict(r) for r in self.firewall_rules],
            "routes": [asdict(rt) for rt in self.routes]
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'NetworkDigitalTwin':
        twin = cls(
            name=data.get("network_name", "NetTwin-Model"),
            version=data.get("version", "1.0.0"),
            description=data.get("description", "")
        )
        for n_data in data.get("nodes", []):
            node = NetworkNode(**n_data)
            twin.add_node(node)
        for l_data in data.get("links", []):
            link = NetworkLink(**l_data)
            twin.add_link(link)
        for r_data in data.get("firewall_rules", []):
            rule = FirewallRule(**r_data)
            twin.add_firewall_rule(rule)
        for rt_data in data.get("routes", []):
            route = RouteDefinition(**rt_data)
            twin.add_route(route)
        twin.rebuild_graph()
        return twin

    @classmethod
    def load_from_yaml(cls, filepath: str) -> 'NetworkDigitalTwin':
        with open(filepath, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        return cls.from_dict(data)

    def save_to_yaml(self, filepath: str):
        with open(filepath, "w", encoding="utf-8") as f:
            yaml.dump(self.to_dict(), f, sort_keys=False)

    def get_zones(self) -> List[str]:
        return sorted(list(set(n.zone for n in self.nodes.values())))

    def get_nodes_in_zone(self, zone: str) -> List[NetworkNode]:
        return [n for n in self.nodes.values() if n.zone == zone]

    def render_topology_plot(self, output_path: str) -> str:
        """
        Renders an optional topology plot to a PNG file using Matplotlib.
        Does not block or require GUI display.
        """
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        plt.figure(figsize=(12, 8))
        pos = nx.spring_layout(self.graph, seed=42)

        # Color mapping by zone
        zone_colors = {
            "External": "#e74c3c",
            "DMZ": "#e67e22",
            "Employee": "#3498db",
            "Management": "#9b59b6",
            "Application": "#2ecc71",
            "Database": "#f1c40f",
            "Monitoring": "#1abc9c"
        }

        node_colors = [zone_colors.get(self.nodes[n].zone, "#95a5a6") if n in self.nodes else "#95a5a6" for n in self.graph.nodes()]

        nx.draw_networkx_nodes(self.graph, pos, node_color=node_colors, node_size=1200, alpha=0.9)
        nx.draw_networkx_edges(self.graph, pos, arrowstyle="->", arrowsize=14, edge_color="#7f8c8d", width=1.5)
        nx.draw_networkx_labels(self.graph, pos, font_size=9, font_family="sans-serif", font_weight="bold")

        plt.title(f"NetTwin Secure Digital Twin: {self.name} ({len(self.nodes)} nodes, {len(self.links)} links)", fontsize=14, fontweight="bold")
        plt.axis("off")
        plt.tight_layout()
        plt.savefig(output_path, dpi=200)
        plt.close()
        return output_path

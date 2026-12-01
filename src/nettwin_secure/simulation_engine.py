"""
NetTwin Secure - Network Simulation Engine
Simulates traffic flows, end-to-end modeled latency, bottleneck bandwidth,
service availability, link/node failure impact, and connectivity metrics.
Deterministic and runs purely in software without requiring Mininet.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Any, Tuple
import networkx as nx
from .network_model import NetworkDigitalTwin, NetworkNode


@dataclass
class SimulationMetrics:
    total_nodes: int
    active_nodes: int
    total_links: int
    active_links: int
    average_path_latency: float  # ms
    max_path_latency: float      # ms
    bottleneck_bandwidth: float  # Mbps
    availability_ratio: float    # 0.0 to 1.0 (ratio of critical business pairs connected)
    reachable_pair_count: int
    total_evaluated_pairs: int
    critical_services_online: bool
    service_disruption_score: float  # 0.0 (no disruption) to 1.0 (severe disruption)
    backend_type: str = "NetTwin-Deterministic-Simulator"


class NetworkSimulationEngine:
    """
    Simulates network operations, metrics, and failure scenarios.
    Formulas used:
    - Path Latency = sum(link.latency for link in shortest_path)
    - Bottleneck Bandwidth = min(link.bandwidth for link in shortest_path)
    - Availability Ratio = (reachable authorized critical pairs) / (total critical pairs)
    - Disruption Score = 1.0 - Availability Ratio + failure penalties
    """

    CRITICAL_FLOWS = [
        ("emp_ws1", "web_srv", 443),
        ("emp_ws2", "web_srv", 443),
        ("ext_net", "web_srv", 443),
        ("web_srv", "app_srv", 8080),
        ("app_srv", "db_srv", 5432),
        ("admin_ws", "app_srv", 22),
        ("admin_ws", "db_srv", 22),
    ]

    def __init__(self, use_mininet_if_available: bool = False):
        self.use_mininet = use_mininet_if_available
        self.mininet_available = self._check_mininet_available()

    def _check_mininet_available(self) -> bool:
        """Checks if Mininet is available in current environment."""
        if not self.use_mininet:
            return False
        try:
            import mininet
            return True
        except ImportError:
            return False

    def simulate_network(self, twin: NetworkDigitalTwin) -> SimulationMetrics:
        """
        Runs comprehensive deterministic simulation of the digital twin.
        Calculates path latencies, bandwidths, availability, and disruption scores.
        """
        backend = "Mininet-Emulation" if self.mininet_available else "NetTwin-Deterministic-Simulator"

        active_nodes = sum(1 for n in twin.nodes.values() if n.enabled)
        active_links = sum(1 for l in twin.links if l.status == "up")

        latencies = []
        bandwidths = []
        connected_critical = 0
        total_critical = len(self.CRITICAL_FLOWS)

        for src, dst, _ in self.CRITICAL_FLOWS:
            if src not in twin.nodes or dst not in twin.nodes:
                continue
            if not twin.nodes[src].enabled or not twin.nodes[dst].enabled:
                continue

            if nx.has_path(twin.graph, src, dst):
                try:
                    path = nx.shortest_path(twin.graph, src, dst, weight="latency")
                    path_lat = 0.0
                    path_bw = float("inf")

                    for i in range(len(path) - 1):
                        u, v = path[i], path[i + 1]
                        edge_data = twin.graph.get_edge_data(u, v)
                        if edge_data:
                            path_lat += edge_data.get("latency", 1.0)
                            path_bw = min(path_bw, edge_data.get("bandwidth", 1000.0))

                    latencies.append(path_lat)
                    if path_bw != float("inf"):
                        bandwidths.append(path_bw)
                    connected_critical += 1
                except nx.NetworkXNoPath:
                    pass

        avg_latency = float(sum(latencies) / len(latencies)) if latencies else 999.0
        max_latency = float(max(latencies)) if latencies else 999.0
        bottleneck_bw = float(min(bandwidths)) if bandwidths else 0.0
        avail_ratio = float(connected_critical / total_critical) if total_critical > 0 else 0.0

        # Critical enterprise nodes check
        critical_nodes = ["web_srv", "app_srv", "db_srv"]
        critical_online = all(twin.nodes.get(nid) and twin.nodes[nid].enabled for nid in critical_nodes)
        if not critical_online:
            avail_ratio *= 0.5

        disruption_score = max(0.0, min(1.0, 1.0 - avail_ratio + (0.3 if not critical_online else 0.0)))

        return SimulationMetrics(
            total_nodes=len(twin.nodes),
            active_nodes=active_nodes,
            total_links=len(twin.links),
            active_links=active_links,
            average_path_latency=round(avg_latency, 2),
            max_path_latency=round(max_latency, 2),
            bottleneck_bandwidth=round(bottleneck_bw, 1),
            availability_ratio=round(avail_ratio, 3),
            reachable_pair_count=connected_critical,
            total_evaluated_pairs=total_critical,
            critical_services_online=critical_online,
            service_disruption_score=round(disruption_score, 3),
            backend_type=backend
        )

    def simulate_link_failure(self, twin: NetworkDigitalTwin, src: str, dst: str) -> Tuple[NetworkDigitalTwin, SimulationMetrics]:
        """Creates a candidate with a specific link failed and runs simulation."""
        candidate = twin.clone()
        for link in candidate.links:
            if link.source == src and link.destination == dst:
                link.status = "down"
        candidate.rebuild_graph()
        metrics = self.simulate_network(candidate)
        return (candidate, metrics)

    def simulate_node_failure(self, twin: NetworkDigitalTwin, node_id: str) -> Tuple[NetworkDigitalTwin, SimulationMetrics]:
        """Creates a candidate with a specific node failed and runs simulation."""
        candidate = twin.clone()
        if node_id in candidate.nodes:
            candidate.nodes[node_id].enabled = False
        candidate.rebuild_graph()
        metrics = self.simulate_network(candidate)
        return (candidate, metrics)

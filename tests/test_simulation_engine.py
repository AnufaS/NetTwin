"""
Tests for Network Simulation Engine
"""

import pytest


def test_baseline_simulation_metrics(default_twin, simulation_engine):
    metrics = simulation_engine.simulate_network(default_twin)
    assert metrics.active_nodes == len(default_twin.nodes)
    assert metrics.active_links == len(default_twin.links)
    assert metrics.availability_ratio >= 0.90
    assert metrics.average_path_latency > 0
    assert metrics.critical_services_online is True


def test_disabled_links_change_reachability(default_twin, simulation_engine):
    metrics_before = simulation_engine.simulate_network(default_twin)
    candidate, metrics_after = simulation_engine.simulate_link_failure(default_twin, "core_rt", "internal_fw")

    assert metrics_after.availability_ratio < metrics_before.availability_ratio
    assert metrics_after.service_disruption_score > metrics_before.service_disruption_score


def test_disabled_service_treated_as_unavailable(default_twin, simulation_engine):
    candidate, metrics = simulation_engine.simulate_node_failure(default_twin, "db_srv")
    assert metrics.critical_services_online is False
    assert metrics.service_disruption_score > 0.3


def test_latency_calculation_matches_shortest_path(default_twin, simulation_engine):
    # ext_net -> edge_fw -> web_srv
    # latencies: 18.5 + 1.2 = 19.7 ms
    import networkx as nx
    path = nx.shortest_path(default_twin.graph, "ext_net", "web_srv", weight="latency")
    assert path == ["ext_net", "edge_fw", "web_srv"]

    sum_lat = 0.0
    for i in range(len(path) - 1):
        sum_lat += default_twin.graph[path[i]][path[i+1]]["latency"]
    assert pytest.approx(sum_lat, 0.01) == 19.7

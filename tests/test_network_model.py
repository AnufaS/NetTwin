"""
Tests for Network Digital Twin Model
"""

import pytest
import os
from nettwin_secure.network_model import NetworkDigitalTwin, NetworkNode, NetworkLink, FirewallRule, RouteDefinition
from nettwin_secure.validators import ConfigurationValidator


def test_default_network_loads_and_has_nodes(default_twin):
    assert default_twin is not None
    assert len(default_twin.nodes) >= 10
    assert "emp_ws1" in default_twin.nodes
    assert "db_srv" in default_twin.nodes
    assert "edge_fw" in default_twin.nodes


def test_clone_independence(default_twin):
    cloned = default_twin.clone()
    assert len(cloned.nodes) == len(default_twin.nodes)

    # Mutating cloned node must not change original
    cloned.nodes["emp_ws1"].enabled = False
    assert default_twin.nodes["emp_ws1"].enabled is True
    assert cloned.nodes["emp_ws1"].enabled is False


def test_graph_edge_and_node_count(default_twin):
    assert default_twin.graph.number_of_nodes() == len(default_twin.nodes)
    assert default_twin.graph.number_of_edges() > 0


def test_validator_rejects_invalid_zone(default_twin):
    twin = default_twin.clone()
    twin.nodes["emp_ws1"].zone = "HACKER_ZONE"
    is_valid, errors = ConfigurationValidator.validate_digital_twin(twin)
    assert not is_valid
    assert any("invalid security zone" in e for e in errors)


def test_validator_rejects_duplicate_node_id(default_twin):
    twin = default_twin.clone()
    # Force duplicate node id via dictionary
    twin.nodes["dup"] = NetworkNode("emp_ws1", "Duplicate Node", "workstation", "10.99.1.1", "Employee")
    is_valid, errors = ConfigurationValidator.validate_digital_twin(twin)
    assert not is_valid
    assert any("Duplicate node ID detected" in e for e in errors)

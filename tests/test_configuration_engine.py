"""
Tests for Configuration Change Engine and Rollback
"""

import pytest
from nettwin_secure.configuration_engine import ConfigurationEngine
from nettwin_secure.network_model import FirewallRule


def test_proposed_change_does_not_mutate_original(default_twin):
    engine = ConfigurationEngine(default_twin)
    initial_rule_count = len(default_twin.firewall_rules)

    rule = FirewallRule("PROP-TEST-01", 12, "Employee", "DMZ", action="ALLOW")
    res = engine.propose_firewall_rule(rule)

    assert len(default_twin.firewall_rules) == initial_rule_count
    assert len(res.candidate_twin.firewall_rules) == initial_rule_count + 1


def test_rollback_restores_earlier_configuration(default_twin):
    engine = ConfigurationEngine(default_twin)

    # Apply candidate
    cand = default_twin.clone()
    cand.nodes["web_srv"].name = "Changed Web Server Name"
    engine.apply_candidate(cand)
    assert engine.current_twin.nodes["web_srv"].name == "Changed Web Server Name"

    # Rollback
    restored = engine.rollback()
    assert restored is not None
    assert engine.current_twin.nodes["web_srv"].name == default_twin.nodes["web_srv"].name


def test_invalid_configuration_reference_rejected(default_twin):
    engine = ConfigurationEngine(default_twin)
    bad_rule = FirewallRule("PROP-BAD", 10, "NonExistentZone", "DMZ", action="ALLOW")
    res = engine.propose_firewall_rule(bad_rule)

    assert not res.is_valid
    assert not res.is_accepted
    assert len(res.validation_errors) > 0

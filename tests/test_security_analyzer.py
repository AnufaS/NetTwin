"""
Tests for Deterministic Security Verification Engine
"""

import pytest
from nettwin_secure.network_model import FirewallRule


def test_default_configuration_passes_mandatory_security(default_twin, security_analyzer):
    findings = security_analyzer.analyze_network_security(default_twin)
    critical_high = [f for f in findings if f.severity in ("CRITICAL", "HIGH")]
    assert len(critical_high) == 0, f"Expected 0 violations on baseline, found: {critical_high}"


def test_direct_employee_to_database_rejected(default_twin, security_analyzer):
    twin = default_twin.clone()
    bad_rule = FirewallRule(
        id="TEST-BAD-01",
        priority=5,
        src_zone="Employee",
        dst_zone="Database",
        src_node="ANY",
        dst_node="db_srv",
        protocol="TCP",
        dst_port=5432,
        action="ALLOW",
        description="Direct employee SQL access"
    )
    twin.add_firewall_rule(bad_rule)
    twin.rebuild_graph()

    findings = security_analyzer.analyze_network_security(twin)
    violation_titles = [f.title for f in findings]
    assert any("Direct Employee-to-Database Access Permitted" in t for t in violation_titles)


def test_overly_permissive_any_any_detected(default_twin, security_analyzer):
    twin = default_twin.clone()
    twin.add_firewall_rule(FirewallRule(
        id="TEST-ANY-ANY",
        priority=1,
        src_zone="ANY",
        dst_zone="ANY",
        src_node="ANY",
        dst_node="ANY",
        protocol="ANY",
        dst_port=0,
        action="ALLOW",
        description="Allow all"
    ))
    twin.rebuild_graph()

    findings = security_analyzer.analyze_network_security(twin)
    assert any("Overly Permissive Firewall Rule" in f.title for f in findings)


def test_public_management_port_exposure_detected(default_twin, security_analyzer):
    twin = default_twin.clone()
    twin.add_firewall_rule(FirewallRule(
        id="TEST-PUB-SSH",
        priority=2,
        src_zone="External",
        dst_zone="Management",
        src_node="ext_net",
        dst_node="admin_ws",
        protocol="TCP",
        dst_port=22,
        action="ALLOW",
        description="Expose SSH to internet"
    ))
    twin.rebuild_graph()

    findings = security_analyzer.analyze_network_security(twin)
    assert any("Public Exposure of Sensitive Management Port" in f.title for f in findings)


def test_firewall_rule_priority_order(default_twin, security_analyzer):
    twin = default_twin.clone()
    # High priority DENY
    twin.add_firewall_rule(FirewallRule(
        id="TEST-PRIO-DENY",
        priority=5,
        src_zone="Employee",
        dst_zone="DMZ",
        src_node="ANY",
        dst_node="web_srv",
        protocol="TCP",
        dst_port=443,
        action="DENY"
    ))
    # Low priority ALLOW
    twin.add_firewall_rule(FirewallRule(
        id="TEST-PRIO-ALLOW",
        priority=50,
        src_zone="Employee",
        dst_zone="DMZ",
        src_node="ANY",
        dst_node="web_srv",
        protocol="TCP",
        dst_port=443,
        action="ALLOW"
    ))

    action, rule = security_analyzer.evaluate_packet(twin, "emp_ws1", "web_srv", "TCP", 443)
    assert action == "DENY"
    assert rule.id == "TEST-PRIO-DENY"


def test_default_deny_behavior(default_twin, security_analyzer):
    twin = default_twin.clone()
    # Clear all firewall rules
    twin.firewall_rules = []
    action, rule = security_analyzer.evaluate_packet(twin, "emp_ws1", "web_srv", "TCP", 443)
    assert action == "DENY"
    assert rule is None

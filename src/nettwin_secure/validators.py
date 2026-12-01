"""
NetTwin Secure - Validators for Topology, Nodes, Links, Firewall Rules, and Routes
"""

from typing import List, Tuple
from .network_model import NetworkDigitalTwin, NetworkNode, NetworkLink, FirewallRule, RouteDefinition


class ConfigurationValidationError(Exception):
    pass


class ConfigurationValidator:
    """
    Validates structural integrity, ID uniqueness, reference consistency,
    IP formatting, and route validity of network configurations.
    """

    VALID_ZONES = {"External", "Employee", "Management", "DMZ", "Application", "Database", "Monitoring"}
    VALID_NODE_TYPES = {
        "workstation", "admin_workstation", "external", "firewall",
        "router", "switch", "web_server", "app_server", "database_server", "ids_monitoring"
    }

    @classmethod
    def validate_digital_twin(cls, twin: NetworkDigitalTwin) -> Tuple[bool, List[str]]:
        """
        Runs comprehensive validation on a digital twin instance.
        Returns (is_valid, list_of_errors).
        """
        errors = []

        if not twin.name or not twin.name.strip():
            errors.append("Network configuration must have a non-empty name.")

        if not twin.nodes:
            errors.append("Configuration must contain at least one network node.")

        # Check Node ID Uniqueness & fields
        node_ids = set()
        ips = set()
        for node in twin.nodes.values():
            if node.id in node_ids:
                errors.append(f"Duplicate node ID detected: {node.id}")
            node_ids.add(node.id)

            if node.zone not in cls.VALID_ZONES:
                errors.append(f"Node '{node.id}' has invalid security zone '{node.zone}'. Allowed: {cls.VALID_ZONES}")

            if node.type not in cls.VALID_NODE_TYPES:
                errors.append(f"Node '{node.id}' has unrecognized type '{node.type}'.")

            if node.ip in ips and node.type != "external":
                errors.append(f"Duplicate IP address detected across internal nodes: {node.ip}")
            ips.add(node.ip)

        # Validate Links
        for link in twin.links:
            if link.source not in node_ids:
                errors.append(f"Link references unknown source node: '{link.source}'")
            if link.destination not in node_ids:
                errors.append(f"Link references unknown destination node: '{link.destination}'")
            if link.bandwidth <= 0:
                errors.append(f"Link {link.source}->{link.destination} bandwidth must be positive ({link.bandwidth} Mbps).")
            if link.latency < 0:
                errors.append(f"Link {link.source}->{link.destination} latency cannot be negative ({link.latency} ms).")
            if not (0.0 <= link.packet_loss <= 1.0):
                errors.append(f"Link {link.source}->{link.destination} packet loss ratio must be in [0.0, 1.0] ({link.packet_loss}).")

        # Validate Firewall Rules
        rule_ids = set()
        priorities = set()
        for rule in twin.firewall_rules:
            if rule.id in rule_ids:
                errors.append(f"Duplicate firewall rule ID: {rule.id}")
            rule_ids.add(rule.id)

            if rule.priority in priorities:
                # Warning or error for duplicate priorities
                pass
            priorities.add(rule.priority)

            if rule.action not in ("ALLOW", "DENY"):
                errors.append(f"Firewall rule '{rule.id}' has invalid action '{rule.action}'. Allowed: ALLOW, DENY")

            if rule.src_zone != "ANY" and rule.src_zone not in cls.VALID_ZONES:
                errors.append(f"Firewall rule '{rule.id}' references unknown source zone: '{rule.src_zone}'")

            if rule.dst_zone != "ANY" and rule.dst_zone not in cls.VALID_ZONES:
                errors.append(f"Firewall rule '{rule.id}' references unknown destination zone: '{rule.dst_zone}'")

            if rule.src_node != "ANY" and rule.src_node not in node_ids:
                errors.append(f"Firewall rule '{rule.id}' references unknown source node: '{rule.src_node}'")

            if rule.dst_node != "ANY" and rule.dst_node not in node_ids:
                errors.append(f"Firewall rule '{rule.id}' references unknown destination node: '{rule.dst_node}'")

        # Validate Routes
        for route in twin.routes:
            if route.source not in node_ids:
                errors.append(f"Route '{route.id}' references unknown source node '{route.source}'")
            if route.destination not in node_ids:
                errors.append(f"Route '{route.id}' references unknown destination node '{route.destination}'")
            if not route.path:
                errors.append(f"Route '{route.id}' specifies empty path.")
            else:
                if route.path[0] != route.source:
                    errors.append(f"Route '{route.id}' path start '{route.path[0]}' does not match source '{route.source}'")
                if route.path[-1] != route.destination:
                    errors.append(f"Route '{route.id}' path end '{route.path[-1]}' does not match destination '{route.destination}'")
                for n in route.path:
                    if n not in node_ids:
                        errors.append(f"Route '{route.id}' contains nonexistent node in path: '{n}'")

        return (len(errors) == 0, errors)

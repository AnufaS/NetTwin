import pytest
import os
import sys

# Add src to sys.path so tests discover nettwin_secure
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from nettwin_secure.settings import DEFAULT_NETWORK_PATH, SECURITY_POLICIES_PATH, MODELS_DIR
from nettwin_secure.network_model import NetworkDigitalTwin, FirewallRule, NetworkLink
from nettwin_secure.security_analyzer import SecurityAnalyzer
from nettwin_secure.simulation_engine import NetworkSimulationEngine


@pytest.fixture
def default_twin():
    return NetworkDigitalTwin.load_from_yaml(str(DEFAULT_NETWORK_PATH))


@pytest.fixture
def security_analyzer():
    return SecurityAnalyzer(str(SECURITY_POLICIES_PATH))


@pytest.fixture
def simulation_engine():
    return NetworkSimulationEngine()

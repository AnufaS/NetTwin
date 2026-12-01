"""
NetTwin Secure - Settings and Path Definitions
"""

import os
from pathlib import Path

# Base Paths
BASE_DIR = Path(__file__).resolve().parent.parent.parent
CONFIG_DIR = BASE_DIR / "config"
DATA_DIR = BASE_DIR / "data" / "generated"
MODELS_DIR = BASE_DIR / "models"
DATABASE_DIR = BASE_DIR / "database"
REPORTS_DIR = BASE_DIR / "reports"
DOCS_DIR = BASE_DIR / "docs"

# Specific File Paths
DEFAULT_NETWORK_PATH = CONFIG_DIR / "default_network.yaml"
SECURITY_POLICIES_PATH = CONFIG_DIR / "security_policies.yaml"
OPTIMIZER_CONFIG_PATH = CONFIG_DIR / "optimizer.yaml"
MODEL_CONFIG_PATH = CONFIG_DIR / "model_config.yaml"
SQLITE_DB_PATH = DATABASE_DIR / "nettwin_history.db"

# Ensure runtime directories exist
for directory in [DATA_DIR, MODELS_DIR, DATABASE_DIR, REPORTS_DIR]:
    os.makedirs(directory, exist_ok=True)

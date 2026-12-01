#!/usr/bin/env python3
"""
NetTwin Secure - Main Application Entrypoint
Run interactive console or handle command line flags:
  python main.py
  python main.py --demo
  python main.py --verify
  python main.py --train
  python main.py --evaluate
  python main.py --report
  python main.py --topology
  python main.py --optimize
"""

import os
import sys
import warnings

# Hide third-party version/pickle warnings so the console output stays clean.
warnings.filterwarnings("ignore")

# Add src to python path for direct module resolution
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from nettwin_secure.cli import main

if __name__ == "__main__":
    main()

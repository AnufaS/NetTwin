#!/usr/bin/env python3
"""
Script to execute the automated demonstration of NetTwin Secure.
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from nettwin_secure.cli import NetTwinCLI


def main():
    cli = NetTwinCLI()
    cli.run_demonstration()


if __name__ == "__main__":
    main()

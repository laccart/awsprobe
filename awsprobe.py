#!/usr/bin/env python3
"""Entry point so the tool can be run as `python awsprobe.py ...` without installing."""

import sys

from awsprobe.cli import main

if __name__ == "__main__":
    sys.exit(main())

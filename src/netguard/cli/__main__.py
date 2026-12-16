"""Lets `python -m netguard.cli` work like the `netguard` command."""

import sys

from netguard.cli import main

sys.exit(main())

"""Offline policy, verdict, runner, and workflow security tests.

Importing this package lets `python3 -m unittest tests.test_verdict` work without PYTHONPATH.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

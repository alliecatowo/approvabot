"""Console-script entry point smoke tests (offline, no secrets)."""

from __future__ import annotations

import contextlib
import io
import re
import unittest
from pathlib import Path

from claude_review_gate import cli

REPO_ROOT = Path(__file__).resolve().parents[1]


class EntryPointTests(unittest.TestCase):
    def test_pyproject_declares_console_script(self) -> None:
        text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        match = re.search(r"\[project\.scripts\]\n(?P<body>(?:[^\[\n].*\n?)*)", text)
        self.assertIsNotNone(match)
        self.assertIn('claude-review-gate = "claude_review_gate.cli:main"', match["body"])

    def test_main_takes_argv_and_returns_int(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(["engine-digest"])
        self.assertIsInstance(rc, int)
        self.assertEqual(rc, 0)
        self.assertRegex(out.getvalue().strip(), r"^[0-9a-f]{64}$")

    def test_main_rejects_unknown_command(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["bogus"])
        self.assertNotEqual(ctx.exception.code, 0)


if __name__ == "__main__":
    unittest.main()

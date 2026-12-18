"""Deterministic offline regression tests for scripts/approvabot-config-check.py and quickstart docs."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "approvabot-config-check.py"
QUICKSTART_PATH = REPO_ROOT / "docs" / "approvabot-quickstart.md"

BASE_SHA = "b" * 40
HEAD_SHA = "a" * 40
NEW_BASE_SHA = "e" * 40
PINNED_MODEL = "claude-sonnet-4-5-20250929"


def _load_cli_module():
    spec = importlib.util.spec_from_file_location("approvabot_config_check", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run_subprocess(
    args: list[str],
    *,
    strip_pythonpath: bool = False,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    if strip_pythonpath:
        env.pop("PYTHONPATH", None)
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPT_PATH), *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _run_main(args: list[str]) -> tuple[int, str, str]:
    mod = _load_cli_module()
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        try:
            code = mod.main(args)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 2
    return code, out_buf.getvalue(), err_buf.getvalue()


def _write_repo_files(
    repo_dir: Path,
    *,
    config_bytes: bytes | None = None,
    reviewers_bytes: bytes | None = None,
) -> None:
    if config_bytes is not None:
        gh_dir = repo_dir / ".github"
        gh_dir.mkdir(parents=True, exist_ok=True)
        (gh_dir / "approvabot.json").write_bytes(config_bytes)
    if reviewers_bytes is not None:
        (repo_dir / "REVIEWERS.md").write_bytes(reviewers_bytes)


class TestApprovaBotConfigCheckCLI(unittest.TestCase):
    def test_valid_base_config_and_reviewers_md_via_subprocess_without_pythonpath(self) -> None:
        config_obj = {
            "schema_version": "1.0",
            "guidance": {
                "use_reviewers_md": True,
                "max_reviewers_md_bytes": 4096,
                "docs_pointers": ["docs/security.md"],
            },
            "review": {
                "preferred_model": PINNED_MODEL,
                "depth": "focused",
                "max_turns": 1,
                "strictness": "strict",
                "blocking_severities": ["critical", "high", "medium"],
                "max_diff_bytes": 80000,
                "max_files": 25,
            },
            "acceptance": {
                "required_criteria": ["Verify tenant isolation on all writes."],
            },
            "command_policy": {"mode": "disabled"},
        }
        config_bytes = json.dumps(config_obj, indent=2).encode("utf-8")
        reviewers_bytes = b"# Reviewers\nVerify auth and bounds.\n"

        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp)
            _write_repo_files(
                repo_dir,
                config_bytes=config_bytes,
                reviewers_bytes=reviewers_bytes,
            )

            proc = _run_subprocess(
                [
                    "--repo-dir",
                    str(repo_dir),
                    "--base-sha",
                    BASE_SHA,
                    "--head-sha",
                    HEAD_SHA,
                    "--json",
                ],
                strip_pythonpath=True,
            )

        self.assertEqual(proc.returncode, 0, proc.stderr)
        receipt = json.loads(proc.stdout)
        self.assertTrue(receipt["offline_only"])
        self.assertIn("offline config validation only", receipt["notice"].lower())
        self.assertTrue(receipt["valid"])
        self.assertEqual(receipt["reason_code"], "OK")
        self.assertEqual(receipt["config_source"], "base_config")
        self.assertEqual(
            receipt["config_sha256"], hashlib.sha256(config_bytes).hexdigest()
        )
        self.assertTrue(receipt["reviewers_md_loaded"])
        self.assertEqual(
            receipt["reviewers_md_sha256"], hashlib.sha256(reviewers_bytes).hexdigest()
        )
        self.assertFalse(receipt["reviewers_md_truncated"])
        self.assertEqual(receipt["provider"], "none")
        # Under provider='none', preferred_model is ignored.
        self.assertEqual(receipt["effective_model"], "")
        self.assertEqual(receipt["strictness"], "strict")
        self.assertEqual(receipt["blocking_severities"], ["critical", "high", "medium"])
        self.assertEqual(receipt["max_diff_bytes"], 80000)
        self.assertEqual(receipt["max_files"], 25)
        self.assertEqual(receipt["command_policy_mode"], "disabled")
        self.assertFalse(receipt["policy_change_detected"])
        self.assertGreater(len(receipt["precedence_trace"]), 0)

        # Verify --provider anthropic adopts base preferred_model and caller narrowing wins.
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp)
            _write_repo_files(
                repo_dir,
                config_bytes=config_bytes,
                reviewers_bytes=reviewers_bytes,
            )
            code, out, err = _run_main(
                [
                    "--repo-dir",
                    str(repo_dir),
                    "--base-sha",
                    BASE_SHA,
                    "--head-sha",
                    HEAD_SHA,
                    "--provider",
                    "anthropic",
                    "--max-diff-bytes",
                    "50000",
                    "--max-files",
                    "10",
                    "--json",
                ]
            )
        self.assertEqual(code, 0, err)
        receipt2 = json.loads(out)
        self.assertEqual(receipt2["provider"], "anthropic")
        self.assertEqual(receipt2["effective_model"], PINNED_MODEL)
        self.assertEqual(receipt2["max_diff_bytes"], 50000)
        self.assertEqual(receipt2["max_files"], 10)

    def test_missing_files_resolve_builtin_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = _run_main(
                [
                    "--repo-dir",
                    tmp,
                    "--base-sha",
                    BASE_SHA,
                    "--head-sha",
                    HEAD_SHA,
                    "--json",
                ]
            )
        self.assertEqual(code, 0, err)
        receipt = json.loads(out)
        self.assertTrue(receipt["valid"])
        self.assertEqual(receipt["reason_code"], "OK")
        self.assertEqual(receipt["config_source"], "none")
        self.assertEqual(receipt["config_sha256"], "")
        self.assertFalse(receipt["reviewers_md_loaded"])
        self.assertEqual(receipt["reviewers_md_sha256"], "")
        self.assertEqual(receipt["strictness"], "standard")
        self.assertEqual(receipt["blocking_severities"], ["critical", "high"])
        self.assertEqual(receipt["command_policy_mode"], "disabled")

    def test_invalid_json_unknown_key_and_command_policy_escalation_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp)
            _write_repo_files(repo_dir, config_bytes=b"{not-valid-json")
            code, out, _ = _run_main(
                [
                    "--repo-dir",
                    str(repo_dir),
                    "--base-sha",
                    BASE_SHA,
                    "--head-sha",
                    HEAD_SHA,
                    "--json",
                ]
            )
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(out)["reason_code"], "CONFIG_SCHEMA_ERROR")

            _write_repo_files(
                repo_dir,
                config_bytes=json.dumps(
                    {"schema_version": "1.0", "allow_fork_prs": True}
                ).encode("utf-8"),
            )
            code, out, _ = _run_main(
                [
                    "--repo-dir",
                    str(repo_dir),
                    "--base-sha",
                    BASE_SHA,
                    "--head-sha",
                    HEAD_SHA,
                    "--json",
                ]
            )
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(out)["reason_code"], "CONFIG_SCHEMA_ERROR")

            _write_repo_files(
                repo_dir,
                config_bytes=json.dumps(
                    {"schema_version": "1.0", "command_policy": {"mode": "allowlist"}}
                ).encode("utf-8"),
            )
            code, out, _ = _run_main(
                [
                    "--repo-dir",
                    str(repo_dir),
                    "--base-sha",
                    BASE_SHA,
                    "--head-sha",
                    HEAD_SHA,
                    "--json",
                ]
            )
            self.assertEqual(code, 1)
            receipt = json.loads(out)
            self.assertFalse(receipt["valid"])
            self.assertEqual(
                receipt["reason_code"], "CONFIG_CAPABILITY_ESCALATION_REJECTED"
            )

    def test_stale_base_sha_fails_and_recovers_when_matched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp)
            _write_repo_files(
                repo_dir,
                config_bytes=json.dumps({"schema_version": "1.0"}).encode("utf-8"),
            )

            fail_code, fail_out, _ = _run_main(
                [
                    "--repo-dir",
                    str(repo_dir),
                    "--base-sha",
                    BASE_SHA,
                    "--head-sha",
                    HEAD_SHA,
                    "--live-base-sha",
                    NEW_BASE_SHA,
                    "--json",
                ]
            )
            self.assertEqual(fail_code, 1)
            fail_receipt = json.loads(fail_out)
            self.assertFalse(fail_receipt["valid"])
            self.assertEqual(fail_receipt["reason_code"], "CONFIG_STALE_BASE")

            recover_code, recover_out, _ = _run_main(
                [
                    "--repo-dir",
                    str(repo_dir),
                    "--base-sha",
                    NEW_BASE_SHA,
                    "--head-sha",
                    HEAD_SHA,
                    "--live-base-sha",
                    NEW_BASE_SHA,
                    "--json",
                ]
            )
            self.assertEqual(recover_code, 0)
            recover_receipt = json.loads(recover_out)
            self.assertTrue(recover_receipt["valid"])
            self.assertEqual(recover_receipt["reason_code"], "OK")

    def test_pr_changed_policy_files_warning_in_json_and_human_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp)
            _write_repo_files(
                repo_dir,
                config_bytes=json.dumps({"schema_version": "1.0"}).encode("utf-8"),
                reviewers_bytes=b"# Guidance\n",
            )

            json_code, json_out, _ = _run_main(
                [
                    "--repo-dir",
                    str(repo_dir),
                    "--base-sha",
                    BASE_SHA,
                    "--head-sha",
                    HEAD_SHA,
                    "--changed-file",
                    ".github/approvabot.json",
                    "--changed-file",
                    "REVIEWERS.md",
                    "--json",
                ]
            )
            self.assertEqual(json_code, 0)
            receipt = json.loads(json_out)
            self.assertTrue(receipt["valid"])
            self.assertTrue(receipt["policy_change_detected"])
            self.assertEqual(
                receipt["pr_modifies_policy_files"],
                [".github/approvabot.json", "REVIEWERS.md"],
            )

            human_code, human_out, _ = _run_main(
                [
                    "--repo-dir",
                    str(repo_dir),
                    "--base-sha",
                    BASE_SHA,
                    "--head-sha",
                    HEAD_SHA,
                    "--changed-file",
                    ".github/approvabot.json",
                    "--changed-file",
                    "REVIEWERS.md",
                ]
            )
            self.assertEqual(human_code, 0)
            self.assertIn("Status: VALID", human_out)
            self.assertIn("policy_change_detected: True", human_out)
            self.assertIn("WARNING:", human_out)
            self.assertIn(".github/approvabot.json", human_out)
            self.assertIn("REVIEWERS.md", human_out)
            self.assertIn("Precedence Trace:", human_out)
            self.assertIn("Offline config validation only", human_out)

    def test_symlinked_config_file_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp)
            target = repo_dir / "outside.json"
            target.write_text('{"schema_version": "1.0"}', encoding="utf-8")
            gh_dir = repo_dir / ".github"
            gh_dir.mkdir(parents=True, exist_ok=True)
            (gh_dir / "approvabot.json").symlink_to(target)

            code, out, _ = _run_main(
                [
                    "--repo-dir",
                    str(repo_dir),
                    "--base-sha",
                    BASE_SHA,
                    "--head-sha",
                    HEAD_SHA,
                    "--json",
                ]
            )
        self.assertEqual(code, 1)
        receipt = json.loads(out)
        self.assertFalse(receipt["valid"])
        self.assertEqual(receipt["reason_code"], "CONFIG_UNSAFE_FILE")

    def test_invalid_sha_returns_exit_1_and_cli_arg_error_returns_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_sha_code, bad_sha_out, _ = _run_main(
                [
                    "--repo-dir",
                    tmp,
                    "--base-sha",
                    "not-a-40-hex-sha",
                    "--head-sha",
                    HEAD_SHA,
                    "--json",
                ]
            )
            self.assertEqual(bad_sha_code, 1)
            self.assertEqual(json.loads(bad_sha_out)["reason_code"], "CONFIG_INVALID_BASE_SHA")

        arg_proc = _run_subprocess(["--base-sha", BASE_SHA])
        self.assertEqual(arg_proc.returncode, 2)


class TestQuickstartDoc(unittest.TestCase):
    def test_quickstart_doc_covers_required_topics_and_stays_hygienic(self) -> None:
        content = QUICKSTART_PATH.read_text(encoding="utf-8")

        # Zero host filesystem paths or secret patterns.
        self.assertNotIn("/Users/", content)
        self.assertIsNone(
            re.search(r"\b(sk-ant-|ghp_|gho_|github_pat_|AKIA[0-9A-Z]{16})", content)
        )

        required_snippets = [
            "scripts/approvabot-config-check.py",
            "CONFIG_STALE_BASE",
            "CONFIG_CAPABILITY_ESCALATION_REJECTED",
            "policy_change_detected",
            "PYTHONPATH=src python3 -B -W error -m unittest discover -s tests",
            "examples/caller-report-only.yml",
            "checks: write",
            "metadata: read",
            "required_approving_review_count",
            "dismiss_stale_reviews_on_push",
            "require_last_push_approval",
            "HEAD_SHA_MISMATCH_PRE",
            "HEAD_SHA_MISMATCH_POST",
            "BASE_SHA_MISMATCH_PRE",
            "Claude API Console",
            "OAuth",
            "alliecatowo/claude-review-gate",
            "7919e1eaf14550b882fb024497e48ba2b9aa722238e56d755a27e4b715d7eac8",
            "alliecatowo/claude-review-gate-action",
            "cdd3ad0c77daaccedebdb80bbeb66bf4d2e53cd8",
            "5aadac657a127a41cc94c33ef5ff40f4465d9868",
            "d280bad81a0fa60154e3cde9f8689a9b49fc830e",
            "Lumen",
            "Ticketmaster",
        ]
        for snippet in required_snippets:
            with self.subTest(snippet=snippet):
                self.assertIn(snippet, content)


if __name__ == "__main__":
    unittest.main()

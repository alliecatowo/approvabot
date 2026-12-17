"""Static offline security audit of workflows, caller examples, and ruleset template."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from claude_review_gate.policy import evaluate_gate

REPO_ROOT = Path(__file__).resolve().parent.parent
REUSABLE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "claude-review-gate.yml"
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "policy-tests.yml"
EXAMPLE_REPORT_ONLY = REPO_ROOT / "examples" / "caller-report-only.yml"
EXAMPLE_ENFORCED = REPO_ROOT / "examples" / "caller-enforced-gate.yml"
RULESET_TEMPLATE = REPO_ROOT / "examples" / "ruleset-auto-merge-reference.json"

WORKFLOW_FILES = (
    REUSABLE_WORKFLOW,
    CI_WORKFLOW,
    EXAMPLE_REPORT_ONLY,
    EXAMPLE_ENFORCED,
)

SHA_PINNED_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")
EXAMPLE_PLACEHOLDER_PIN_RE = re.compile(r"^[^@]+@<PINNED_40_CHAR_COMMIT_SHA>$")
INLINE_EXPR_RE = re.compile(r"\$\{\{")


def _load_yaml(path: Path) -> dict:
    """Parse YAML via PyYAML if installed, otherwise Ruby Psych YAML.safe_load."""
    try:
        import yaml  # type: ignore

        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except ModuleNotFoundError:
        proc = subprocess.run(
            [
                "ruby",
                "-ryaml",
                "-rjson",
                "-e",
                "puts JSON.generate(YAML.safe_load(File.read(ARGV[0]), permitted_classes: [], aliases: true))",
                str(path),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        return json.loads(proc.stdout)


class TestWorkflowSecurityAudit(unittest.TestCase):
    def test_all_yaml_and_json_files_parse_cleanly(self) -> None:
        for wf in WORKFLOW_FILES:
            parsed = _load_yaml(wf)
            self.assertIsInstance(parsed, dict, f"{wf} must parse to a mapping")
        ruleset = json.loads(RULESET_TEMPLATE.read_text(encoding="utf-8"))
        self.assertIsInstance(ruleset, dict)

    def test_no_pull_request_target_or_secrets_inherit_or_merge_commands(self) -> None:
        forbidden_tokens = (
            "pull_request_target",
            "secrets: inherit",
            "gh pr merge",
            "enablePullRequestAutoMerge",
            "write-all",
        )
        for wf in WORKFLOW_FILES:
            data = _load_yaml(wf)
            on_block = data.get("on") or data.get("true") or data.get(True) or {}
            if isinstance(on_block, dict):
                self.assertNotIn("pull_request_target", on_block, f"{wf.name} must not trigger on pull_request_target")
            non_comment_lines = "\n".join(
                line for line in wf.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("#")
            )
            for token in forbidden_tokens:
                self.assertNotIn(token, non_comment_lines, f"Forbidden token {token!r} found in {wf.name}")

    def test_top_level_permissions_empty_and_no_write_permissions_anywhere(self) -> None:
        write_levels = {"write", "admin"}
        for wf in WORKFLOW_FILES:
            data = _load_yaml(wf)
            self.assertEqual(
                data.get("permissions"),
                {},
                f"{wf.name} must define top-level permissions: {{}}",
            )
            jobs = data.get("jobs", {})
            self.assertIsInstance(jobs, dict)
            for job_name, job in jobs.items():
                perms = job.get("permissions")
                self.assertIsInstance(
                    perms, dict, f"{wf.name} job {job_name!r} must declare explicit permissions"
                )
                for scope, level in perms.items():
                    self.assertNotIn(
                        str(level).lower(),
                        write_levels,
                        f"{wf.name} job {job_name!r} grants forbidden {scope}: {level}",
                    )

    def test_all_uses_pinned_and_checkout_hardened(self) -> None:
        for wf in WORKFLOW_FILES:
            is_example = wf.parent.name == "examples"
            data = _load_yaml(wf)
            for job_name, job in data.get("jobs", {}).items():
                job_uses = job.get("uses")
                if job_uses:
                    ok = bool(SHA_PINNED_RE.fullmatch(job_uses)) or (
                        is_example and bool(EXAMPLE_PLACEHOLDER_PIN_RE.fullmatch(job_uses))
                    )
                    self.assertTrue(
                        ok, f"{wf.name} job {job_name!r} uses unpinned ref {job_uses!r}"
                    )
                for step in job.get("steps", []):
                    uses = step.get("uses")
                    if uses:
                        self.assertTrue(
                            SHA_PINNED_RE.fullmatch(uses),
                            f"{wf.name} job {job_name!r} step uses unpinned ref {uses!r}",
                        )
                        if uses.startswith("actions/checkout@"):
                            with_cfg = step.get("with", {})
                            self.assertIs(
                                with_cfg.get("persist-credentials"),
                                False,
                                f"{wf.name} job {job_name!r} checkout must set persist-credentials: false",
                            )
                            self.assertIs(
                                with_cfg.get("submodules"),
                                False,
                                f"{wf.name} job {job_name!r} checkout must set submodules: false",
                            )

    def test_no_expression_interpolation_in_run_blocks(self) -> None:
        for wf in WORKFLOW_FILES:
            data = _load_yaml(wf)
            for job_name, job in data.get("jobs", {}).items():
                for step in job.get("steps", []):
                    run_cmd = step.get("run")
                    if isinstance(run_cmd, str):
                        self.assertIsNone(
                            INLINE_EXPR_RE.search(run_cmd),
                            f"{wf.name} job {job_name!r} has unsafe ${{{{ }}}} inside run:",
                        )

    def test_reusable_workflow_defaults_and_job_isolation(self) -> None:
        wf = _load_yaml(REUSABLE_WORKFLOW)
        on_block = wf.get("on") or wf.get("true") or wf.get(True)
        inputs = on_block["workflow_call"]["inputs"]
        self.assertEqual(inputs["mode"]["default"], "report-only")
        self.assertEqual(inputs["opt_in_mode"]["default"], "label")
        self.assertEqual(inputs["opt_in_label"]["default"], "claude-review")
        self.assertEqual(inputs["provider"]["default"], "none")
        self.assertEqual(inputs["allowed_associations"]["default"], "OWNER,MEMBER,COLLABORATOR")
        self.assertIs(inputs["allow_draft"]["default"], False)

        jobs = wf["jobs"]
        self.assertEqual(jobs["gate"]["permissions"], {})
        self.assertEqual(jobs["gate"]["if"], "always()")

        # Preflight and gate must never reference secrets.
        self.assertNotIn("secrets.", json.dumps(jobs["preflight"]))
        self.assertNotIn("secrets.", json.dumps(jobs["gate"]))

        # Review must gate on preflight eligibility and guard API key on provider == 'anthropic'.
        self.assertEqual(jobs["review"]["if"], "needs.preflight.outputs.eligible == 'true'")
        review_env = jobs["review"]["steps"][-1]["env"]
        self.assertIn("inputs.provider == 'anthropic'", review_env["ANTHROPIC_API_KEY"])

        # Reusable workflow checkouts must only target resolved trusted gate repo/sha.
        for jname in ("preflight", "review"):
            checkout_steps = [
                s
                for s in jobs[jname]["steps"]
                if str(s.get("uses", "")).startswith("actions/checkout@")
            ]
            self.assertEqual(len(checkout_steps), 1)
            with_cfg = checkout_steps[0]["with"]
            self.assertEqual(with_cfg["repository"], "${{ steps.resolve.outputs.gate_repo }}")
            self.assertEqual(with_cfg["ref"], "${{ steps.resolve.outputs.gate_sha }}")

    def test_inline_gate_script_matches_policy_evaluate_gate(self) -> None:
        wf = _load_yaml(REUSABLE_WORKFLOW)
        run_block = wf["jobs"]["gate"]["steps"][0]["run"]
        match = re.search(r"python3 - <<'PY'\n(.*?)\nPY", run_block, re.DOTALL)
        self.assertIsNotNone(match, "Could not extract inline gate Python script")
        script_code = match.group(1)

        head = "a" * 40
        other = "b" * 40
        cases = [
            ("enforce", "success", "true", "ELIGIBLE", head, "success", "PASS", "APPROVED", head, "true", "0"),
            ("enforce", "success", "true", "ELIGIBLE", head, "success", "FAIL", "PROVIDER_DISABLED", "", "false", "0"),
            ("enforce", "success", "true", "ELIGIBLE", head, "success", "PASS", "APPROVED", other, "true", "0"),
            ("enforce", "success", "true", "ELIGIBLE", head, "skipped", "", "", "", "false", "0"),
            ("enforce", "success", "true", "ELIGIBLE", head, "success", "PASS", "APPROVED", head, "true", "2"),
            ("report-only", "success", "true", "ELIGIBLE", head, "success", "FAIL", "PROVIDER_DISABLED", "", "false", "0"),
            ("invalid-mode", "success", "true", "ELIGIBLE", head, "success", "PASS", "APPROVED", head, "true", "0"),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            script_path = Path(tmp) / "gate_inline.py"
            script_path.write_text(script_code, encoding="utf-8")

            for idx, case in enumerate(cases):
                (
                    mode,
                    pf_res,
                    pf_elig,
                    pf_code,
                    exp_sha,
                    rev_res,
                    rev_verdict,
                    rev_code,
                    rev_sha,
                    exact_ver,
                    blk_cnt,
                ) = case

                expected = evaluate_gate(
                    mode=mode,
                    preflight_result=pf_res,
                    preflight_eligible=(pf_elig == "true"),
                    preflight_reason_code=pf_code,
                    expected_head_sha=exp_sha,
                    review_result=rev_res,
                    review_verdict=rev_verdict,
                    review_reason_code=rev_code,
                    reviewed_head_sha=rev_sha,
                    exact_head_verified=(exact_ver == "true"),
                    blocking_count=int(blk_cnt),
                )

                out_file = Path(tmp) / f"out_{idx}.txt"
                summary_file = Path(tmp) / f"sum_{idx}.md"
                env = os.environ.copy()
                env.update(
                    {
                        "CLAUDE_GATE_MODE": mode,
                        "PREFLIGHT_RESULT": pf_res,
                        "PREFLIGHT_ELIGIBLE": pf_elig,
                        "PREFLIGHT_REASON_CODE": pf_code,
                        "EXPECTED_HEAD_SHA": exp_sha,
                        "REVIEW_RESULT": rev_res,
                        "REVIEW_VERDICT": rev_verdict,
                        "REVIEW_REASON_CODE": rev_code,
                        "REVIEWED_HEAD_SHA": rev_sha,
                        "EXACT_HEAD_VERIFIED": exact_ver,
                        "BLOCKING_COUNT": blk_cnt,
                        "GITHUB_OUTPUT": str(out_file),
                        "GITHUB_STEP_SUMMARY": str(summary_file),
                    }
                )
                proc = subprocess.run(["python3", str(script_path)], env=env, capture_output=True, text=True)
                self.assertEqual(proc.returncode, expected.exit_code, f"Case {idx} exit mismatch: {proc.stdout}")

                parsed_out = dict(
                    line.split("=", 1)
                    for line in out_file.read_text(encoding="utf-8").strip().splitlines()
                )
                self.assertEqual(parsed_out["verdict"], expected.verdict)
                self.assertEqual(parsed_out["reason_code"], expected.reason_code)
                self.assertEqual(parsed_out["gate_passed"], "true" if expected.gate_passed else "false")


if __name__ == "__main__":
    unittest.main()

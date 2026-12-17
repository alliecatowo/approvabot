"""Offline end-to-end CLI rollout and gate transition tests for claude-review-gate.

Verifies exact-head and exact-base SHA binding across synchronize/retarget transitions,
upstream job failures and stale/contradictory verdict matrices, anti-greenlight
enforcement invariants, and reconciled claude-haiku-5-5 protocol compatibility
(thinking/redacted_thinking blocks, no sampling parameters, zero sentinel leakage).
"""

from __future__ import annotations

import base64
import contextlib
import copy
import io
import json
import os
import subprocess
import tempfile
import unittest
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest import mock

from claude_review_gate.cli import main as cli_main
from claude_review_gate.comment import GitHubCommentClient
from claude_review_gate.github_api import GitHubReadOnlyClient
from claude_review_gate.models import GateConfig
from claude_review_gate.provider import AnthropicProvider
from claude_review_gate.runner import run_review
from claude_review_gate.sanitize import build_comment_marker, decode_comment_payload

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
REUSABLE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "claude-review-gate.yml"
COMMENT_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "claude-review-comment.yml"
EXAMPLE_REPORT_ONLY = REPO_ROOT / "examples" / "caller-report-only.yml"
EXAMPLE_ENFORCED = REPO_ROOT / "examples" / "caller-enforced-gate.yml"
EXAMPLE_WITH_COMMENT = REPO_ROOT / "examples" / "caller-with-optional-comment.yml"
RULESET_TEMPLATE = REPO_ROOT / "examples" / "ruleset-auto-merge-reference.json"

REPO = "acme/widget"
PR_NUMBER = 42
HAIKU_5_5 = "claude-haiku-5-5"
OTHER_VALID_MODEL = "claude-sonnet-4-5-20250929"

HEAD_V1 = "a" * 40
HEAD_V2 = "c" * 40
BASE_V1 = "b" * 40
BASE_V2 = "d" * 40

SYNTHETIC_API_KEY = "synthetic-ant-offline-key"
SYNTHETIC_GH_RO_TOKEN = "ghs_offline_synthetic_token"
SYNTHETIC_GH_CMT_TOKEN = "ghs_offline_comment_token"

THINKING_SENTINEL = "THINKING_SENTINEL"
SIGNATURE_SENTINEL = "SIGNATURE_SENTINEL"
REDACTED_SENTINEL = "REDACTED_SENTINEL"
ALL_SENTINELS: tuple[str, ...] = (
    THINKING_SENTINEL,
    SIGNATURE_SENTINEL,
    REDACTED_SENTINEL,
)


def _forbid_network(*_args: Any, **_kwargs: Any) -> Any:
    raise AssertionError("Real network I/O forbidden")


def _load_yaml(path: Path) -> dict[str, Any]:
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


def _parse_github_output(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, val = line.split("=", 1)
            out[key] = val
    return out


def _read_text_if_exists(path: Path) -> str:
    return path.read_text(encoding="utf-8") if path.exists() else ""


def _make_pr_event(
    base_fixture: dict[str, Any],
    *,
    action: str = "opened",
    head_sha: str = HEAD_V1,
    base_sha: str = BASE_V1,
    base_ref: str | None = None,
    changes: dict[str, Any] | None = None,
) -> dict[str, Any]:
    event = copy.deepcopy(base_fixture)
    event["action"] = action
    event["pull_request"]["head"]["sha"] = head_sha
    event["pull_request"]["base"]["sha"] = base_sha
    if base_ref is not None:
        event["pull_request"]["base"]["ref"] = base_ref
    if changes is not None:
        event["changes"] = copy.deepcopy(changes)
    return event


def _make_live_pr(
    base_fixture: dict[str, Any],
    *,
    head_sha: str = HEAD_V1,
    base_sha: str = BASE_V1,
    base_ref: str | None = None,
) -> dict[str, Any]:
    pr = copy.deepcopy(base_fixture["pull_request"])
    pr["head"]["sha"] = head_sha
    pr["base"]["sha"] = base_sha
    if base_ref is not None:
        pr["base"]["ref"] = base_ref
    return pr


def _make_compare_diff(base_fixture: dict[str, Any], *, base_sha: str = BASE_V1) -> dict[str, Any]:
    diff = copy.deepcopy(base_fixture)
    diff["base_commit"]["sha"] = base_sha
    return diff


def _verified_low_finding() -> dict[str, Any]:
    return {
        "severity": "low",
        "category": "maintainability",
        "file": "src/parser.py",
        "line": 12,
        "side": "RIGHT",
        "title": "Include numeric bounds in ValueError message",
        "evidence": 'raise ValueError("out of range")',
        "description": "Error message omits the accepted 0..1000 bounds.",
        "recommendation": "Include allowed bounds in the raised ValueError.",
    }


def _verified_high_finding() -> dict[str, Any]:
    return {
        "severity": "high",
        "category": "correctness",
        "file": "src/parser.py",
        "line": 11,
        "side": "RIGHT",
        "title": "Zero limit accepted when positive integer required",
        "evidence": "if val < 0 or val > 1000:",
        "description": "Docstring specifies positive integer limit, but val == 0 passes.",
        "recommendation": "Reject val <= 0 when positive values are required.",
    }


def _ungrounded_unchanged_line_finding() -> dict[str, Any]:
    return {
        "severity": "medium",
        "category": "maintainability",
        "file": "src/parser.py",
        "line": 10,
        "side": "RIGHT",
        "title": "Unchanged docstring line cited",
        "evidence": '"""Parse positive integer limit."""',
        "description": "Cites an unchanged context line rather than a changed line.",
        "recommendation": "Only report findings on changed diff lines.",
    }


def _make_verdict_text(
    *,
    reviewed_head_sha: str = HEAD_V1,
    reviewed_base_sha: str | None = BASE_V1,
    verdict: str = "PASS",
    summary: str = "Synthetic offline defensive review completed.",
    findings: list[dict[str, Any]] | None = None,
) -> str:
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "defensive_review_only": True,
        "reviewed_head_sha": reviewed_head_sha,
        "verdict": verdict,
        "summary": summary,
        "findings": list(findings or []),
    }
    if reviewed_base_sha is not None:
        payload["reviewed_base_sha"] = reviewed_base_sha
    return json.dumps(payload)


def _make_haiku_envelope(
    verdict_text: str,
    *,
    model: str = HAIKU_5_5,
    include_thinking: bool = True,
    include_redacted: bool = True,
    include_citations_none: bool = False,
) -> bytes:
    content: list[dict[str, Any]] = []
    if include_thinking:
        content.append(
            {
                "type": "thinking",
                "thinking": THINKING_SENTINEL,
                "signature": SIGNATURE_SENTINEL,
            }
        )
    if include_redacted:
        content.append(
            {
                "type": "redacted_thinking",
                "data": REDACTED_SENTINEL,
            }
        )
    text_block: dict[str, Any] = {"type": "text", "text": verdict_text}
    if include_citations_none:
        text_block["citations"] = None
    content.append(text_block)

    body = {
        "type": "message",
        "role": "assistant",
        "model": model,
        "stop_reason": "end_turn",
        "content": content,
    }
    return json.dumps(body).encode("utf-8")


class _RecordingGitHubROOpener:
    """Deterministic offline read-only GitHub REST opener."""

    def __init__(
        self,
        pr_responses: list[dict[str, Any]],
        compare_payload: dict[str, Any],
    ) -> None:
        if not pr_responses:
            raise ValueError("pr_responses must contain at least one PR payload")
        self._pr_responses = [copy.deepcopy(p) for p in pr_responses]
        self._compare_payload = copy.deepcopy(compare_payload)
        self.requests: list[tuple[str, str]] = []
        self.pr_get_count = 0
        self.compare_get_count = 0

    def __call__(self, req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
        method = req.get_method()
        assert method == "GET", f"Read-only GitHub client must only issue GET, got {method}"
        assert req.full_url.startswith("https://"), f"Non-HTTPS URL: {req.full_url}"
        self.requests.append((method, req.full_url))
        if "/pulls/" in req.full_url:
            idx = min(self.pr_get_count, len(self._pr_responses) - 1)
            self.pr_get_count += 1
            return 200, json.dumps(self._pr_responses[idx]).encode("utf-8")
        if "/compare/" in req.full_url:
            self.compare_get_count += 1
            return 200, json.dumps(self._compare_payload).encode("utf-8")
        raise AssertionError(f"Unexpected read-only GitHub URL: {req.full_url}")


class _RecordingAnthropicOpener:
    """Deterministic offline Anthropic Messages API opener."""

    def __init__(self, response_bytes: bytes = b"{}", *, status: int = 200) -> None:
        self._response_bytes = response_bytes
        self._status = status
        self.calls = 0
        self.requests: list[urllib.request.Request] = []
        self.payloads: list[dict[str, Any]] = []
        self.headers_list: list[dict[str, str]] = []

    def __call__(self, req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
        assert req.get_method() == "POST", f"Expected POST, got {req.get_method()}"
        assert req.full_url == AnthropicProvider.ENDPOINT, f"Unexpected endpoint: {req.full_url}"
        self.calls += 1
        self.requests.append(req)
        raw_data = req.data or b"{}"
        self.payloads.append(json.loads(raw_data.decode("utf-8")))
        self.headers_list.append({k.lower(): v for k, v in req.header_items()})
        return self._status, self._response_bytes


class _RecordingCommentOpener:
    """Deterministic offline GitHub comment publisher opener with mutable comment store."""

    def __init__(
        self,
        live_pr: dict[str, Any],
        *,
        initial_comments: list[dict[str, Any]] | None = None,
        next_comment_id: int = 700,
    ) -> None:
        self.live_pr = copy.deepcopy(live_pr)
        self.comments: list[dict[str, Any]] = copy.deepcopy(initial_comments or [])
        self._next_id = next_comment_id
        self.requests: list[tuple[str, str]] = []
        self.pr_get_count = 0
        self.list_comments_count = 0
        self.post_count = 0
        self.patch_count = 0
        self.written_bodies: list[str] = []

    @property
    def write_count(self) -> int:
        return self.post_count + self.patch_count

    def __call__(self, req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
        method = req.get_method()
        url = req.full_url
        assert url.startswith("https://"), f"Non-HTTPS URL: {url}"
        self.requests.append((method, url))

        if method == "GET" and "/pulls/" in url:
            self.pr_get_count += 1
            return 200, json.dumps(self.live_pr).encode("utf-8")

        if method == "GET" and "/comments?" in url:
            self.list_comments_count += 1
            return 200, json.dumps(self.comments).encode("utf-8")

        if method == "POST" and url.endswith("/comments"):
            self.post_count += 1
            body = json.loads((req.data or b"{}").decode("utf-8"))["body"]
            self.written_bodies.append(body)
            cid = self._next_id
            self._next_id += 1
            self.comments.append(
                {
                    "id": cid,
                    "body": body,
                    "user": {"login": "github-actions[bot]", "type": "Bot"},
                    "performed_via_github_app": {"slug": "github-actions"},
                }
            )
            return 201, json.dumps({"id": cid}).encode("utf-8")

        if method == "PATCH" and "/issues/comments/" in url:
            self.patch_count += 1
            cid = int(url.rsplit("/", 1)[-1])
            body = json.loads((req.data or b"{}").decode("utf-8"))["body"]
            self.written_bodies.append(body)
            for item in self.comments:
                if item.get("id") == cid:
                    item["body"] = body
                    return 200, json.dumps({"id": cid}).encode("utf-8")
            raise AssertionError(f"Comment id {cid} not found for PATCH")

        raise AssertionError(f"Unexpected comment client call: {method} {url}")


@dataclass
class _PipelineResult:
    preflight_rc: int
    preflight_outputs: dict[str, str]
    preflight_summary: str
    review_rc: int | None
    review_result: str
    review_outputs: dict[str, str]
    review_summary: str
    gate_rc: int
    gate_outputs: dict[str, str]
    gate_summary: str
    comment_rc: int | None
    comment_outputs: dict[str, str]
    comment_summary: str
    stdout: str
    stderr: str


def _invoke_cli(command: str, env: dict[str, str]) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    clean_env = {"PATH": os.environ.get("PATH", "")}
    clean_env.update(env)
    with (
        mock.patch.dict(os.environ, clean_env, clear=True),
        contextlib.redirect_stdout(stdout_buf),
        contextlib.redirect_stderr(stderr_buf),
    ):
        rc = cli_main([command])
    return rc, stdout_buf.getvalue(), stderr_buf.getvalue()


def _run_cli_pipeline(
    *,
    event_payload: dict[str, Any],
    mode: str,
    provider: str = "anthropic",
    model: str = HAIKU_5_5,
    event_name: str = "pull_request",
    repository: str = REPO,
    opt_in_mode: str = "label",
    opt_in_label: str = "claude-review",
    allowed_associations: str = "OWNER,MEMBER,COLLABORATOR",
    allow_draft: bool = False,
    max_diff_bytes: int = 120_000,
    max_files: int = 40,
    anthropic_api_key: str = SYNTHETIC_API_KEY,
    github_ro_token: str = SYNTHETIC_GH_RO_TOKEN,
    github_comment_token: str = SYNTHETIC_GH_CMT_TOKEN,
    gh_ro_opener: _RecordingGitHubROOpener | None = None,
    anthropic_opener: _RecordingAnthropicOpener | None = None,
    comment_opener: _RecordingCommentOpener | None = None,
    run_comment: bool = False,
    publish_comment: bool = True,
    comment_payload_override: str | None = None,
) -> _PipelineResult:
    """Mirror claude-review-gate.yml + claude-review-comment.yml job graph via cli_main."""
    stdout_parts: list[str] = []
    stderr_parts: list[str] = []

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        event_file = tmp_path / "event.json"
        event_file.write_text(json.dumps(event_payload), encoding="utf-8")

        pf_out = tmp_path / "preflight.out"
        pf_sum = tmp_path / "preflight.md"
        rev_out = tmp_path / "review.out"
        rev_sum = tmp_path / "review.md"
        gate_out = tmp_path / "gate.out"
        gate_sum = tmp_path / "gate.md"
        cmt_out = tmp_path / "comment.out"
        cmt_sum = tmp_path / "comment.md"

        common_cfg_env = {
            "CLAUDE_GATE_MODE": mode,
            "CLAUDE_GATE_OPT_IN_MODE": opt_in_mode,
            "CLAUDE_GATE_OPT_IN_LABEL": opt_in_label,
            "CLAUDE_GATE_PROVIDER": provider,
            "CLAUDE_GATE_MODEL": model,
            "CLAUDE_GATE_MAX_DIFF_BYTES": str(max_diff_bytes),
            "CLAUDE_GATE_MAX_FILES": str(max_files),
            "CLAUDE_GATE_ALLOWED_ASSOCIATIONS": allowed_associations,
            "CLAUDE_GATE_ALLOW_DRAFT": "true" if allow_draft else "false",
        }

        ro_op = gh_ro_opener or _RecordingGitHubROOpener(
            [event_payload.get("pull_request", {})],
            {"base_commit": {"sha": BASE_V1}, "files": []},
        )
        ant_op = anthropic_opener or _RecordingAnthropicOpener()
        cmt_op = comment_opener or _RecordingCommentOpener(event_payload.get("pull_request", {}))

        with (
            mock.patch.object(GitHubReadOnlyClient, "_default_opener", new=staticmethod(ro_op)),
            mock.patch.object(AnthropicProvider, "_default_opener", new=staticmethod(ant_op)),
            mock.patch.object(GitHubCommentClient, "_default_opener", new=staticmethod(cmt_op)),
        ):
            # 1. preflight job
            pf_env = {
                **common_cfg_env,
                "GITHUB_EVENT_NAME": event_name,
                "GITHUB_REPOSITORY": repository,
                "GITHUB_EVENT_PATH": str(event_file),
                "GITHUB_OUTPUT": str(pf_out),
                "GITHUB_STEP_SUMMARY": str(pf_sum),
            }
            pf_rc, out, err = _invoke_cli("preflight", pf_env)
            stdout_parts.append(out)
            stderr_parts.append(err)
            pf_outputs = _parse_github_output(pf_out)
            pf_summary = _read_text_if_exists(pf_sum)
            pf_result = "success" if pf_rc == 0 else "failure"

            # 2. review job (runs strictly when preflight succeeded and eligible == 'true')
            review_rc: int | None = None
            review_outputs: dict[str, str] = {}
            review_summary = ""
            if pf_result == "success" and pf_outputs.get("eligible") == "true":
                rev_env = {
                    **common_cfg_env,
                    "GITHUB_EVENT_NAME": event_name,
                    "GITHUB_REPOSITORY": repository,
                    "GITHUB_EVENT_PATH": str(event_file),
                    "GITHUB_OUTPUT": str(rev_out),
                    "GITHUB_STEP_SUMMARY": str(rev_sum),
                    "GITHUB_TOKEN": github_ro_token,
                    "ANTHROPIC_API_KEY": anthropic_api_key if provider == "anthropic" else "",
                }
                review_rc, out, err = _invoke_cli("review", rev_env)
                stdout_parts.append(out)
                stderr_parts.append(err)
                review_outputs = _parse_github_output(rev_out)
                review_summary = _read_text_if_exists(rev_sum)
                review_result = "success" if review_rc == 0 else "failure"
            else:
                review_result = "skipped"

            # 3. gate job (if: always())
            gate_env = {
                "GITHUB_OUTPUT": str(gate_out),
                "GITHUB_STEP_SUMMARY": str(gate_sum),
                "CLAUDE_GATE_MODE": mode,
                "CLAUDE_GATE_PROVIDER": provider,
                "CLAUDE_GATE_MODEL": model,
                "PR_REPOSITORY": pf_outputs.get("repository", ""),
                "PR_NUMBER": pf_outputs.get("pr_number", ""),
                "PREFLIGHT_RESULT": pf_result,
                "PREFLIGHT_ELIGIBLE": pf_outputs.get("eligible", ""),
                "PREFLIGHT_REASON_CODE": pf_outputs.get("reason_code", ""),
                "EXPECTED_HEAD_SHA": pf_outputs.get("head_sha", ""),
                "EXPECTED_BASE_SHA": pf_outputs.get("base_sha", ""),
                "REVIEW_RESULT": review_result,
                "REVIEW_VERDICT": review_outputs.get("verdict", ""),
                "REVIEW_REASON_CODE": review_outputs.get("reason_code", ""),
                "REVIEWED_HEAD_SHA": review_outputs.get("reviewed_head_sha", ""),
                "REVIEWED_BASE_SHA": review_outputs.get("reviewed_base_sha", ""),
                "EXACT_HEAD_VERIFIED": review_outputs.get("exact_head_verified", ""),
                "BLOCKING_COUNT": review_outputs.get("blocking_count", ""),
                "REVIEW_PROVIDER": review_outputs.get("provider", ""),
                "REVIEW_MODEL": review_outputs.get("model", ""),
                "REVIEW_COMMENT_PAYLOAD_B64": review_outputs.get("comment_payload_b64", ""),
            }
            gate_rc, out, err = _invoke_cli("gate", gate_env)
            stdout_parts.append(out)
            stderr_parts.append(err)
            gate_outputs = _parse_github_output(gate_out)
            gate_summary = _read_text_if_exists(gate_sum)

            # 4. optional publish-comment job (claude-review-comment.yml)
            comment_rc: int | None = None
            comment_outputs: dict[str, str] = {}
            comment_summary = ""
            if run_comment:
                payload_b64 = (
                    comment_payload_override
                    if comment_payload_override is not None
                    else gate_outputs.get("comment_payload_b64", "")
                )
                cmt_env = {
                    "GITHUB_EVENT_NAME": event_name,
                    "GITHUB_REPOSITORY": repository,
                    "GITHUB_EVENT_PATH": str(event_file),
                    "GITHUB_OUTPUT": str(cmt_out),
                    "GITHUB_STEP_SUMMARY": str(cmt_sum),
                    "GITHUB_TOKEN": github_comment_token,
                    "CLAUDE_GATE_PUBLISH_COMMENT": "true" if publish_comment else "false",
                    "CLAUDE_GATE_COMMENT_PAYLOAD_B64": payload_b64,
                    "CLAUDE_GATE_OPT_IN_MODE": opt_in_mode,
                    "CLAUDE_GATE_OPT_IN_LABEL": opt_in_label,
                    "CLAUDE_GATE_ALLOWED_ASSOCIATIONS": allowed_associations,
                    "CLAUDE_GATE_ALLOW_DRAFT": "true" if allow_draft else "false",
                }
                comment_rc, out, err = _invoke_cli("publish-comment", cmt_env)
                stdout_parts.append(out)
                stderr_parts.append(err)
                comment_outputs = _parse_github_output(cmt_out)
                comment_summary = _read_text_if_exists(cmt_sum)

    return _PipelineResult(
        preflight_rc=pf_rc,
        preflight_outputs=pf_outputs,
        preflight_summary=pf_summary,
        review_rc=review_rc,
        review_result=review_result,
        review_outputs=review_outputs,
        review_summary=review_summary,
        gate_rc=gate_rc,
        gate_outputs=gate_outputs,
        gate_summary=gate_summary,
        comment_rc=comment_rc,
        comment_outputs=comment_outputs,
        comment_summary=comment_summary,
        stdout="\n".join(stdout_parts),
        stderr="\n".join(stderr_parts),
    )


def _run_cli_gate_only(
    *,
    env_overrides: dict[str, str | None],
    mode: str,
) -> tuple[int, dict[str, str], str]:
    """Run cli_main(['gate']) with a clean passing baseline plus explicit overrides/deletions."""
    base_env: dict[str, str] = {
        "CLAUDE_GATE_MODE": mode,
        "CLAUDE_GATE_PROVIDER": "anthropic",
        "CLAUDE_GATE_MODEL": HAIKU_5_5,
        "PR_REPOSITORY": REPO,
        "PR_NUMBER": str(PR_NUMBER),
        "PREFLIGHT_RESULT": "success",
        "PREFLIGHT_ELIGIBLE": "true",
        "PREFLIGHT_REASON_CODE": "ELIGIBLE",
        "EXPECTED_HEAD_SHA": HEAD_V1,
        "EXPECTED_BASE_SHA": BASE_V1,
        "REVIEW_RESULT": "success",
        "REVIEW_VERDICT": "PASS",
        "REVIEW_REASON_CODE": "APPROVED",
        "REVIEWED_HEAD_SHA": HEAD_V1,
        "REVIEWED_BASE_SHA": BASE_V1,
        "EXACT_HEAD_VERIFIED": "true",
        "BLOCKING_COUNT": "0",
        "REVIEW_PROVIDER": "anthropic",
        "REVIEW_MODEL": HAIKU_5_5,
        "REVIEW_COMMENT_PAYLOAD_B64": "",
    }
    for key, val in env_overrides.items():
        if val is None:
            base_env.pop(key, None)
        else:
            base_env[key] = val

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        gate_out = tmp_path / "gate.out"
        gate_sum = tmp_path / "gate.md"
        base_env["GITHUB_OUTPUT"] = str(gate_out)
        base_env["GITHUB_STEP_SUMMARY"] = str(gate_sum)
        rc, _out, _err = _invoke_cli("gate", base_env)
        return rc, _parse_github_output(gate_out), _read_text_if_exists(gate_sum)


def _run_cli_publish_comment_only(
    *,
    event_payload: dict[str, Any],
    comment_payload_b64: str,
    comment_opener: _RecordingCommentOpener,
    publish_comment: bool = True,
    event_name: str = "pull_request",
    repository: str = REPO,
) -> tuple[int, dict[str, str], str]:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        event_file = tmp_path / "event.json"
        event_file.write_text(json.dumps(event_payload), encoding="utf-8")
        cmt_out = tmp_path / "comment.out"
        cmt_sum = tmp_path / "comment.md"
        env = {
            "GITHUB_EVENT_NAME": event_name,
            "GITHUB_REPOSITORY": repository,
            "GITHUB_EVENT_PATH": str(event_file),
            "GITHUB_OUTPUT": str(cmt_out),
            "GITHUB_STEP_SUMMARY": str(cmt_sum),
            "GITHUB_TOKEN": SYNTHETIC_GH_CMT_TOKEN,
            "CLAUDE_GATE_PUBLISH_COMMENT": "true" if publish_comment else "false",
            "CLAUDE_GATE_COMMENT_PAYLOAD_B64": comment_payload_b64,
            "CLAUDE_GATE_OPT_IN_MODE": "label",
            "CLAUDE_GATE_OPT_IN_LABEL": "claude-review",
            "CLAUDE_GATE_ALLOWED_ASSOCIATIONS": "OWNER,MEMBER,COLLABORATOR",
            "CLAUDE_GATE_ALLOW_DRAFT": "false",
        }
        with mock.patch.object(
            GitHubCommentClient, "_default_opener", new=staticmethod(comment_opener)
        ):
            rc, _out, _err = _invoke_cli("publish-comment", env)
        return rc, _parse_github_output(cmt_out), _read_text_if_exists(cmt_sum)


class _OfflineRolloutTestCase(unittest.TestCase):
    """Base test case blocking all real network I/O and loading canonical fixtures."""

    def setUp(self) -> None:
        urlopen_patcher = mock.patch("urllib.request.urlopen", side_effect=_forbid_network)
        opener_patcher = mock.patch.object(
            urllib.request.OpenerDirector, "open", side_effect=_forbid_network
        )
        urlopen_patcher.start()
        opener_patcher.start()
        self.addCleanup(urlopen_patcher.stop)
        self.addCleanup(opener_patcher.stop)

        self.same_repo_event = json.loads(
            (FIXTURES_DIR / "pr_same_repo_opted_in.json").read_text(encoding="utf-8")
        )
        self.compare_diff = json.loads(
            (FIXTURES_DIR / "sample_compare_diff.json").read_text(encoding="utf-8")
        )

    def _assert_no_forbidden_strings(
        self,
        res: _PipelineResult,
        forbidden: tuple[str, ...],
        *,
        comment_opener: _RecordingCommentOpener | None = None,
    ) -> None:
        blobs: list[str] = [
            json.dumps(res.preflight_outputs),
            json.dumps(res.review_outputs),
            json.dumps(res.gate_outputs),
            json.dumps(res.comment_outputs),
            res.preflight_summary,
            res.review_summary,
            res.gate_summary,
            res.comment_summary,
            res.stdout,
            res.stderr,
        ]
        for b64_val in (
            res.review_outputs.get("comment_payload_b64", ""),
            res.gate_outputs.get("comment_payload_b64", ""),
        ):
            if b64_val:
                blobs.append(base64.b64decode(b64_val.encode("ascii")).decode("utf-8"))
        if comment_opener is not None:
            blobs.extend(comment_opener.written_bodies)
            blobs.extend(str(c.get("body", "")) for c in comment_opener.comments)

        combined = "\n".join(blobs)
        for token in forbidden:
            self.assertNotIn(token, combined, f"Forbidden sentinel/secret leaked: {token!r}")

    def _assert_haiku_request_protocol(self, anthropic_opener: _RecordingAnthropicOpener) -> None:
        self.assertGreaterEqual(anthropic_opener.calls, 1)
        payload = anthropic_opener.payloads[-1]
        headers = anthropic_opener.headers_list[-1]
        self.assertEqual(payload["model"], HAIKU_5_5)
        self.assertEqual(headers.get("anthropic-version"), "2023-06-01")
        for forbidden_key in ("temperature", "tools", "tool_choice", "top_p", "top_k"):
            self.assertNotIn(
                forbidden_key,
                payload,
                f"claude-haiku-5-5 request must omit {forbidden_key!r}",
            )


class TestSynchronizeHeadTransitions(_OfflineRolloutTestCase):
    """Exact-head SHA binding across pre-review drift, mid-inference TOCTOU, and synchronize."""

    def test_head_advances_between_preflight_and_review_fails_closed_and_skips_comment_in_both_modes(
        self,
    ) -> None:
        event = _make_pr_event(self.same_repo_event, action="opened", head_sha=HEAD_V1, base_sha=BASE_V1)
        drifted_live_pr = _make_live_pr(self.same_repo_event, head_sha=HEAD_V2, base_sha=BASE_V1)

        for mode, expected_gate_rc in (("report-only", 0), ("enforce", 1)):
            with self.subTest(mode=mode):
                gh_ro = _RecordingGitHubROOpener([drifted_live_pr], self.compare_diff)
                anthropic = _RecordingAnthropicOpener()
                comment_op = _RecordingCommentOpener(drifted_live_pr)

                res = _run_cli_pipeline(
                    event_payload=event,
                    mode=mode,
                    provider="anthropic",
                    model=HAIKU_5_5,
                    gh_ro_opener=gh_ro,
                    anthropic_opener=anthropic,
                    comment_opener=comment_op,
                    run_comment=True,
                )

                self.assertEqual(res.preflight_rc, 0)
                self.assertEqual(res.preflight_outputs["eligible"], "true")
                self.assertEqual(res.preflight_outputs["head_sha"], HEAD_V1)
                self.assertEqual(res.preflight_outputs["base_sha"], BASE_V1)

                # Pre-review drift aborts after 1 PR GET with 0 compare and 0 Anthropic calls.
                self.assertEqual(gh_ro.pr_get_count, 1)
                self.assertEqual(gh_ro.compare_get_count, 0)
                self.assertEqual(anthropic.calls, 0)

                self.assertEqual(res.review_rc, 0)
                self.assertEqual(res.review_outputs["verdict"], "FAIL")
                self.assertEqual(res.review_outputs["reason_code"], "HEAD_SHA_MISMATCH_PRE")
                self.assertEqual(res.review_outputs["reviewed_head_sha"], "")
                self.assertEqual(res.review_outputs["reviewed_base_sha"], "")
                self.assertEqual(res.review_outputs["exact_head_verified"], "false")

                self.assertEqual(res.gate_rc, expected_gate_rc)
                self.assertEqual(res.gate_outputs["verdict"], "FAIL")
                self.assertEqual(res.gate_outputs["reason_code"], "HEAD_SHA_MISMATCH_PRE")
                self.assertEqual(res.gate_outputs["gate_passed"], "false")
                self.assertEqual(res.gate_outputs["enforcement_mode"], mode)
                self.assertEqual(res.gate_outputs["expected_head_sha"], HEAD_V1)
                self.assertEqual(res.gate_outputs["reviewed_head_sha"], "")
                self.assertEqual(res.gate_outputs["expected_base_sha"], BASE_V1)
                self.assertEqual(res.gate_outputs["reviewed_base_sha"], "")

                self.assertEqual(res.comment_rc, 0)
                self.assertEqual(res.comment_outputs["comment_action"], "skipped")
                self.assertEqual(res.comment_outputs["reason_code"], "STALE_HEAD_SKIPPED")
                self.assertEqual(res.comment_outputs["comment_id"], "")
                self.assertEqual(comment_op.pr_get_count, 1)
                self.assertEqual(comment_op.list_comments_count, 0)
                self.assertEqual(comment_op.write_count, 0)

    def test_head_advances_mid_inference_fails_closed_and_skips_stale_comment_in_both_modes(
        self,
    ) -> None:
        event = _make_pr_event(self.same_repo_event, action="opened", head_sha=HEAD_V1, base_sha=BASE_V1)
        pr_before = _make_live_pr(self.same_repo_event, head_sha=HEAD_V1, base_sha=BASE_V1)
        pr_after = _make_live_pr(self.same_repo_event, head_sha=HEAD_V2, base_sha=BASE_V1)
        envelope = _make_haiku_envelope(
            _make_verdict_text(reviewed_head_sha=HEAD_V1, reviewed_base_sha=BASE_V1, verdict="PASS"),
            include_thinking=True,
            include_redacted=True,
        )

        for mode, expected_gate_rc in (("report-only", 0), ("enforce", 1)):
            with self.subTest(mode=mode):
                gh_ro = _RecordingGitHubROOpener([pr_before, pr_after], self.compare_diff)
                anthropic = _RecordingAnthropicOpener(envelope)
                comment_op = _RecordingCommentOpener(pr_after)

                res = _run_cli_pipeline(
                    event_payload=event,
                    mode=mode,
                    provider="anthropic",
                    model=HAIKU_5_5,
                    gh_ro_opener=gh_ro,
                    anthropic_opener=anthropic,
                    comment_opener=comment_op,
                    run_comment=True,
                )

                self.assertEqual(gh_ro.pr_get_count, 2)
                self.assertEqual(gh_ro.compare_get_count, 1)
                self.assertEqual(anthropic.calls, 1)
                self._assert_haiku_request_protocol(anthropic)

                self.assertEqual(res.review_outputs["verdict"], "FAIL")
                self.assertEqual(res.review_outputs["reason_code"], "HEAD_SHA_MISMATCH_POST")
                self.assertEqual(res.review_outputs["reviewed_head_sha"], HEAD_V1)
                self.assertEqual(res.review_outputs["reviewed_base_sha"], "")
                self.assertEqual(res.review_outputs["exact_head_verified"], "false")

                self.assertEqual(res.gate_rc, expected_gate_rc)
                self.assertEqual(res.gate_outputs["verdict"], "FAIL")
                self.assertEqual(res.gate_outputs["reason_code"], "HEAD_SHA_MISMATCH_POST")
                self.assertEqual(res.gate_outputs["gate_passed"], "false")
                self.assertEqual(res.gate_outputs["expected_head_sha"], HEAD_V1)
                self.assertEqual(res.gate_outputs["reviewed_head_sha"], HEAD_V1)
                self.assertEqual(res.gate_outputs["expected_base_sha"], BASE_V1)
                self.assertEqual(res.gate_outputs["reviewed_base_sha"], "")

                self.assertEqual(res.comment_rc, 0)
                self.assertEqual(res.comment_outputs["comment_action"], "skipped")
                self.assertEqual(res.comment_outputs["reason_code"], "STALE_HEAD_SKIPPED")
                self.assertEqual(comment_op.write_count, 0)

                self._assert_no_forbidden_strings(
                    res,
                    (*ALL_SENTINELS, SYNTHETIC_API_KEY),
                    comment_opener=comment_op,
                )

    def test_subsequent_synchronize_on_new_head_succeeds_end_to_end_after_stale_drift(
        self,
    ) -> None:
        pr_v1 = _make_live_pr(self.same_repo_event, head_sha=HEAD_V1, base_sha=BASE_V1)
        pr_v2 = _make_live_pr(self.same_repo_event, head_sha=HEAD_V2, base_sha=BASE_V1)
        shared_comments = _RecordingCommentOpener(pr_v2, next_comment_id=700)

        # Event 1: opened on HEAD_V1 drifts mid-inference to HEAD_V2 -> fail closed + skip comment.
        event1 = _make_pr_event(self.same_repo_event, action="opened", head_sha=HEAD_V1, base_sha=BASE_V1)
        gh_ro_1 = _RecordingGitHubROOpener([pr_v1, pr_v2], self.compare_diff)
        ant_1 = _RecordingAnthropicOpener(
            _make_haiku_envelope(
                _make_verdict_text(reviewed_head_sha=HEAD_V1, reviewed_base_sha=BASE_V1, verdict="PASS"),
                include_thinking=True,
                include_redacted=True,
            )
        )
        res1 = _run_cli_pipeline(
            event_payload=event1,
            mode="enforce",
            provider="anthropic",
            model=HAIKU_5_5,
            gh_ro_opener=gh_ro_1,
            anthropic_opener=ant_1,
            comment_opener=shared_comments,
            run_comment=True,
        )
        self.assertEqual(res1.gate_rc, 1)
        self.assertEqual(res1.gate_outputs["verdict"], "FAIL")
        self.assertEqual(res1.gate_outputs["reason_code"], "HEAD_SHA_MISMATCH_POST")
        self.assertEqual(res1.gate_outputs["gate_passed"], "false")
        self.assertEqual(res1.comment_outputs["comment_action"], "skipped")
        self.assertEqual(res1.comment_outputs["reason_code"], "STALE_HEAD_SKIPPED")
        self.assertEqual(shared_comments.write_count, 0)
        self._assert_no_forbidden_strings(res1, (*ALL_SENTINELS, SYNTHETIC_API_KEY), comment_opener=shared_comments)

        # Event 2: synchronize on HEAD_V2 succeeds with verified non-blocking low finding.
        event2 = _make_pr_event(
            self.same_repo_event, action="synchronize", head_sha=HEAD_V2, base_sha=BASE_V1
        )
        gh_ro_2 = _RecordingGitHubROOpener([pr_v2, pr_v2], self.compare_diff)
        ant_2 = _RecordingAnthropicOpener(
            _make_haiku_envelope(
                _make_verdict_text(
                    reviewed_head_sha=HEAD_V2,
                    reviewed_base_sha=BASE_V1,
                    verdict="PASS",
                    summary="Synchronize head validated with one non-blocking suggestion.",
                    findings=[_verified_low_finding()],
                ),
                include_thinking=True,
                include_redacted=True,
                include_citations_none=True,
            )
        )
        res2 = _run_cli_pipeline(
            event_payload=event2,
            mode="enforce",
            provider="anthropic",
            model=HAIKU_5_5,
            gh_ro_opener=gh_ro_2,
            anthropic_opener=ant_2,
            comment_opener=shared_comments,
            run_comment=True,
        )
        self._assert_haiku_request_protocol(ant_2)
        self.assertEqual(res2.review_outputs["verdict"], "PASS")
        self.assertEqual(res2.review_outputs["reason_code"], "APPROVED")
        self.assertEqual(res2.review_outputs["exact_head_verified"], "true")
        self.assertEqual(res2.review_outputs["blocking_count"], "0")
        self.assertEqual(res2.review_outputs["findings_count"], "1")

        self.assertEqual(res2.gate_rc, 0)
        self.assertEqual(res2.gate_outputs["verdict"], "PASS")
        self.assertEqual(res2.gate_outputs["reason_code"], "APPROVED")
        self.assertEqual(res2.gate_outputs["gate_passed"], "true")
        self.assertEqual(res2.gate_outputs["expected_head_sha"], HEAD_V2)
        self.assertEqual(res2.gate_outputs["reviewed_head_sha"], HEAD_V2)
        self.assertEqual(res2.gate_outputs["expected_base_sha"], BASE_V1)
        self.assertEqual(res2.gate_outputs["reviewed_base_sha"], BASE_V1)

        self.assertEqual(res2.comment_rc, 0)
        self.assertEqual(res2.comment_outputs["comment_action"], "created")
        self.assertEqual(res2.comment_outputs["reason_code"], "COMMENT_CREATED")
        self.assertEqual(res2.comment_outputs["comment_id"], "700")
        self.assertEqual(shared_comments.post_count, 1)
        self.assertEqual(shared_comments.patch_count, 0)
        self.assertEqual(len(shared_comments.comments), 1)

        body = shared_comments.comments[0]["body"]
        self.assertTrue(body.startswith(build_comment_marker(REPO, PR_NUMBER) + "\n"))
        self.assertIn(HEAD_V2, body)
        self.assertIn(BASE_V1, body)
        self.assertNotIn(HEAD_V1, body)
        self.assertIn("src/parser.py:12", body)
        self._assert_no_forbidden_strings(res2, (*ALL_SENTINELS, SYNTHETIC_API_KEY), comment_opener=shared_comments)

    def test_synchronize_after_blocking_fail_updates_deduped_comment_and_stale_replay_skips(
        self,
    ) -> None:
        pr_v1 = _make_live_pr(self.same_repo_event, head_sha=HEAD_V1, base_sha=BASE_V1)
        pr_v2 = _make_live_pr(self.same_repo_event, head_sha=HEAD_V2, base_sha=BASE_V1)
        shared_comments = _RecordingCommentOpener(pr_v1, next_comment_id=700)

        # Event 1: opened HEAD_V1 with verified high finding -> BLOCKING_FINDINGS + comment #700.
        event1 = _make_pr_event(self.same_repo_event, action="opened", head_sha=HEAD_V1, base_sha=BASE_V1)
        ant_1 = _RecordingAnthropicOpener(
            _make_haiku_envelope(
                _make_verdict_text(
                    reviewed_head_sha=HEAD_V1,
                    reviewed_base_sha=BASE_V1,
                    verdict="FAIL",
                    summary="Blocking boundary validation defect found.",
                    findings=[_verified_high_finding()],
                )
            )
        )
        res1 = _run_cli_pipeline(
            event_payload=event1,
            mode="enforce",
            provider="anthropic",
            model=HAIKU_5_5,
            gh_ro_opener=_RecordingGitHubROOpener([pr_v1, pr_v1], self.compare_diff),
            anthropic_opener=ant_1,
            comment_opener=shared_comments,
            run_comment=True,
        )
        self.assertEqual(res1.gate_rc, 1)
        self.assertEqual(res1.gate_outputs["verdict"], "FAIL")
        self.assertEqual(res1.gate_outputs["reason_code"], "BLOCKING_FINDINGS")
        self.assertEqual(res1.gate_outputs["gate_passed"], "false")
        self.assertEqual(res1.comment_outputs["comment_action"], "created")
        self.assertEqual(res1.comment_outputs["comment_id"], "700")
        self.assertEqual(shared_comments.post_count, 1)
        self.assertEqual(shared_comments.patch_count, 0)
        event1_payload_b64 = res1.gate_outputs["comment_payload_b64"]
        self.assertTrue(event1_payload_b64)

        # Event 2: synchronize HEAD_V2 clean PASS -> APPROVED + comment #700 updated in place.
        shared_comments.live_pr = copy.deepcopy(pr_v2)
        event2 = _make_pr_event(
            self.same_repo_event, action="synchronize", head_sha=HEAD_V2, base_sha=BASE_V1
        )
        ant_2 = _RecordingAnthropicOpener(
            _make_haiku_envelope(
                _make_verdict_text(
                    reviewed_head_sha=HEAD_V2,
                    reviewed_base_sha=BASE_V1,
                    verdict="PASS",
                    summary="Boundary defect resolved on HEAD_V2.",
                    findings=[],
                )
            )
        )
        res2 = _run_cli_pipeline(
            event_payload=event2,
            mode="enforce",
            provider="anthropic",
            model=HAIKU_5_5,
            gh_ro_opener=_RecordingGitHubROOpener([pr_v2, pr_v2], self.compare_diff),
            anthropic_opener=ant_2,
            comment_opener=shared_comments,
            run_comment=True,
        )
        self.assertEqual(res2.gate_rc, 0)
        self.assertEqual(res2.gate_outputs["verdict"], "PASS")
        self.assertEqual(res2.gate_outputs["reason_code"], "APPROVED")
        self.assertEqual(res2.gate_outputs["gate_passed"], "true")
        self.assertEqual(res2.comment_outputs["comment_action"], "updated")
        self.assertEqual(res2.comment_outputs["reason_code"], "COMMENT_UPDATED")
        self.assertEqual(res2.comment_outputs["comment_id"], "700")
        self.assertEqual(shared_comments.post_count, 1)
        self.assertEqual(shared_comments.patch_count, 1)
        self.assertEqual(len(shared_comments.comments), 1)
        updated_body = shared_comments.comments[0]["body"]
        self.assertIn("`PASS` (`APPROVED`)", updated_body)
        self.assertIn(HEAD_V2, updated_body)
        self.assertNotIn("BLOCKING_FINDINGS", updated_body)

        # Stale replay of Event 1's comment payload while live PR is HEAD_V2 must skip with 0 writes.
        replay_rc, replay_out, _replay_sum = _run_cli_publish_comment_only(
            event_payload=event1,
            comment_payload_b64=event1_payload_b64,
            comment_opener=shared_comments,
        )
        self.assertEqual(replay_rc, 0)
        self.assertEqual(replay_out["comment_action"], "skipped")
        self.assertEqual(replay_out["reason_code"], "STALE_HEAD_SKIPPED")
        self.assertEqual(replay_out["comment_id"], "")
        self.assertEqual(shared_comments.post_count, 1)
        self.assertEqual(shared_comments.patch_count, 1)
        self.assertEqual(shared_comments.comments[0]["body"], updated_body)


class TestBaseMovementAndRetargetingTransitions(_OfflineRolloutTestCase):
    """Exact-base SHA binding across base drift, retargeting actions, and verdict tampering."""

    def test_base_moves_before_review_fails_closed_and_skips_comment_in_both_modes(self) -> None:
        event = _make_pr_event(self.same_repo_event, action="opened", head_sha=HEAD_V1, base_sha=BASE_V1)
        drifted_base_pr = _make_live_pr(self.same_repo_event, head_sha=HEAD_V1, base_sha=BASE_V2)

        for mode, expected_gate_rc in (("report-only", 0), ("enforce", 1)):
            with self.subTest(mode=mode):
                gh_ro = _RecordingGitHubROOpener([drifted_base_pr], self.compare_diff)
                anthropic = _RecordingAnthropicOpener()
                comment_op = _RecordingCommentOpener(drifted_base_pr)

                res = _run_cli_pipeline(
                    event_payload=event,
                    mode=mode,
                    provider="anthropic",
                    model=HAIKU_5_5,
                    gh_ro_opener=gh_ro,
                    anthropic_opener=anthropic,
                    comment_opener=comment_op,
                    run_comment=True,
                )

                self.assertEqual(gh_ro.pr_get_count, 1)
                self.assertEqual(gh_ro.compare_get_count, 0)
                self.assertEqual(anthropic.calls, 0)

                self.assertEqual(res.review_outputs["verdict"], "FAIL")
                self.assertEqual(res.review_outputs["reason_code"], "BASE_SHA_MISMATCH_PRE")
                self.assertEqual(res.review_outputs["reviewed_head_sha"], "")
                self.assertEqual(res.review_outputs["reviewed_base_sha"], "")
                self.assertEqual(res.review_outputs["exact_head_verified"], "false")

                self.assertEqual(res.gate_rc, expected_gate_rc)
                self.assertEqual(res.gate_outputs["verdict"], "FAIL")
                self.assertEqual(res.gate_outputs["reason_code"], "BASE_SHA_MISMATCH_PRE")
                self.assertEqual(res.gate_outputs["gate_passed"], "false")
                self.assertEqual(res.gate_outputs["expected_base_sha"], BASE_V1)
                self.assertEqual(res.gate_outputs["reviewed_base_sha"], "")

                self.assertEqual(res.comment_rc, 0)
                self.assertEqual(res.comment_outputs["comment_action"], "skipped")
                self.assertEqual(res.comment_outputs["reason_code"], "STALE_BASE_SKIPPED")
                self.assertEqual(comment_op.write_count, 0)

    def test_base_moves_mid_inference_fails_closed_and_skips_comment_in_both_modes(self) -> None:
        event = _make_pr_event(self.same_repo_event, action="opened", head_sha=HEAD_V1, base_sha=BASE_V1)
        pr_before = _make_live_pr(self.same_repo_event, head_sha=HEAD_V1, base_sha=BASE_V1)
        pr_after = _make_live_pr(self.same_repo_event, head_sha=HEAD_V1, base_sha=BASE_V2)
        envelope = _make_haiku_envelope(
            _make_verdict_text(reviewed_head_sha=HEAD_V1, reviewed_base_sha=BASE_V1, verdict="PASS"),
            include_thinking=True,
            include_redacted=False,
        )

        for mode, expected_gate_rc in (("report-only", 0), ("enforce", 1)):
            with self.subTest(mode=mode):
                gh_ro = _RecordingGitHubROOpener([pr_before, pr_after], self.compare_diff)
                anthropic = _RecordingAnthropicOpener(envelope)
                comment_op = _RecordingCommentOpener(pr_after)

                res = _run_cli_pipeline(
                    event_payload=event,
                    mode=mode,
                    provider="anthropic",
                    model=HAIKU_5_5,
                    gh_ro_opener=gh_ro,
                    anthropic_opener=anthropic,
                    comment_opener=comment_op,
                    run_comment=True,
                )

                self.assertEqual(gh_ro.pr_get_count, 2)
                self.assertEqual(gh_ro.compare_get_count, 1)
                self.assertEqual(anthropic.calls, 1)
                self._assert_haiku_request_protocol(anthropic)

                self.assertEqual(res.review_outputs["verdict"], "FAIL")
                self.assertEqual(res.review_outputs["reason_code"], "BASE_SHA_MISMATCH_POST")
                self.assertEqual(res.review_outputs["reviewed_head_sha"], HEAD_V1)
                self.assertEqual(res.review_outputs["reviewed_base_sha"], "")
                self.assertEqual(res.review_outputs["exact_head_verified"], "false")

                self.assertEqual(res.gate_rc, expected_gate_rc)
                self.assertEqual(res.gate_outputs["verdict"], "FAIL")
                self.assertEqual(res.gate_outputs["reason_code"], "BASE_SHA_MISMATCH_POST")
                self.assertEqual(res.gate_outputs["gate_passed"], "false")
                self.assertEqual(res.gate_outputs["expected_base_sha"], BASE_V1)
                self.assertEqual(res.gate_outputs["reviewed_base_sha"], "")

                self.assertEqual(res.comment_rc, 0)
                self.assertEqual(res.comment_outputs["comment_action"], "skipped")
                self.assertEqual(res.comment_outputs["reason_code"], "STALE_BASE_SKIPPED")
                self.assertEqual(comment_op.write_count, 0)

                self._assert_no_forbidden_strings(
                    res,
                    (*ALL_SENTINELS, SYNTHETIC_API_KEY),
                    comment_opener=comment_op,
                )

    def test_pull_request_edited_base_retarget_rejected_as_untrusted_action_end_to_end(
        self,
    ) -> None:
        edited_event = _make_pr_event(
            self.same_repo_event,
            action="edited",
            head_sha=HEAD_V1,
            base_sha=BASE_V2,
            base_ref="release/v2",
            changes={"base": {"ref": {"from": "main"}, "sha": {"from": BASE_V1}}},
        )
        live_pr = _make_live_pr(
            self.same_repo_event, head_sha=HEAD_V1, base_sha=BASE_V2, base_ref="release/v2"
        )

        # Build a valid non-empty final comment payload matching HEAD_V1 / BASE_V2 to also test
        # direct publish-comment rejection on the untrusted 'edited' action.
        seed_rc, seed_out, _ = _run_cli_gate_only(
            mode="enforce",
            env_overrides={
                "EXPECTED_BASE_SHA": BASE_V2,
                "REVIEWED_BASE_SHA": BASE_V2,
            },
        )
        self.assertEqual(seed_rc, 0)
        valid_non_empty_payload = seed_out["comment_payload_b64"]
        self.assertTrue(valid_non_empty_payload)

        for mode, expected_gate_rc in (("report-only", 0), ("enforce", 1)):
            with self.subTest(mode=mode):
                gh_ro = _RecordingGitHubROOpener([live_pr], _make_compare_diff(self.compare_diff, base_sha=BASE_V2))
                anthropic = _RecordingAnthropicOpener()
                comment_op = _RecordingCommentOpener(live_pr)

                # 1. Full CLI pipeline: preflight -> (review skipped) -> gate -> publish-comment.
                res = _run_cli_pipeline(
                    event_payload=edited_event,
                    mode=mode,
                    provider="anthropic",
                    model=HAIKU_5_5,
                    gh_ro_opener=gh_ro,
                    anthropic_opener=anthropic,
                    comment_opener=comment_op,
                    run_comment=True,
                )

                self.assertEqual(res.preflight_rc, 0)
                self.assertEqual(res.preflight_outputs["config_valid"], "true")
                self.assertEqual(res.preflight_outputs["eligible"], "false")
                self.assertEqual(res.preflight_outputs["reason_code"], "UNTRUSTED_ACTION")
                self.assertEqual(res.review_result, "skipped")
                self.assertIsNone(res.review_rc)
                self.assertEqual(gh_ro.requests, [])
                self.assertEqual(anthropic.calls, 0)

                self.assertEqual(res.gate_rc, expected_gate_rc)
                self.assertEqual(res.gate_outputs["verdict"], "FAIL")
                self.assertEqual(res.gate_outputs["reason_code"], "UNTRUSTED_ACTION")
                self.assertEqual(res.gate_outputs["gate_passed"], "false")
                self.assertEqual(res.gate_outputs["comment_payload_b64"], "")

                # Empty gate payload causes publish-comment to skip with 0 API calls.
                self.assertEqual(res.comment_rc, 0)
                self.assertEqual(res.comment_outputs["comment_action"], "skipped")
                self.assertEqual(res.comment_outputs["reason_code"], "COMMENT_PAYLOAD_EMPTY")
                self.assertEqual(comment_op.requests, [])

                # 2. Direct run_review defense-in-depth rejects 'edited' with 0 API calls.
                direct_ro = _RecordingGitHubROOpener(
                    [live_pr], _make_compare_diff(self.compare_diff, base_sha=BASE_V2)
                )
                direct_ant = _RecordingAnthropicOpener()
                direct_verdict = run_review(
                    event_name="pull_request",
                    repository=REPO,
                    event_payload=edited_event,
                    config=GateConfig(mode=mode, provider="anthropic", model=HAIKU_5_5),
                    github_client=GitHubReadOnlyClient(SYNTHETIC_GH_RO_TOKEN, opener=direct_ro),
                    provider=AnthropicProvider(api_key=SYNTHETIC_API_KEY, opener=direct_ant),
                )
                self.assertEqual(direct_verdict.verdict, "FAIL")
                self.assertEqual(direct_verdict.reason_code, "UNTRUSTED_ACTION")
                self.assertFalse(direct_verdict.exact_head_verified)
                self.assertEqual(direct_ro.requests, [])
                self.assertEqual(direct_ant.calls, 0)

                # 3. Direct publish-comment with a non-empty payload rejects with UNTRUSTED_ACTION and 0 API calls.
                direct_cmt_op = _RecordingCommentOpener(live_pr)
                cmt_rc, cmt_out, _ = _run_cli_publish_comment_only(
                    event_payload=edited_event,
                    comment_payload_b64=valid_non_empty_payload,
                    comment_opener=direct_cmt_op,
                )
                self.assertEqual(cmt_rc, 0)
                self.assertEqual(cmt_out["comment_action"], "skipped")
                self.assertEqual(cmt_out["reason_code"], "UNTRUSTED_ACTION")
                self.assertEqual(direct_cmt_op.requests, [])

    def test_verdict_mismatched_base_sha_rejected_in_review_and_gate_in_both_modes(self) -> None:
        event = _make_pr_event(self.same_repo_event, action="opened", head_sha=HEAD_V1, base_sha=BASE_V1)
        live_pr = _make_live_pr(self.same_repo_event, head_sha=HEAD_V1, base_sha=BASE_V1)
        envelope_bad_base = _make_haiku_envelope(
            _make_verdict_text(reviewed_head_sha=HEAD_V1, reviewed_base_sha=BASE_V2, verdict="PASS")
        )

        # Layer A: review rejects model verdict claiming reviewed_base_sha == BASE_V2.
        for mode, expected_gate_rc in (("report-only", 0), ("enforce", 1)):
            with self.subTest(layer="review_and_gate", mode=mode):
                gh_ro = _RecordingGitHubROOpener([live_pr, live_pr], self.compare_diff)
                anthropic = _RecordingAnthropicOpener(envelope_bad_base)
                res = _run_cli_pipeline(
                    event_payload=event,
                    mode=mode,
                    provider="anthropic",
                    model=HAIKU_5_5,
                    gh_ro_opener=gh_ro,
                    anthropic_opener=anthropic,
                )
                self.assertEqual(res.review_outputs["verdict"], "FAIL")
                self.assertEqual(res.review_outputs["reason_code"], "BASE_SHA_MISMATCH_VERDICT")
                self.assertEqual(res.review_outputs["reviewed_head_sha"], HEAD_V1)
                self.assertEqual(res.review_outputs["reviewed_base_sha"], "")
                self.assertEqual(res.review_outputs["exact_head_verified"], "false")

                self.assertEqual(res.gate_rc, expected_gate_rc)
                self.assertEqual(res.gate_outputs["verdict"], "FAIL")
                self.assertEqual(res.gate_outputs["reason_code"], "BASE_SHA_MISMATCH_VERDICT")
                self.assertEqual(res.gate_outputs["gate_passed"], "false")

        # Layer B: tampered gate env with REVIEWED_BASE_SHA mismatched or empty fails closed.
        for mode, expected_gate_rc in (("report-only", 0), ("enforce", 1)):
            for tampered_base in (BASE_V2, "", "not-a-valid-sha"):
                with self.subTest(layer="tampered_gate", mode=mode, reviewed_base=tampered_base):
                    rc, out, _ = _run_cli_gate_only(
                        mode=mode,
                        env_overrides={"REVIEWED_BASE_SHA": tampered_base},
                    )
                    self.assertEqual(rc, expected_gate_rc)
                    self.assertEqual(out["verdict"], "FAIL")
                    self.assertEqual(out["reason_code"], "BASE_SHA_MISMATCH_VERDICT")
                    self.assertEqual(out["gate_passed"], "false")


class TestUpstreamFailureAndStaleVerdictMatrix(_OfflineRolloutTestCase):
    """Fail-closed matrix for upstream job failures, stale/contradictory outputs, and provider/model drift."""

    def test_upstream_preflight_and_review_job_statuses_fail_closed_in_both_modes(self) -> None:
        cases: list[tuple[str, dict[str, str | None], str]] = [
            ("review_failure_clean", {"REVIEW_RESULT": "failure", "REVIEW_REASON_CODE": ""}, "UPSTREAM_JOB_FAILED"),
            ("review_failure_forged_approved", {"REVIEW_RESULT": "failure", "REVIEW_REASON_CODE": "APPROVED"}, "UPSTREAM_JOB_FAILED"),
            ("review_cancelled_clean", {"REVIEW_RESULT": "cancelled", "REVIEW_REASON_CODE": ""}, "UPSTREAM_JOB_FAILED"),
            ("review_cancelled_forged_approved", {"REVIEW_RESULT": "cancelled", "REVIEW_REASON_CODE": "APPROVED"}, "UPSTREAM_JOB_FAILED"),
            ("review_skipped_clean", {"REVIEW_RESULT": "skipped", "REVIEW_REASON_CODE": ""}, "UPSTREAM_JOB_SKIPPED"),
            ("review_skipped_forged_approved", {"REVIEW_RESULT": "skipped", "REVIEW_REASON_CODE": "APPROVED"}, "UPSTREAM_JOB_SKIPPED"),
            ("review_empty_result", {"REVIEW_RESULT": "", "REVIEW_REASON_CODE": ""}, "UPSTREAM_JOB_FAILED"),
            ("preflight_failure_no_reason", {"PREFLIGHT_RESULT": "failure", "PREFLIGHT_REASON_CODE": ""}, "UPSTREAM_JOB_FAILED"),
            ("preflight_failure_with_reason", {"PREFLIGHT_RESULT": "failure", "PREFLIGHT_REASON_CODE": "MODEL_REQUIRED"}, "MODEL_REQUIRED"),
            ("preflight_cancelled_no_reason", {"PREFLIGHT_RESULT": "cancelled", "PREFLIGHT_REASON_CODE": ""}, "UPSTREAM_JOB_FAILED"),
            ("preflight_cancelled_with_reason", {"PREFLIGHT_RESULT": "cancelled", "PREFLIGHT_REASON_CODE": "INVALID_CONFIG"}, "INVALID_CONFIG"),
        ]

        for mode, expected_rc in (("report-only", 0), ("enforce", 1)):
            for label, overrides, expected_reason in cases:
                with self.subTest(mode=mode, case=label):
                    rc, out, _ = _run_cli_gate_only(mode=mode, env_overrides=overrides)
                    self.assertEqual(rc, expected_rc)
                    self.assertEqual(out["verdict"], "FAIL")
                    self.assertEqual(out["gate_passed"], "false")
                    self.assertEqual(out["enforcement_mode"], mode)
                    self.assertEqual(out["reason_code"], expected_reason)

    def test_missing_contradictory_and_stale_verdict_outputs_fail_closed_in_both_modes(self) -> None:
        cases: list[tuple[str, dict[str, str | None], str]] = [
            ("verdict_omitted", {"REVIEW_VERDICT": None}, "MALFORMED_VERDICT"),
            ("verdict_empty", {"REVIEW_VERDICT": ""}, "MALFORMED_VERDICT"),
            ("verdict_approve_alias", {"REVIEW_VERDICT": "APPROVE"}, "MALFORMED_VERDICT"),
            ("stale_reviewed_head_sha", {"REVIEWED_HEAD_SHA": HEAD_V2}, "HEAD_SHA_MISMATCH_VERDICT"),
            ("empty_reviewed_head_sha", {"REVIEWED_HEAD_SHA": ""}, "HEAD_SHA_MISMATCH_VERDICT"),
            ("stale_reviewed_base_sha", {"REVIEWED_BASE_SHA": BASE_V2}, "BASE_SHA_MISMATCH_VERDICT"),
            ("empty_reviewed_base_sha", {"REVIEWED_BASE_SHA": ""}, "BASE_SHA_MISMATCH_VERDICT"),
            (
                "exact_head_verified_false_with_matching_shas",
                {
                    "EXACT_HEAD_VERIFIED": "false",
                    "REVIEWED_HEAD_SHA": HEAD_V1,
                    "REVIEWED_BASE_SHA": BASE_V1,
                    "REVIEW_VERDICT": "PASS",
                },
                "HEAD_SHA_MISMATCH_VERDICT",
            ),
            ("pass_with_blocking_count_1", {"BLOCKING_COUNT": "1"}, "BLOCKING_FINDINGS"),
            ("pass_with_blocking_count_3", {"BLOCKING_COUNT": "3"}, "BLOCKING_FINDINGS"),
            ("blocking_count_omitted", {"BLOCKING_COUNT": None}, "MALFORMED_VERDICT"),
            ("blocking_count_empty", {"BLOCKING_COUNT": ""}, "MALFORMED_VERDICT"),
            ("blocking_count_negative", {"BLOCKING_COUNT": "-1"}, "MALFORMED_VERDICT"),
            (
                "fail_verdict_with_approved_reason",
                {"REVIEW_VERDICT": "FAIL", "REVIEW_REASON_CODE": "APPROVED"},
                "MALFORMED_VERDICT",
            ),
        ]

        for mode, expected_rc in (("report-only", 0), ("enforce", 1)):
            for label, overrides, expected_reason in cases:
                with self.subTest(mode=mode, case=label):
                    rc, out, _ = _run_cli_gate_only(mode=mode, env_overrides=overrides)
                    self.assertEqual(rc, expected_rc)
                    self.assertEqual(out["verdict"], "FAIL")
                    self.assertEqual(out["gate_passed"], "false")
                    self.assertEqual(out["reason_code"], expected_reason)
                    payload_b64 = out.get("comment_payload_b64", "")
                    if payload_b64:
                        decoded = decode_comment_payload(payload_b64, require_final=True)
                        self.assertEqual(decoded.verdict, "FAIL")
                        self.assertFalse(decoded.gate_passed)

    def test_mismatched_provider_or_model_fails_closed_in_both_modes(self) -> None:
        for mode, expected_rc in (("report-only", 0), ("enforce", 1)):
            mock_reason = (
                "MOCK_PROVIDER_FORBIDDEN_IN_ENFORCE"
                if mode == "enforce"
                else "MOCK_PROVIDER_NON_ENFORCING"
            )
            cases: list[tuple[str, dict[str, str | None], str]] = [
                ("review_provider_empty", {"REVIEW_PROVIDER": ""}, "PROVIDER_MISMATCH"),
                ("review_provider_none", {"REVIEW_PROVIDER": "none"}, "PROVIDER_MISMATCH"),
                ("review_provider_other", {"REVIEW_PROVIDER": "other"}, "PROVIDER_MISMATCH"),
                ("review_provider_mock", {"REVIEW_PROVIDER": "mock"}, mock_reason),
                ("review_model_mismatched", {"REVIEW_MODEL": OTHER_VALID_MODEL}, "MODEL_MISMATCH"),
                ("review_model_empty", {"REVIEW_MODEL": ""}, "MODEL_REQUIRED"),
                ("review_model_latest_alias", {"REVIEW_MODEL": "claude-haiku-5-5-latest"}, "MODEL_REQUIRED"),
                (
                    "configured_model_empty_with_haiku_review_model",
                    {"CLAUDE_GATE_MODEL": "", "REVIEW_MODEL": HAIKU_5_5},
                    "MODEL_MISMATCH",
                ),
            ]
            for label, overrides, expected_reason in cases:
                with self.subTest(mode=mode, case=label):
                    rc, out, _ = _run_cli_gate_only(mode=mode, env_overrides=overrides)
                    self.assertEqual(rc, expected_rc)
                    self.assertEqual(out["verdict"], "FAIL")
                    self.assertEqual(out["gate_passed"], "false")
                    self.assertEqual(out["reason_code"], expected_reason)


class TestAntiGreenlightInvariantsAndHaiku55Rollout(_OfflineRolloutTestCase):
    """Anti-greenlight check-name/provider invariants and reconciled claude-haiku-5-5 CLI rollout."""

    def test_report_only_check_name_and_mode_can_never_impersonate_required_enforced_gate(
        self,
    ) -> None:
        # 1. Static check-name isolation across reusable workflow, caller examples, and ruleset.
        reusable = _load_yaml(REUSABLE_WORKFLOW)
        self.assertEqual(
            reusable["jobs"]["gate"]["name"],
            "${{ inputs.mode == 'enforce' && 'gate' || 'report' }}",
        )
        wf_on = reusable.get("on") or reusable.get("true") or reusable.get(True)
        wf_inputs = wf_on["workflow_call"]["inputs"]
        self.assertEqual(wf_inputs["mode"]["default"], "report-only")
        self.assertEqual(wf_inputs["provider"]["default"], "none")
        self.assertEqual(wf_inputs["model"]["default"], "")

        enforced_caller = _load_yaml(EXAMPLE_ENFORCED)["jobs"]["claude-review"]
        self.assertEqual(enforced_caller["name"], "claude-review")
        self.assertEqual(enforced_caller["with"]["mode"], "enforce")

        for advisory_path in (EXAMPLE_REPORT_ONLY, EXAMPLE_WITH_COMMENT):
            advisory_caller = _load_yaml(advisory_path)["jobs"]["claude-review"]
            self.assertEqual(advisory_caller["with"]["mode"], "report-only")
            self.assertNotEqual(advisory_caller["name"], "claude-review")

        ruleset = json.loads(RULESET_TEMPLATE.read_text(encoding="utf-8"))
        rules_by_type = {r["type"]: r for r in ruleset["rules"]}
        checks = {
            item["context"]
            for item in rules_by_type["required_status_checks"]["parameters"]["required_status_checks"]
        }
        self.assertIn("claude-review / gate", checks)
        self.assertNotIn("claude-review / report", checks)
        self.assertNotIn("claude-review-advisory / report", checks)
        self.assertIs(
            rules_by_type["required_status_checks"]["parameters"]["strict_required_status_checks_policy"],
            True,
        )

        # 2. Live offline report-only PASS with verified anthropic claude-haiku-5-5 records report-only mode.
        event = _make_pr_event(self.same_repo_event, action="opened", head_sha=HEAD_V1, base_sha=BASE_V1)
        live_pr = _make_live_pr(self.same_repo_event, head_sha=HEAD_V1, base_sha=BASE_V1)
        envelope = _make_haiku_envelope(
            _make_verdict_text(reviewed_head_sha=HEAD_V1, reviewed_base_sha=BASE_V1, verdict="PASS"),
            include_thinking=True,
            include_redacted=True,
        )
        res = _run_cli_pipeline(
            event_payload=event,
            mode="report-only",
            provider="anthropic",
            model=HAIKU_5_5,
            gh_ro_opener=_RecordingGitHubROOpener([live_pr, live_pr], self.compare_diff),
            anthropic_opener=_RecordingAnthropicOpener(envelope),
        )
        self.assertEqual(res.gate_rc, 0)
        self.assertEqual(res.gate_outputs["verdict"], "PASS")
        self.assertEqual(res.gate_outputs["reason_code"], "APPROVED")
        self.assertEqual(res.gate_outputs["gate_passed"], "true")
        self.assertEqual(res.gate_outputs["enforcement_mode"], "report-only")
        decoded = decode_comment_payload(res.gate_outputs["comment_payload_b64"], require_final=True)
        self.assertEqual(decoded.enforcement_mode, "report-only")
        self.assertEqual(decoded.verdict, "PASS")
        self.assertTrue(decoded.gate_passed)
        self.assertEqual(decoded.provider, "anthropic")
        self.assertEqual(decoded.model, HAIKU_5_5)
        self._assert_no_forbidden_strings(res, (*ALL_SENTINELS, SYNTHETIC_API_KEY))

        # 3. Spoofed PASS under provider='none' or provider='mock' in report-only STILL fails closed.
        for spoofed_provider, expected_reason in (
            ("none", "PROVIDER_DISABLED"),
            ("mock", "MOCK_PROVIDER_NON_ENFORCING"),
        ):
            with self.subTest(spoofed_provider=spoofed_provider):
                rc, out, _ = _run_cli_gate_only(
                    mode="report-only",
                    env_overrides={
                        "CLAUDE_GATE_PROVIDER": spoofed_provider,
                        "CLAUDE_GATE_MODEL": "",
                        "REVIEW_PROVIDER": spoofed_provider,
                        "REVIEW_MODEL": "",
                        "REVIEW_VERDICT": "PASS",
                        "REVIEW_REASON_CODE": "APPROVED",
                    },
                )
                self.assertEqual(rc, 0)
                self.assertEqual(out["verdict"], "FAIL")
                self.assertEqual(out["gate_passed"], "false")
                self.assertEqual(out["reason_code"], expected_reason)
                self.assertEqual(out["enforcement_mode"], "report-only")

    def test_non_enforcing_providers_missing_or_invalid_api_key_and_unverified_targets_never_greenlight(
        self,
    ) -> None:
        event = _make_pr_event(self.same_repo_event, action="opened", head_sha=HEAD_V1, base_sha=BASE_V1)
        live_pr = _make_live_pr(self.same_repo_event, head_sha=HEAD_V1, base_sha=BASE_V1)

        # A. provider='none' and provider='mock' never greenlight in either mode.
        for mode, expected_rc in (("report-only", 0), ("enforce", 1)):
            for provider, expected_reason in (
                ("none", "PROVIDER_DISABLED"),
                (
                    "mock",
                    "MOCK_PROVIDER_FORBIDDEN_IN_ENFORCE"
                    if mode == "enforce"
                    else "MOCK_PROVIDER_NON_ENFORCING",
                ),
            ):
                with self.subTest(section="provider", mode=mode, provider=provider):
                    gh_ro = _RecordingGitHubROOpener([live_pr, live_pr], self.compare_diff)
                    anthropic = _RecordingAnthropicOpener()
                    res = _run_cli_pipeline(
                        event_payload=event,
                        mode=mode,
                        provider=provider,
                        model="",
                        gh_ro_opener=gh_ro,
                        anthropic_opener=anthropic,
                    )
                    self.assertEqual(anthropic.calls, 0)
                    self.assertEqual(res.gate_rc, expected_rc)
                    self.assertEqual(res.gate_outputs["verdict"], "FAIL")
                    self.assertEqual(res.gate_outputs["gate_passed"], "false")
                    self.assertEqual(res.gate_outputs["reason_code"], expected_reason)

        # B. provider='anthropic' with empty, whitespace, or newline/control API key makes 0 HTTP calls
        #    and never leaks the invalid key material.
        bad_keys: list[tuple[str, str, tuple[str, ...]]] = [
            ("empty", "", ()),
            ("whitespace", "   \t  ", ()),
            ("crlf_header_injection", "synthetic-bad-key\r\nX-Injected: 1", ("synthetic-bad-key", "X-Injected")),
            ("control_char_esc", "synthetic-ctrl-key\x1btail", ("synthetic-ctrl-key",)),
            ("embedded_space", "synthetic bad key", ("synthetic bad key",)),
        ]
        for mode, expected_rc in (("report-only", 0), ("enforce", 1)):
            for label, api_key, leak_tokens in bad_keys:
                with self.subTest(section="bad_api_key", mode=mode, case=label):
                    gh_ro = _RecordingGitHubROOpener([live_pr, live_pr], self.compare_diff)
                    anthropic = _RecordingAnthropicOpener()
                    res = _run_cli_pipeline(
                        event_payload=event,
                        mode=mode,
                        provider="anthropic",
                        model=HAIKU_5_5,
                        anthropic_api_key=api_key,
                        gh_ro_opener=gh_ro,
                        anthropic_opener=anthropic,
                    )
                    self.assertEqual(anthropic.calls, 0)
                    self.assertEqual(res.review_outputs["verdict"], "FAIL")
                    self.assertEqual(res.review_outputs["reason_code"], "PROVIDER_NOT_CONFIGURED")
                    self.assertEqual(res.review_outputs["exact_head_verified"], "false")
                    self.assertEqual(res.gate_rc, expected_rc)
                    self.assertEqual(res.gate_outputs["verdict"], "FAIL")
                    self.assertEqual(res.gate_outputs["reason_code"], "PROVIDER_NOT_CONFIGURED")
                    self.assertEqual(res.gate_outputs["gate_passed"], "false")
                    if leak_tokens:
                        self._assert_no_forbidden_strings(res, leak_tokens)

        # C. Unverified targets (invalid/empty/equal SHAs, EXACT_HEAD_VERIFIED=false) never greenlight.
        unverified_cases: list[tuple[str, dict[str, str | None], str]] = [
            ("empty_expected_head", {"EXPECTED_HEAD_SHA": ""}, "INVALID_HEAD_SHA"),
            ("malformed_expected_head", {"EXPECTED_HEAD_SHA": "not-a-sha"}, "INVALID_HEAD_SHA"),
            ("empty_expected_base", {"EXPECTED_BASE_SHA": ""}, "INVALID_BASE_SHA"),
            ("malformed_expected_base", {"EXPECTED_BASE_SHA": "12345"}, "INVALID_BASE_SHA"),
            (
                "equal_expected_shas",
                {
                    "EXPECTED_HEAD_SHA": HEAD_V1,
                    "EXPECTED_BASE_SHA": HEAD_V1,
                    "REVIEWED_HEAD_SHA": HEAD_V1,
                    "REVIEWED_BASE_SHA": HEAD_V1,
                },
                "EMPTY_DIFF",
            ),
            ("exact_head_verified_false", {"EXACT_HEAD_VERIFIED": "false"}, "HEAD_SHA_MISMATCH_VERDICT"),
        ]
        for mode, expected_rc in (("report-only", 0), ("enforce", 1)):
            for label, overrides, expected_reason in unverified_cases:
                with self.subTest(section="unverified_target", mode=mode, case=label):
                    rc, out, _ = _run_cli_gate_only(mode=mode, env_overrides=overrides)
                    self.assertEqual(rc, expected_rc)
                    self.assertEqual(out["verdict"], "FAIL")
                    self.assertEqual(out["gate_passed"], "false")
                    self.assertEqual(out["reason_code"], expected_reason)

    def test_reconciled_haiku_5_5_pass_end_to_end_cli_with_thinking_blocks_no_temperature_and_verified_evidence(
        self,
    ) -> None:
        event = _make_pr_event(self.same_repo_event, action="opened", head_sha=HEAD_V1, base_sha=BASE_V1)
        live_pr = _make_live_pr(self.same_repo_event, head_sha=HEAD_V1, base_sha=BASE_V1)
        envelope = _make_haiku_envelope(
            _make_verdict_text(
                reviewed_head_sha=HEAD_V1,
                reviewed_base_sha=BASE_V1,
                verdict="PASS",
                summary="Bounds checks are sound; minor diagnostic improvement suggested.",
                findings=[_verified_low_finding()],
            ),
            model=HAIKU_5_5,
            include_thinking=True,
            include_redacted=True,
            include_citations_none=True,
        )

        gh_ro = _RecordingGitHubROOpener([live_pr, live_pr], self.compare_diff)
        anthropic = _RecordingAnthropicOpener(envelope)
        comment_op = _RecordingCommentOpener(live_pr, next_comment_id=700)

        res = _run_cli_pipeline(
            event_payload=event,
            mode="enforce",
            provider="anthropic",
            model=HAIKU_5_5,
            gh_ro_opener=gh_ro,
            anthropic_opener=anthropic,
            comment_opener=comment_op,
            run_comment=True,
        )

        self.assertEqual(gh_ro.pr_get_count, 2)
        self.assertEqual(gh_ro.compare_get_count, 1)
        self.assertEqual(anthropic.calls, 1)
        self._assert_haiku_request_protocol(anthropic)
        self.assertEqual(anthropic.headers_list[0].get("x-api-key"), SYNTHETIC_API_KEY)

        self.assertEqual(res.preflight_rc, 0)
        self.assertEqual(res.preflight_outputs["eligible"], "true")

        self.assertEqual(res.review_rc, 0)
        self.assertEqual(res.review_outputs["verdict"], "PASS")
        self.assertEqual(res.review_outputs["reason_code"], "APPROVED")
        self.assertEqual(res.review_outputs["exact_head_verified"], "true")
        self.assertEqual(res.review_outputs["reviewed_head_sha"], HEAD_V1)
        self.assertEqual(res.review_outputs["reviewed_base_sha"], BASE_V1)
        self.assertEqual(res.review_outputs["blocking_count"], "0")
        self.assertEqual(res.review_outputs["findings_count"], "1")
        self.assertEqual(res.review_outputs["provider"], "anthropic")
        self.assertEqual(res.review_outputs["model"], HAIKU_5_5)

        self.assertEqual(res.gate_rc, 0)
        self.assertEqual(res.gate_outputs["verdict"], "PASS")
        self.assertEqual(res.gate_outputs["reason_code"], "APPROVED")
        self.assertEqual(res.gate_outputs["gate_passed"], "true")
        self.assertEqual(res.gate_outputs["enforcement_mode"], "enforce")
        self.assertEqual(res.gate_outputs["expected_head_sha"], HEAD_V1)
        self.assertEqual(res.gate_outputs["reviewed_head_sha"], HEAD_V1)
        self.assertEqual(res.gate_outputs["expected_base_sha"], BASE_V1)
        self.assertEqual(res.gate_outputs["reviewed_base_sha"], BASE_V1)

        self.assertEqual(res.comment_rc, 0)
        self.assertEqual(res.comment_outputs["comment_action"], "created")
        self.assertEqual(res.comment_outputs["reason_code"], "COMMENT_CREATED")
        self.assertEqual(res.comment_outputs["comment_id"], "700")
        self.assertEqual(comment_op.post_count, 1)
        self.assertEqual(comment_op.patch_count, 0)
        body = comment_op.comments[0]["body"]
        self.assertTrue(body.startswith(build_comment_marker(REPO, PR_NUMBER) + "\n"))
        self.assertIn(HAIKU_5_5, body)
        self.assertIn(HEAD_V1, body)
        self.assertIn(BASE_V1, body)
        self.assertIn("src/parser.py:12", body)

        self._assert_no_forbidden_strings(
            res,
            (*ALL_SENTINELS, SYNTHETIC_API_KEY),
            comment_opener=comment_op,
        )

    def test_reconciled_haiku_5_5_fail_paths_end_to_end_cli_blocking_stale_and_invalid_evidence(
        self,
    ) -> None:
        event = _make_pr_event(self.same_repo_event, action="opened", head_sha=HEAD_V1, base_sha=BASE_V1)
        live_pr = _make_live_pr(self.same_repo_event, head_sha=HEAD_V1, base_sha=BASE_V1)

        subcases = [
            (
                "contradictory_pass_with_verified_high_finding",
                _make_verdict_text(
                    reviewed_head_sha=HEAD_V1,
                    reviewed_base_sha=BASE_V1,
                    verdict="PASS",
                    summary="Contradictory PASS despite verified high finding.",
                    findings=[_verified_high_finding()],
                ),
                "BLOCKING_FINDINGS",
                HEAD_V1,
                BASE_V1,
                "true",
                "1",
            ),
            (
                "ungrounded_finding_on_unchanged_line_10",
                _make_verdict_text(
                    reviewed_head_sha=HEAD_V1,
                    reviewed_base_sha=BASE_V1,
                    verdict="PASS",
                    summary="Finding cites unchanged line 10.",
                    findings=[_ungrounded_unchanged_line_finding()],
                ),
                "INVALID_FINDING_EVIDENCE",
                HEAD_V1,
                BASE_V1,
                "true",
                "0",
            ),
            (
                "stale_verdict_reviewed_head_sha",
                _make_verdict_text(
                    reviewed_head_sha=HEAD_V2,
                    reviewed_base_sha=BASE_V1,
                    verdict="PASS",
                    summary="Model returned stale head SHA.",
                    findings=[],
                ),
                "HEAD_SHA_MISMATCH_VERDICT",
                HEAD_V2,
                "",
                "false",
                "0",
            ),
        ]

        for mode, expected_gate_rc in (("report-only", 0), ("enforce", 1)):
            for (
                label,
                verdict_text,
                expected_reason,
                expected_rev_head,
                expected_rev_base,
                expected_exact_verified,
                expected_blocking_count,
            ) in subcases:
                with self.subTest(mode=mode, case=label):
                    gh_ro = _RecordingGitHubROOpener([live_pr, live_pr], self.compare_diff)
                    anthropic = _RecordingAnthropicOpener(
                        _make_haiku_envelope(
                            verdict_text,
                            model=HAIKU_5_5,
                            include_thinking=True,
                            include_redacted=True,
                            include_citations_none=True,
                        )
                    )
                    res = _run_cli_pipeline(
                        event_payload=event,
                        mode=mode,
                        provider="anthropic",
                        model=HAIKU_5_5,
                        gh_ro_opener=gh_ro,
                        anthropic_opener=anthropic,
                    )

                    self._assert_haiku_request_protocol(anthropic)
                    self.assertEqual(res.review_outputs["verdict"], "FAIL")
                    self.assertEqual(res.review_outputs["reason_code"], expected_reason)
                    self.assertEqual(res.review_outputs["reviewed_head_sha"], expected_rev_head)
                    self.assertEqual(res.review_outputs["reviewed_base_sha"], expected_rev_base)
                    self.assertEqual(res.review_outputs["exact_head_verified"], expected_exact_verified)
                    self.assertEqual(res.review_outputs["blocking_count"], expected_blocking_count)

                    self.assertEqual(res.gate_rc, expected_gate_rc)
                    self.assertEqual(res.gate_outputs["verdict"], "FAIL")
                    self.assertEqual(res.gate_outputs["reason_code"], expected_reason)
                    self.assertEqual(res.gate_outputs["gate_passed"], "false")
                    self.assertEqual(res.gate_outputs["reviewed_head_sha"], expected_rev_head)
                    self.assertEqual(res.gate_outputs["reviewed_base_sha"], expected_rev_base)

                    self._assert_no_forbidden_strings(res, (*ALL_SENTINELS, SYNTHETIC_API_KEY))


if __name__ == "__main__":
    unittest.main()

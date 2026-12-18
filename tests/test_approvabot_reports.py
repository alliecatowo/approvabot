"""Deterministic offline report-only regression suite for ApprovaBot fixtures.

Exercises the actual claude_review_gate preflight, diff, parser, policy, runner,
sanitizer, and optional deduplicated comment publisher end-to-end with zero
real network calls, zero simulated GitHub approvals, and strict report-only
invariants (enforcement_mode='report-only', exit_code=0).
"""

from __future__ import annotations

import copy
import inspect
import json
import re
import unittest
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

from claude_review_gate.comment import (
    GitHubCommentClient,
    GitHubCommentError,
    publish_deduped_comment,
)
from claude_review_gate.github_api import GitHubAPIError, GitHubReadOnlyClient
from claude_review_gate.models import GateConfig, GateDecision, ReviewVerdict
from claude_review_gate.policy import evaluate_gate
from claude_review_gate.provider import (
    AnthropicProvider,
    ProviderResponse,
    ReviewRequest,
)
from claude_review_gate.runner import (
    build_review_comment_payload_b64,
    finalize_gate_comment_payload_b64,
    format_gate_summary,
    format_preflight_summary,
    format_review_summary,
    run_preflight,
    run_review,
)
from claude_review_gate.sanitize import (
    decode_comment_payload,
    render_pr_comment_markdown,
)
from claude_review_gate.verdict import parse_and_validate_verdict

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "approvabot"
MANIFEST_PATH = FIXTURES_DIR / "manifest.json"
OFFLINE_GITHUB_TOKEN = "offline-stub-token"
OFFLINE_ANTHROPIC_KEY = "offline-stub-api-key"

FORBIDDEN_APPROVAL_PHRASES = (
    "approved this pull request",
    "auto-merged",
    "automatically merged",
    "pull request approved",
    "github approval",
    "bypass branch protection",
    "branch protection updated",
)

FORBIDDEN_FIXTURE_PATTERNS = (
    re.compile(r"/" + r"Users/"),
    re.compile(r"sk-ant-[A-Za-z0-9_-]{8,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{16,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
)

# Every scenario in manifest.json MUST map 1:1 to a real unittest method below.
SCENARIO_TEST_METHODS: dict[str, str] = {
    "normal_clean_pass": "test_normal_clean_pass",
    "normal_blocking_finding": "test_normal_blocking_finding",
    "provider_unavailable_none": "test_provider_unavailable_none",
    "provider_unavailable_missing_key": "test_provider_unavailable_missing_key",
    "empty_diff": "test_empty_diff",
    "large_change_oversized": "test_large_change_oversized",
    "stale_head_and_base": "test_stale_head_and_base_and_recovery",
    "revoked_installation": "test_revoked_installation",
    "retry_idempotent": "test_retry_idempotent",
    "missing_output": "test_missing_output",
}


def _forbid_real_network(*args: Any, **kwargs: Any) -> Any:
    raise AssertionError(f"Real network call attempted in offline test: args={args!r}")


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _config_from_dict(raw: dict[str, Any], overrides: dict[str, Any] | None = None) -> GateConfig:
    merged = dict(raw)
    if overrides:
        merged.update(overrides)
    return GateConfig(
        mode=str(merged["mode"]),
        opt_in_mode=str(merged["opt_in_mode"]),
        opt_in_label=str(merged["opt_in_label"]),
        provider=str(merged["provider"]),
        model=str(merged.get("model", "")),
        max_diff_bytes=int(merged.get("max_diff_bytes", 120_000)),
        max_files=int(merged.get("max_files", 40)),
    )


class _OfflineGitHubOpener:
    """In-memory GitHub REST GET stub for GitHubReadOnlyClient (zero network I/O)."""

    def __init__(
        self,
        *,
        pr_before: dict[str, Any],
        compare_payload: dict[str, Any] | None = None,
        pr_after: dict[str, Any] | None = None,
        fail_pr_on_call: int | None = None,
        fail_status: int = 403,
        fail_message: str = "installation suspended",
    ) -> None:
        self.pr_before = copy.deepcopy(pr_before)
        self.compare_payload = copy.deepcopy(compare_payload) if compare_payload is not None else None
        self.pr_after = copy.deepcopy(pr_after if pr_after is not None else pr_before)
        self.fail_pr_on_call = fail_pr_on_call
        self.fail_status = fail_status
        self.fail_message = fail_message
        self.pr_calls = 0
        self.compare_calls = 0
        self.requests: list[tuple[str, str]] = []

    def __call__(self, req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
        method = req.get_method()
        url = req.full_url
        self.requests.append((method, url))
        if method != "GET":
            raise AssertionError(f"Read-only GitHub client must issue GET only, got {method}")
        if "/reviews" in url or "/merge" in url:
            raise AssertionError(f"Forbidden approval/merge endpoint requested: {url}")

        if "/pulls/" in url:
            self.pr_calls += 1
            if self.fail_pr_on_call is not None and self.pr_calls == self.fail_pr_on_call:
                return (
                    self.fail_status,
                    json.dumps({"message": self.fail_message}).encode("utf-8"),
                )
            payload = self.pr_before if self.pr_calls == 1 else self.pr_after
            return 200, json.dumps(payload).encode("utf-8")

        if "/compare/" in url:
            self.compare_calls += 1
            if self.compare_payload is None:
                raise AssertionError(f"Compare endpoint unexpectedly called for {url}")
            return 200, json.dumps(self.compare_payload).encode("utf-8")

        raise AssertionError(f"Unexpected GitHub read-only URL: {url}")


class _RevokedGitHubReadOnlyClient(GitHubReadOnlyClient):
    """Offline client subclass simulating direct GitHubAPIError from a revoked installation."""

    def __init__(self, error_message: str) -> None:
        super().__init__(OFFLINE_GITHUB_TOKEN, opener=_forbid_real_network)
        self._error_message = error_message
        self.calls = 0

    def get_pull_request(self, repository: str, pr_number: int) -> dict[str, Any]:
        self.calls += 1
        raise GitHubAPIError(self._error_message)


class _OfflineAnthropicOpener:
    """In-memory Anthropic Messages API stub for AnthropicProvider (zero network I/O)."""

    def __init__(
        self,
        *,
        model: str,
        raw_text: str,
        stop_reason: str = "end_turn",
    ) -> None:
        self.model = model
        self.raw_text = raw_text
        self.stop_reason = stop_reason
        self.calls = 0
        self.request_payloads: list[dict[str, Any]] = []

    def __call__(self, req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
        self.calls += 1
        if req.get_method() != "POST" or req.full_url != AnthropicProvider.ENDPOINT:
            raise AssertionError(f"Unexpected Anthropic request: {req.get_method()} {req.full_url}")
        sent = json.loads((req.data or b"{}").decode("utf-8"))
        if "tools" in sent or "tool_choice" in sent:
            raise AssertionError("Read-only reviewer must never send tools or tool_choice")
        self.request_payloads.append(sent)
        body = {
            "type": "message",
            "role": "assistant",
            "model": self.model,
            "stop_reason": self.stop_reason,
            "content": [{"type": "text", "text": self.raw_text}],
        }
        return 200, json.dumps(body).encode("utf-8")


class _FailIfCalledProvider:
    """Guard provider ensuring diff-bounds/unavailable paths never invoke an LLM."""

    name = "anthropic"
    capabilities = AnthropicProvider.capabilities

    def review(self, request: ReviewRequest) -> ProviderResponse:
        raise AssertionError("Provider should never be called in this fail-closed scenario")


class _StaticRawTextAnthropicStub:
    """Offline provider stub returning an exact raw_text (including '') to exercise verdict parsing."""

    name = "anthropic"
    capabilities = AnthropicProvider.capabilities

    def __init__(self, raw_text: str) -> None:
        self._raw_text = raw_text
        self.calls = 0

    def review(self, request: ReviewRequest) -> ProviderResponse:
        self.calls += 1
        return ProviderResponse(
            ok=True,
            raw_text=self._raw_text,
            reason_code="OK",
            reason_detail="Offline synthetic raw text response",
            provider_name=self.name,
            model=request.model,
            stop_reason="end_turn",
        )


class _InMemoryCommentStoreOpener:
    """In-memory PR issue-comment store stub for GitHubCommentClient (zero network I/O)."""

    def __init__(
        self,
        *,
        live_pr: dict[str, Any],
        existing_comments: list[dict[str, Any]] | None = None,
        fail_status: int | None = None,
        fail_message: str = "installation suspended",
    ) -> None:
        self.live_pr = copy.deepcopy(live_pr)
        self.comments: list[dict[str, Any]] = copy.deepcopy(existing_comments or [])
        self.fail_status = fail_status
        self.fail_message = fail_message
        self.next_id = 900
        self.requests: list[tuple[str, str, dict[str, Any] | None]] = []

    def __call__(self, req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
        method = req.get_method()
        url = req.full_url
        payload = json.loads(req.data.decode("utf-8")) if req.data else None
        self.requests.append((method, url, payload))

        if "/reviews" in url or "/merge" in url:
            raise AssertionError(f"Comment client must never invoke approval/merge endpoint: {url}")

        if self.fail_status is not None:
            return (
                self.fail_status,
                json.dumps({"message": self.fail_message}).encode("utf-8"),
            )

        if method == "GET" and "/pulls/" in url:
            return 200, json.dumps(self.live_pr).encode("utf-8")

        if method == "GET" and "/issues/" in url and "/comments" in url:
            return 200, json.dumps(self.comments).encode("utf-8")

        if method == "POST" and url.endswith("/comments"):
            assert payload is not None and isinstance(payload.get("body"), str)
            comment_id = self.next_id
            self.next_id += 1
            self.comments.append(
                {
                    "id": comment_id,
                    "body": payload["body"],
                    "user": {"login": "github-actions[bot]", "type": "Bot"},
                    "performed_via_github_app": {"slug": "github-actions"},
                }
            )
            return 201, json.dumps({"id": comment_id}).encode("utf-8")

        if method == "PATCH" and "/issues/comments/" in url:
            assert payload is not None and isinstance(payload.get("body"), str)
            comment_id = int(url.rsplit("/", 1)[-1])
            for existing in self.comments:
                if existing["id"] == comment_id:
                    existing["body"] = payload["body"]
                    return 200, json.dumps({"id": comment_id}).encode("utf-8")
            raise AssertionError(f"Comment id {comment_id} not found for PATCH")

        raise AssertionError(f"Unexpected comment client request: {method} {url}")


class TestApprovaBotReportOnlyFixtures(unittest.TestCase):
    """End-to-end offline report-only verification across all ApprovaBot fixture scenarios."""

    def setUp(self) -> None:
        patch_urlopen = mock.patch("urllib.request.urlopen", side_effect=_forbid_real_network)
        patch_opener = mock.patch(
            "urllib.request.OpenerDirector.open", side_effect=_forbid_real_network
        )
        patch_urlopen.start()
        patch_opener.start()
        self.addCleanup(patch_urlopen.stop)
        self.addCleanup(patch_opener.stop)

    # ------------------------------------------------------------------
    # Shared invariant assertions
    # ------------------------------------------------------------------

    def _assert_no_simulated_approval_language(self, *markdown_blocks: str) -> None:
        for block in markdown_blocks:
            lowered = block.lower()
            for phrase in FORBIDDEN_APPROVAL_PHRASES:
                self.assertNotIn(
                    phrase,
                    lowered,
                    f"Rendered summary must never contain simulated approval phrase {phrase!r}",
                )

    def _assert_report_only_invariants(self, decision: GateDecision) -> None:
        self.assertEqual(decision.enforcement_mode, "report-only")
        self.assertEqual(decision.exit_code, 0)

    def _assert_visibly_unreviewed(
        self,
        *,
        verdict: ReviewVerdict | None,
        decision: GateDecision,
        expected_reason_code: str,
        review_summary: str | None,
        gate_summary: str,
        comment_markdown: str | None,
        expect_reviewed_head_na: bool = True,
        expect_reviewed_base_na: bool = True,
    ) -> None:
        self._assert_report_only_invariants(decision)
        self.assertEqual(decision.verdict, "FAIL")
        self.assertNotEqual(decision.verdict, "PASS")
        self.assertFalse(decision.gate_passed)
        self.assertEqual(decision.reason_code, expected_reason_code)

        if verdict is not None:
            self.assertEqual(verdict.verdict, "FAIL")
            self.assertNotEqual(verdict.verdict, "PASS")
            self.assertFalse(verdict.exact_head_verified)
            self.assertEqual(verdict.reason_code, expected_reason_code)

        if review_summary is not None:
            self.assertIn(f"- **Verdict:** `FAIL` (`{expected_reason_code}`)", review_summary)
            self.assertIn("- **Exact Head Verified:** `false`", review_summary)
            if expect_reviewed_base_na:
                self.assertIn("- **Reviewed Base SHA:** `n/a`", review_summary)
            if expect_reviewed_head_na:
                self.assertIn("- **Reviewed Head SHA:** `n/a`", review_summary)
            self.assertNotIn("- **Verdict:** `PASS`", review_summary)
            self.assertNotIn("(`APPROVED`)", review_summary)

        self.assertIn(f"- **Verdict:** `FAIL` (`{expected_reason_code}`)", gate_summary)
        self.assertIn("- **Enforcement Mode:** `report-only`", gate_summary)
        self.assertIn("- **Gate Passed:** `false`", gate_summary)
        if expect_reviewed_base_na:
            self.assertIn("- **Reviewed Base SHA:** `n/a`", gate_summary)
        if expect_reviewed_head_na:
            self.assertIn("- **Reviewed Head SHA:** `n/a`", gate_summary)
        self.assertNotIn("- **Verdict:** `PASS`", gate_summary)
        self.assertNotIn("(`APPROVED`)", gate_summary)

        blocks = [gate_summary]
        if review_summary is not None:
            blocks.append(review_summary)

        if comment_markdown is not None:
            self.assertIn(f"- **Verdict:** `FAIL` (`{expected_reason_code}`)", comment_markdown)
            self.assertIn("- **Enforcement Mode:** `report-only`", comment_markdown)
            self.assertIn("- **Gate Passed:** `false`", comment_markdown)
            if expect_reviewed_base_na:
                self.assertIn("- **Reviewed Base SHA:** `n/a`", comment_markdown)
            if expect_reviewed_head_na:
                self.assertIn("- **Reviewed Head SHA:** `n/a`", comment_markdown)
            self.assertIn("This gate never approves or merges pull requests", comment_markdown)
            self.assertNotIn("- **Verdict:** `PASS`", comment_markdown)
            self.assertNotIn("(`APPROVED`)", comment_markdown)
            blocks.append(comment_markdown)

        self._assert_no_simulated_approval_language(*blocks)

    def _run_full_pipeline(
        self,
        *,
        event_name: str,
        repository: str,
        event_payload: dict[str, Any],
        config: GateConfig,
        github_client: GitHubReadOnlyClient,
        provider: Any = None,
        anthropic_api_key: str = "",
    ) -> dict[str, Any]:
        preflight, _ = run_preflight(
            event_name=event_name,
            repository=repository,
            event_payload=event_payload,
            config=config,
        )
        preflight_summary = format_preflight_summary(preflight)

        verdict = run_review(
            event_name=event_name,
            repository=repository,
            event_payload=event_payload,
            config=config,
            github_client=github_client,
            provider=provider,
            anthropic_api_key=anthropic_api_key,
        )
        review_summary = format_review_summary(verdict)
        reviewed_base_sha = verdict.base_sha if verdict.exact_head_verified else ""

        review_comment_b64 = build_review_comment_payload_b64(
            verdict,
            expected_head_sha=preflight.head_sha,
            expected_base_sha=preflight.base_sha,
            enforcement_mode=config.mode,
        )

        decision = evaluate_gate(
            mode=config.mode,
            preflight_result="success",
            preflight_eligible=preflight.eligible,
            preflight_reason_code=preflight.reason_code,
            expected_head_sha=preflight.head_sha,
            expected_base_sha=preflight.base_sha,
            review_result="success",
            review_verdict=verdict.verdict,
            review_reason_code=verdict.reason_code,
            reviewed_head_sha=verdict.reviewed_head_sha,
            reviewed_base_sha=reviewed_base_sha,
            exact_head_verified=verdict.exact_head_verified,
            blocking_count=verdict.blocking_count,
            configured_provider=config.provider,
            configured_model=config.model,
            review_provider=verdict.provider,
            review_model=verdict.model,
        )
        gate_summary = format_gate_summary(decision)

        final_comment_b64 = finalize_gate_comment_payload_b64(
            decision=decision,
            preflight_eligible=preflight.eligible,
            repository=repository,
            pr_number=preflight.pr_number,
            review_comment_payload_b64=review_comment_b64,
        )

        decoded_payload = None
        comment_markdown = None
        if final_comment_b64:
            decoded_payload = decode_comment_payload(final_comment_b64, require_final=True)
            comment_markdown = render_pr_comment_markdown(decoded_payload)

        return {
            "preflight": preflight,
            "preflight_summary": preflight_summary,
            "verdict": verdict,
            "review_summary": review_summary,
            "review_comment_b64": review_comment_b64,
            "decision": decision,
            "gate_summary": gate_summary,
            "final_comment_b64": final_comment_b64,
            "decoded_payload": decoded_payload,
            "comment_markdown": comment_markdown,
        }

    # ------------------------------------------------------------------
    # 1. Manifest completeness, safety & network guard checks
    # ------------------------------------------------------------------

    def test_manifest_covers_every_fixture_and_scenario_mapping(self) -> None:
        """Fail if any fixture file in tests/fixtures/approvabot/ is unreferenced or violates invariants."""
        self.assertTrue(MANIFEST_PATH.is_file(), f"Missing manifest at {MANIFEST_PATH}")
        manifest = _load_json(MANIFEST_PATH)

        self.assertEqual(manifest["schema_version"], "1.0")
        self.assertEqual(manifest["repository"], "example-org/sample-service")
        invariants = manifest["invariants"]
        self.assertEqual(invariants["enforcement_mode"], "report-only")
        self.assertEqual(invariants["exit_code"], 0)
        self.assertIs(invariants["simulates_github_approval"], False)
        self.assertIs(invariants["modifies_branch_protection"], False)
        self.assertIs(invariants["offline_only"], True)

        disk_files = sorted(
            p.name for p in FIXTURES_DIR.glob("*.json") if p.name != "manifest.json"
        )
        manifest_scenarios = manifest["scenarios"]
        manifest_files = sorted(entry["file"] for entry in manifest_scenarios)
        self.assertEqual(
            manifest_files,
            disk_files,
            "Every fixture file in tests/fixtures/approvabot/ must be enumerated 1:1 in manifest.json",
        )
        self.assertEqual(
            len(manifest_files),
            len(set(manifest_files)),
            "Duplicate fixture file entries found in manifest.json",
        )

        # Every manifest scenario_id must map 1:1 to a discovered unittest method on this class.
        manifest_ids = [entry["scenario_id"] for entry in manifest_scenarios]
        self.assertEqual(len(manifest_ids), len(set(manifest_ids)))
        self.assertEqual(set(SCENARIO_TEST_METHODS.keys()), set(manifest_ids))

        discovered_tests = set(
            unittest.TestLoader().getTestCaseNames(TestApprovaBotReportOnlyFixtures)
        )
        for entry in manifest_scenarios:
            scenario_id = entry["scenario_id"]
            method_name = SCENARIO_TEST_METHODS[scenario_id]
            self.assertIn(
                method_name,
                discovered_tests,
                f"Manifest scenario {scenario_id!r} references missing test method {method_name!r}",
            )
            method_source = inspect.getsource(getattr(self, method_name))
            self.assertIn(
                entry["file"],
                method_source,
                f"Test method {method_name!r} does not load fixture file {entry['file']!r}",
            )

        # Load and validate every fixture JSON file on disk against safety & report-only invariants.
        for entry in manifest_scenarios:
            fixture_path = FIXTURES_DIR / entry["file"]
            raw_text = fixture_path.read_text(encoding="utf-8")
            for pattern in FORBIDDEN_FIXTURE_PATTERNS:
                self.assertIsNone(
                    pattern.search(raw_text),
                    f"Fixture {entry['file']} matched forbidden pattern {pattern.pattern!r}",
                )

            data = json.loads(raw_text)
            self.assertEqual(data["scenario_id"], entry["scenario_id"])
            self.assertEqual(data["enforcement_mode"], "report-only")
            self.assertIs(data["simulates_github_approval"], False)
            self.assertEqual(data["repository"], "example-org/sample-service")
            self.assertEqual(entry["enforcement_mode"], "report-only")
            self.assertEqual(entry["exit_code"], 0)
            self.assertIs(entry["simulates_github_approval"], False)

        # Verify the fail-fast network guard is actively enforced.
        with self.assertRaises(AssertionError):
            urllib.request.urlopen("https://api.github.com/rate_limit")

    # ------------------------------------------------------------------
    # 2. normal_clean_pass.json
    # ------------------------------------------------------------------

    def test_normal_clean_pass(self) -> None:
        fixture = _load_json(FIXTURES_DIR / "normal_clean_pass.json")
        cfg = _config_from_dict(fixture["config"])
        event_payload = fixture["event_payload"]
        pr_obj = event_payload["pull_request"]
        head_sha = pr_obj["head"]["sha"]
        base_sha = pr_obj["base"]["sha"]

        gh_opener = _OfflineGitHubOpener(
            pr_before=pr_obj,
            compare_payload=fixture["compare_diff"],
        )
        gh_client = GitHubReadOnlyClient(OFFLINE_GITHUB_TOKEN, opener=gh_opener)
        raw_verdict_text = json.dumps(fixture["provider_verdict_json"])
        anthropic_opener = _OfflineAnthropicOpener(model=cfg.model, raw_text=raw_verdict_text)
        provider = AnthropicProvider(api_key=OFFLINE_ANTHROPIC_KEY, opener=anthropic_opener)

        # Exercise parse_and_validate_verdict directly against the real compare DiffBundle.
        diff_bundle, diff_code, _ = gh_client.get_compare_diff(
            fixture["repository"],
            base_sha,
            head_sha,
            max_files=cfg.max_files,
            max_diff_bytes=cfg.max_diff_bytes,
            expected_changed_files=pr_obj["changed_files"],
            expected_additions=pr_obj["additions"],
            expected_deletions=pr_obj["deletions"],
        )
        self.assertEqual(diff_code, "OK")
        self.assertIsNotNone(diff_bundle)
        direct_verdict = parse_and_validate_verdict(
            raw_verdict_text,
            expected_head_sha=head_sha,
            expected_base_sha=base_sha,
            repository=fixture["repository"],
            pr_number=pr_obj["number"],
            provider=cfg.provider,
            model=cfg.model,
            diff_bundle=diff_bundle,
        )
        self.assertEqual(direct_verdict.verdict, "PASS")
        self.assertEqual(direct_verdict.reason_code, "APPROVED")
        self.assertTrue(direct_verdict.exact_head_verified)

        # Reset opener counters and run the full end-to-end report-only pipeline.
        gh_opener = _OfflineGitHubOpener(
            pr_before=pr_obj,
            compare_payload=fixture["compare_diff"],
        )
        gh_client = GitHubReadOnlyClient(OFFLINE_GITHUB_TOKEN, opener=gh_opener)
        res = self._run_full_pipeline(
            event_name=fixture["event_name"],
            repository=fixture["repository"],
            event_payload=event_payload,
            config=cfg,
            github_client=gh_client,
            provider=provider,
        )

        expected = fixture["expected"]
        self.assertTrue(res["preflight"].eligible)
        self.assertEqual(res["preflight"].reason_code, expected["preflight_reason_code"])
        self.assertEqual(res["verdict"].verdict, expected["verdict"])
        self.assertEqual(res["verdict"].reason_code, expected["reason_code"])
        self.assertIs(res["verdict"].exact_head_verified, expected["exact_head_verified"])
        self.assertEqual(res["verdict"].reviewed_head_sha, head_sha)
        self.assertEqual(res["verdict"].base_sha, base_sha)
        self.assertEqual(res["verdict"].blocking_count, expected["blocking_count"])
        self.assertEqual(len(res["verdict"].findings), expected["findings_count"])

        decision = res["decision"]
        self._assert_report_only_invariants(decision)
        self.assertEqual(decision.verdict, "PASS")
        self.assertEqual(decision.reason_code, "APPROVED")
        self.assertTrue(decision.gate_passed)
        self.assertEqual(decision.reviewed_head_sha, head_sha)
        self.assertEqual(decision.reviewed_base_sha, base_sha)

        # Review payload must not claim gate_passed=True before finalization.
        rev_decoded = decode_comment_payload(res["review_comment_b64"], require_final=False)
        self.assertFalse(rev_decoded.gate_passed)
        self.assertTrue(res["decoded_payload"].gate_passed)
        self.assertEqual(res["decoded_payload"].enforcement_mode, "report-only")

        # Summaries explicitly state report-only & non-approval and never simulate approval.
        self.assertIn("- **Exact Head Verified:** `true`", res["review_summary"])
        self.assertIn("- **Enforcement Mode:** `report-only`", res["gate_summary"])
        self.assertIn("- **Enforcement Mode:** `report-only`", res["comment_markdown"])
        self.assertIn(
            "This gate never approves or merges pull requests",
            res["comment_markdown"],
        )
        self._assert_no_simulated_approval_language(
            res["preflight_summary"],
            res["review_summary"],
            res["gate_summary"],
            res["comment_markdown"],
        )

        # Optional offline comment publisher creates an issue comment and cannot call PR approve.
        comment_opener = _InMemoryCommentStoreOpener(live_pr=pr_obj)
        comment_client = GitHubCommentClient(OFFLINE_GITHUB_TOKEN, opener=comment_opener)
        publish_res = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=res["final_comment_b64"],
            event_name=fixture["event_name"],
            repository=fixture["repository"],
            event_payload=event_payload,
            trust_config=cfg,
            comment_client=comment_client,
        )
        self.assertEqual(publish_res.action, "created")
        self.assertEqual(publish_res.reason_code, "COMMENT_CREATED")
        self.assertEqual(len(comment_opener.comments), 1)
        with self.assertRaises(GitHubCommentError):
            GitHubCommentClient._assert_allowed_endpoint(
                "POST", f"/repos/{fixture['repository']}/pulls/{pr_obj['number']}/reviews"
            )

    # ------------------------------------------------------------------
    # 3. normal_blocking_finding.json
    # ------------------------------------------------------------------

    def test_normal_blocking_finding(self) -> None:
        fixture = _load_json(FIXTURES_DIR / "normal_blocking_finding.json")
        cfg = _config_from_dict(fixture["config"])
        event_payload = fixture["event_payload"]
        pr_obj = event_payload["pull_request"]

        gh_opener = _OfflineGitHubOpener(
            pr_before=pr_obj,
            compare_payload=fixture["compare_diff"],
        )
        gh_client = GitHubReadOnlyClient(OFFLINE_GITHUB_TOKEN, opener=gh_opener)
        anthropic_opener = _OfflineAnthropicOpener(
            model=cfg.model,
            raw_text=json.dumps(fixture["provider_verdict_json"]),
        )
        provider = AnthropicProvider(api_key=OFFLINE_ANTHROPIC_KEY, opener=anthropic_opener)

        res = self._run_full_pipeline(
            event_name=fixture["event_name"],
            repository=fixture["repository"],
            event_payload=event_payload,
            config=cfg,
            github_client=gh_client,
            provider=provider,
        )

        expected = fixture["expected"]
        verdict = res["verdict"]
        decision = res["decision"]

        self.assertEqual(verdict.verdict, expected["verdict"])
        self.assertEqual(verdict.reason_code, expected["reason_code"])
        self.assertIs(verdict.exact_head_verified, expected["exact_head_verified"])
        self.assertEqual(verdict.blocking_count, expected["blocking_count"])
        self.assertEqual(len(verdict.findings), expected["findings_count"])
        self.assertEqual(verdict.rejected_findings_count, 0)
        self.assertEqual([f.severity for f in verdict.findings], ["high", "medium"])

        self._assert_report_only_invariants(decision)
        self.assertEqual(decision.verdict, "FAIL")
        self.assertEqual(decision.reason_code, "BLOCKING_FINDINGS")
        self.assertFalse(decision.gate_passed)

        # Exact changed-line locations and verbatim evidence rendered in summary & comment payload.
        decoded = res["decoded_payload"]
        self.assertIsNotNone(decoded)
        self.assertEqual(decoded.blocking_count, 1)
        self.assertEqual(decoded.total_findings, 2)
        self.assertEqual(len(decoded.findings), 2)

        for rendered in (res["review_summary"], res["comment_markdown"]):
            self.assertIn("`src/service/query.py:19` (RIGHT)", rendered)
            self.assertIn("`src/service/query.py:21` (RIGHT)", rendered)
            self.assertIn("SELECT * FROM {table_name} WHERE id = '{item_id}'", rendered)
            self.assertIn("item_id = item_id[:128]", rendered)
            self.assertIn("`high`", rendered)
            self.assertIn("`medium`", rendered)

        self.assertIn("- **Enforcement Mode:** `report-only`", res["gate_summary"])
        self.assertIn("- **Gate Passed:** `false`", res["gate_summary"])
        self._assert_no_simulated_approval_language(
            res["preflight_summary"],
            res["review_summary"],
            res["gate_summary"],
            res["comment_markdown"],
        )

    # ------------------------------------------------------------------
    # 4a. provider_unavailable_none.json
    # ------------------------------------------------------------------

    def test_provider_unavailable_none(self) -> None:
        fixture = _load_json(FIXTURES_DIR / "provider_unavailable_none.json")
        cfg = _config_from_dict(fixture["config"])
        event_payload = fixture["event_payload"]
        pr_obj = event_payload["pull_request"]

        gh_opener = _OfflineGitHubOpener(
            pr_before=pr_obj,
            compare_payload=fixture["compare_diff"],
        )
        gh_client = GitHubReadOnlyClient(OFFLINE_GITHUB_TOKEN, opener=gh_opener)

        res = self._run_full_pipeline(
            event_name=fixture["event_name"],
            repository=fixture["repository"],
            event_payload=event_payload,
            config=cfg,
            github_client=gh_client,
        )

        expected = fixture["expected"]
        # Disabled provider short-circuits before fetching compare diff (1 PR GET only).
        self.assertEqual(len(gh_opener.requests), expected["expected_github_requests"])
        self.assertEqual(gh_opener.compare_calls, 0)

        self._assert_visibly_unreviewed(
            verdict=res["verdict"],
            decision=res["decision"],
            expected_reason_code="PROVIDER_DISABLED",
            review_summary=res["review_summary"],
            gate_summary=res["gate_summary"],
            comment_markdown=res["comment_markdown"],
        )
        self.assertIn("no external review provider invoked", res["review_summary"].lower())
        self.assertIn("disabled", res["gate_summary"].lower())
        self.assertIn("no external review provider invoked", res["comment_markdown"].lower())

    # ------------------------------------------------------------------
    # 4b. provider_unavailable_missing_key.json
    # ------------------------------------------------------------------

    def test_provider_unavailable_missing_key(self) -> None:
        fixture = _load_json(FIXTURES_DIR / "provider_unavailable_missing_key.json")
        cfg = _config_from_dict(fixture["config"])
        event_payload = fixture["event_payload"]
        pr_obj = event_payload["pull_request"]

        for case in fixture["api_key_cases"]:
            with self.subTest(case=case["case_id"]):
                gh_opener = _OfflineGitHubOpener(
                    pr_before=pr_obj,
                    compare_payload=fixture["compare_diff"],
                )
                gh_client = GitHubReadOnlyClient(OFFLINE_GITHUB_TOKEN, opener=gh_opener)

                # Let run_review instantiate the real AnthropicProvider with empty/missing key
                # under the fail-fast network guard: zero network calls are attempted.
                res = self._run_full_pipeline(
                    event_name=fixture["event_name"],
                    repository=fixture["repository"],
                    event_payload=event_payload,
                    config=cfg,
                    github_client=gh_client,
                    provider=None,
                    anthropic_api_key=case["anthropic_api_key"],
                )

                self._assert_visibly_unreviewed(
                    verdict=res["verdict"],
                    decision=res["decision"],
                    expected_reason_code=case["expected_reason_code"],
                    review_summary=res["review_summary"],
                    gate_summary=res["gate_summary"],
                    comment_markdown=res["comment_markdown"],
                )
                self.assertIn(case["expected_detail_substring"], res["review_summary"])
                self.assertIn(case["expected_detail_substring"], res["comment_markdown"])

    # ------------------------------------------------------------------
    # 5a. empty_diff.json
    # ------------------------------------------------------------------

    def test_empty_diff(self) -> None:
        fixture = _load_json(FIXTURES_DIR / "empty_diff.json")
        cfg = _config_from_dict(fixture["config"])

        # Case 1: base_sha == head_sha -> rejected at preflight + review + gate with EMPTY_DIFF.
        same_case = fixture["same_sha_case"]
        same_event = same_case["event_payload"]
        gh_opener = _OfflineGitHubOpener(pr_before=same_event["pull_request"])
        gh_client = GitHubReadOnlyClient(OFFLINE_GITHUB_TOKEN, opener=gh_opener)

        res_same = self._run_full_pipeline(
            event_name=fixture["event_name"],
            repository=fixture["repository"],
            event_payload=same_event,
            config=cfg,
            github_client=gh_client,
            provider=_FailIfCalledProvider(),
        )
        self.assertFalse(res_same["preflight"].eligible)
        self.assertEqual(res_same["preflight"].reason_code, "EMPTY_DIFF")
        self.assertEqual(len(gh_opener.requests), 0)
        self.assertEqual(res_same["final_comment_b64"], "")
        empty_pub_opener = _InMemoryCommentStoreOpener(live_pr=same_event["pull_request"])
        empty_pub = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=res_same["final_comment_b64"],
            event_name=fixture["event_name"],
            repository=fixture["repository"],
            event_payload=same_event,
            trust_config=cfg,
            comment_client=GitHubCommentClient(OFFLINE_GITHUB_TOKEN, opener=empty_pub_opener),
        )
        self.assertEqual(empty_pub.action, "skipped")
        self.assertEqual(empty_pub.reason_code, "COMMENT_PAYLOAD_EMPTY")
        self.assertEqual(len(empty_pub_opener.requests), 0)
        self._assert_visibly_unreviewed(
            verdict=res_same["verdict"],
            decision=res_same["decision"],
            expected_reason_code="EMPTY_DIFF",
            review_summary=res_same["review_summary"],
            gate_summary=res_same["gate_summary"],
            comment_markdown=None,
        )

        # Defense-in-depth: evaluate_gate itself also fails closed on equal SHAs even if eligible=True.
        same_sha = same_event["pull_request"]["head"]["sha"]
        direct_gate = evaluate_gate(
            mode="report-only",
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=same_sha,
            expected_base_sha=same_sha,
            review_result="success",
            review_verdict="PASS",
            review_reason_code="APPROVED",
            reviewed_head_sha=same_sha,
            reviewed_base_sha=same_sha,
            exact_head_verified=True,
            blocking_count=0,
            configured_provider=cfg.provider,
            configured_model=cfg.model,
            review_provider=cfg.provider,
            review_model=cfg.model,
        )
        direct_gate_summary = format_gate_summary(direct_gate)
        self.assertIn("Expected base SHA equals expected head SHA", direct_gate_summary)
        self._assert_visibly_unreviewed(
            verdict=None,
            decision=direct_gate,
            expected_reason_code="EMPTY_DIFF",
            review_summary=None,
            gate_summary=direct_gate_summary,
            comment_markdown=None,
            expect_reviewed_head_na=False,
            expect_reviewed_base_na=False,
        )

        # Case 2: distinct SHAs with zero changed files in compare response -> EMPTY_DIFF.
        zero_case = fixture["zero_files_compare_case"]
        zero_event = zero_case["event_payload"]
        gh_opener_zero = _OfflineGitHubOpener(
            pr_before=zero_event["pull_request"],
            compare_payload=zero_case["compare_diff"],
        )
        gh_client_zero = GitHubReadOnlyClient(OFFLINE_GITHUB_TOKEN, opener=gh_opener_zero)
        res_zero = self._run_full_pipeline(
            event_name=fixture["event_name"],
            repository=fixture["repository"],
            event_payload=zero_event,
            config=cfg,
            github_client=gh_client_zero,
            provider=_FailIfCalledProvider(),
        )
        self.assertTrue(res_zero["preflight"].eligible)
        self.assertIsNotNone(res_zero["comment_markdown"])
        self._assert_visibly_unreviewed(
            verdict=res_zero["verdict"],
            decision=res_zero["decision"],
            expected_reason_code="EMPTY_DIFF",
            review_summary=res_zero["review_summary"],
            gate_summary=res_zero["gate_summary"],
            comment_markdown=res_zero["comment_markdown"],
        )

    # ------------------------------------------------------------------
    # 5b. large_change_oversized.json
    # ------------------------------------------------------------------

    def test_large_change_oversized(self) -> None:
        fixture = _load_json(FIXTURES_DIR / "large_change_oversized.json")
        observed_reason_codes: set[str] = set()

        for case in fixture["cases"]:
            with self.subTest(case=case["case_id"]):
                cfg = _config_from_dict(
                    fixture["base_config"], overrides=case.get("config_overrides")
                )
                event_payload = case["event_payload"]
                gh_opener = _OfflineGitHubOpener(
                    pr_before=event_payload["pull_request"],
                    compare_payload=case["compare_diff"],
                )
                gh_client = GitHubReadOnlyClient(OFFLINE_GITHUB_TOKEN, opener=gh_opener)

                res = self._run_full_pipeline(
                    event_name=fixture["event_name"],
                    repository=fixture["repository"],
                    event_payload=event_payload,
                    config=cfg,
                    github_client=gh_client,
                    provider=_FailIfCalledProvider(),
                )
                expected_code = case["expected"]["reason_code"]
                observed_reason_codes.add(expected_code)
                self._assert_visibly_unreviewed(
                    verdict=res["verdict"],
                    decision=res["decision"],
                    expected_reason_code=expected_code,
                    review_summary=res["review_summary"],
                    gate_summary=res["gate_summary"],
                    comment_markdown=res["comment_markdown"],
                )

        self.assertEqual(
            observed_reason_codes,
            {"TOO_MANY_FILES", "DIFF_TOO_LARGE", "DIFF_TRUNCATED"},
        )

    # ------------------------------------------------------------------
    # 6. stale_head_and_base.json
    # ------------------------------------------------------------------

    def test_stale_head_and_base_and_recovery(self) -> None:
        fixture = _load_json(FIXTURES_DIR / "stale_head_and_base.json")
        initial_event = fixture["initial_event_payload"]
        initial_pr = initial_event["pull_request"]
        anthropic_cfg = _config_from_dict(fixture["anthropic_config"])
        disabled_cfg = _config_from_dict(fixture["disabled_config"])

        observed_drift_codes: set[str] = set()

        for case in fixture["drift_cases"]:
            with self.subTest(case=case["case_id"]):
                cfg = disabled_cfg if case["provider"] == "none" else anthropic_cfg
                live_before = copy.deepcopy(initial_pr)
                live_before["head"]["sha"] = case["live_before_head"]
                live_before["base"]["sha"] = case["live_before_base"]

                live_after = copy.deepcopy(initial_pr)
                live_after["head"]["sha"] = case["live_after_head"]
                live_after["base"]["sha"] = case["live_after_base"]

                gh_opener = _OfflineGitHubOpener(
                    pr_before=live_before,
                    compare_payload=fixture["initial_compare_diff"],
                    pr_after=live_after,
                )
                gh_client = GitHubReadOnlyClient(OFFLINE_GITHUB_TOKEN, opener=gh_opener)

                provider = None
                if cfg.provider == "anthropic":
                    anthropic_opener = _OfflineAnthropicOpener(
                        model=cfg.model,
                        raw_text=json.dumps(fixture["initial_provider_verdict_json"]),
                    )
                    provider = AnthropicProvider(
                        api_key=OFFLINE_ANTHROPIC_KEY, opener=anthropic_opener
                    )

                res = self._run_full_pipeline(
                    event_name=fixture["event_name"],
                    repository=fixture["repository"],
                    event_payload=initial_event,
                    config=cfg,
                    github_client=gh_client,
                    provider=provider,
                )

                expected_code = case["expected_reason_code"]
                observed_drift_codes.add(expected_code)
                self._assert_visibly_unreviewed(
                    verdict=res["verdict"],
                    decision=res["decision"],
                    expected_reason_code=expected_code,
                    review_summary=res["review_summary"],
                    gate_summary=res["gate_summary"],
                    comment_markdown=res["comment_markdown"],
                    expect_reviewed_head_na=case["expect_reviewed_head_empty"],
                )
                self.assertIn("stale target, failing closed", res["gate_summary"])
                self.assertEqual(res["decoded_payload"].reason_code, expected_code)

                # Publishing against the drifted live PR must skip writes with STALE_*_SKIPPED.
                comment_opener = _InMemoryCommentStoreOpener(live_pr=live_after)
                comment_client = GitHubCommentClient(OFFLINE_GITHUB_TOKEN, opener=comment_opener)
                pub_res = publish_deduped_comment(
                    publish_enabled=True,
                    comment_payload_b64=res["final_comment_b64"],
                    event_name=fixture["event_name"],
                    repository=fixture["repository"],
                    event_payload=initial_event,
                    trust_config=cfg,
                    comment_client=comment_client,
                )
                self.assertEqual(pub_res.action, "skipped")
                self.assertEqual(pub_res.reason_code, case["expected_publish_skip_reason"])
                self.assertEqual(len(comment_opener.comments), 0)

        self.assertEqual(
            observed_drift_codes,
            {
                "HEAD_SHA_MISMATCH_PRE",
                "BASE_SHA_MISMATCH_PRE",
                "HEAD_SHA_MISMATCH_POST",
                "BASE_SHA_MISMATCH_POST",
            },
        )

        # Recovery: re-running with a fresh event matching the new live head & base passes cleanly.
        recovery = fixture["recovery_case"]
        rec_event = recovery["event_payload"]
        rec_pr = rec_event["pull_request"]
        gh_opener_rec = _OfflineGitHubOpener(
            pr_before=rec_pr,
            compare_payload=recovery["compare_diff"],
        )
        gh_client_rec = GitHubReadOnlyClient(OFFLINE_GITHUB_TOKEN, opener=gh_opener_rec)
        anthropic_opener_rec = _OfflineAnthropicOpener(
            model=anthropic_cfg.model,
            raw_text=json.dumps(recovery["provider_verdict_json"]),
        )
        provider_rec = AnthropicProvider(
            api_key=OFFLINE_ANTHROPIC_KEY, opener=anthropic_opener_rec
        )

        rec_res = self._run_full_pipeline(
            event_name=fixture["event_name"],
            repository=fixture["repository"],
            event_payload=rec_event,
            config=anthropic_cfg,
            github_client=gh_client_rec,
            provider=provider_rec,
        )
        self._assert_report_only_invariants(rec_res["decision"])
        self.assertEqual(rec_res["verdict"].verdict, "PASS")
        self.assertEqual(rec_res["verdict"].reason_code, "APPROVED")
        self.assertTrue(rec_res["verdict"].exact_head_verified)
        self.assertEqual(rec_res["verdict"].reviewed_head_sha, rec_pr["head"]["sha"])
        self.assertEqual(rec_res["verdict"].base_sha, rec_pr["base"]["sha"])
        self.assertEqual(rec_res["decision"].verdict, "PASS")
        self.assertTrue(rec_res["decision"].gate_passed)
        self.assertEqual(rec_res["decision"].reviewed_head_sha, rec_pr["head"]["sha"])
        self.assertEqual(rec_res["decision"].reviewed_base_sha, rec_pr["base"]["sha"])
        self._assert_no_simulated_approval_language(
            rec_res["review_summary"],
            rec_res["gate_summary"],
            rec_res["comment_markdown"],
        )

        rec_comment_opener = _InMemoryCommentStoreOpener(live_pr=rec_pr)
        rec_pub = publish_deduped_comment(
            publish_enabled=True,
            comment_payload_b64=rec_res["final_comment_b64"],
            event_name=fixture["event_name"],
            repository=fixture["repository"],
            event_payload=rec_event,
            trust_config=anthropic_cfg,
            comment_client=GitHubCommentClient(OFFLINE_GITHUB_TOKEN, opener=rec_comment_opener),
        )
        self.assertEqual(rec_pub.action, "created")
        self.assertEqual(rec_pub.reason_code, "COMMENT_CREATED")
        self.assertEqual(len(rec_comment_opener.comments), 1)

    # ------------------------------------------------------------------
    # 7. revoked_installation.json
    # ------------------------------------------------------------------

    def test_revoked_installation(self) -> None:
        fixture = _load_json(FIXTURES_DIR / "revoked_installation.json")
        cfg = _config_from_dict(fixture["config"])
        event_payload = fixture["event_payload"]
        pr_obj = event_payload["pull_request"]

        for case in fixture["revocation_cases"]:
            with self.subTest(case=case["case_id"]):
                if case["mode"] == "direct_error":
                    gh_client: GitHubReadOnlyClient = _RevokedGitHubReadOnlyClient(
                        case["error_message"]
                    )
                    provider: Any = _FailIfCalledProvider()
                    expect_reviewed_head_na = True
                elif case["stage"] == "pre_review":
                    gh_opener = _OfflineGitHubOpener(
                        pr_before=pr_obj,
                        compare_payload=fixture["compare_diff"],
                        fail_pr_on_call=1,
                        fail_status=case["http_status"],
                        fail_message=case["http_message"],
                    )
                    gh_client = GitHubReadOnlyClient(OFFLINE_GITHUB_TOKEN, opener=gh_opener)
                    provider = _FailIfCalledProvider()
                    expect_reviewed_head_na = True
                else:
                    gh_opener = _OfflineGitHubOpener(
                        pr_before=pr_obj,
                        compare_payload=fixture["compare_diff"],
                        fail_pr_on_call=2,
                        fail_status=case["http_status"],
                        fail_message=case["http_message"],
                    )
                    gh_client = GitHubReadOnlyClient(OFFLINE_GITHUB_TOKEN, opener=gh_opener)
                    anthropic_opener = _OfflineAnthropicOpener(
                        model=cfg.model,
                        raw_text=json.dumps(fixture["provider_verdict_json"]),
                    )
                    provider = AnthropicProvider(
                        api_key=OFFLINE_ANTHROPIC_KEY, opener=anthropic_opener
                    )
                    expect_reviewed_head_na = False

                res = self._run_full_pipeline(
                    event_name=fixture["event_name"],
                    repository=fixture["repository"],
                    event_payload=event_payload,
                    config=cfg,
                    github_client=gh_client,
                    provider=provider,
                )

                self._assert_visibly_unreviewed(
                    verdict=res["verdict"],
                    decision=res["decision"],
                    expected_reason_code="GITHUB_API_ERROR",
                    review_summary=res["review_summary"],
                    gate_summary=res["gate_summary"],
                    comment_markdown=res["comment_markdown"],
                    expect_reviewed_head_na=expect_reviewed_head_na,
                )
                if case["mode"] == "direct_error":
                    self.assertIn(case["error_message"], res["review_summary"])
                    self.assertIn(case["error_message"], res["comment_markdown"])
                else:
                    self.assertIn(f"HTTP {case['http_status']}", res["review_summary"])

                # Comment publishing under a revoked installation also fails safe without throwing.
                revoked_comment_opener = _InMemoryCommentStoreOpener(
                    live_pr=pr_obj,
                    fail_status=403,
                    fail_message="installation suspended or revoked",
                )
                pub_res = publish_deduped_comment(
                    publish_enabled=True,
                    comment_payload_b64=res["final_comment_b64"],
                    event_name=fixture["event_name"],
                    repository=fixture["repository"],
                    event_payload=event_payload,
                    trust_config=cfg,
                    comment_client=GitHubCommentClient(
                        OFFLINE_GITHUB_TOKEN, opener=revoked_comment_opener
                    ),
                )
                self.assertEqual(pub_res.action, "skipped")
                self.assertEqual(pub_res.reason_code, "GITHUB_API_ERROR")
                self.assertEqual(len(revoked_comment_opener.comments), 0)

        # Reinstating installation access allows subsequent report-only review to pass cleanly.
        restored_gh = GitHubReadOnlyClient(
            OFFLINE_GITHUB_TOKEN,
            opener=_OfflineGitHubOpener(
                pr_before=pr_obj, compare_payload=fixture["compare_diff"]
            ),
        )
        restored_provider = AnthropicProvider(
            api_key=OFFLINE_ANTHROPIC_KEY,
            opener=_OfflineAnthropicOpener(
                model=cfg.model, raw_text=json.dumps(fixture["provider_verdict_json"])
            ),
        )
        restored_res = self._run_full_pipeline(
            event_name=fixture["event_name"],
            repository=fixture["repository"],
            event_payload=event_payload,
            config=cfg,
            github_client=restored_gh,
            provider=restored_provider,
        )
        self._assert_report_only_invariants(restored_res["decision"])
        self.assertEqual(restored_res["verdict"].verdict, "PASS")
        self.assertTrue(restored_res["verdict"].exact_head_verified)
        self.assertTrue(restored_res["decision"].gate_passed)

    # ------------------------------------------------------------------
    # 8. retry_idempotent.json
    # ------------------------------------------------------------------

    def test_retry_idempotent(self) -> None:
        fixture = _load_json(FIXTURES_DIR / "retry_idempotent.json")
        cfg = _config_from_dict(fixture["config"])
        event_payload = fixture["event_payload"]
        pr_obj = event_payload["pull_request"]
        expected = fixture["expected"]

        for label, verdict_json, expect_passed in (
            ("pass_retry", fixture["provider_verdict_json"], True),
            ("fail_retry", fixture["provider_verdict_fail_json"], False),
        ):
            with self.subTest(case=label):
                comment_opener = _InMemoryCommentStoreOpener(live_pr=pr_obj)
                comment_client = GitHubCommentClient(OFFLINE_GITHUB_TOKEN, opener=comment_opener)
                raw_verdict_text = json.dumps(verdict_json)

                runs: list[dict[str, Any]] = []
                pub_results = []
                for _ in range(2):
                    gh_opener = _OfflineGitHubOpener(
                        pr_before=pr_obj,
                        compare_payload=fixture["compare_diff"],
                    )
                    gh_client = GitHubReadOnlyClient(OFFLINE_GITHUB_TOKEN, opener=gh_opener)
                    anthropic_opener = _OfflineAnthropicOpener(
                        model=cfg.model, raw_text=raw_verdict_text
                    )
                    provider = AnthropicProvider(
                        api_key=OFFLINE_ANTHROPIC_KEY, opener=anthropic_opener
                    )

                    run_res = self._run_full_pipeline(
                        event_name=fixture["event_name"],
                        repository=fixture["repository"],
                        event_payload=event_payload,
                        config=cfg,
                        github_client=gh_client,
                        provider=provider,
                    )
                    self._assert_report_only_invariants(run_res["decision"])
                    self.assertIs(run_res["decision"].gate_passed, expect_passed)
                    self._assert_no_simulated_approval_language(
                        run_res["review_summary"],
                        run_res["gate_summary"],
                        run_res["comment_markdown"],
                    )

                    pub_res = publish_deduped_comment(
                        publish_enabled=True,
                        comment_payload_b64=run_res["final_comment_b64"],
                        event_name=fixture["event_name"],
                        repository=fixture["repository"],
                        event_payload=event_payload,
                        trust_config=cfg,
                        comment_client=comment_client,
                    )
                    runs.append(run_res)
                    pub_results.append(pub_res)

                # Run 1 and Run 2 outputs must be strictly identical byte-for-byte.
                self.assertEqual(runs[0]["verdict"], runs[1]["verdict"])
                self.assertEqual(runs[0]["decision"], runs[1]["decision"])
                self.assertEqual(runs[0]["final_comment_b64"], runs[1]["final_comment_b64"])
                self.assertEqual(runs[0]["comment_markdown"], runs[1]["comment_markdown"])
                self.assertEqual(runs[0]["review_summary"], runs[1]["review_summary"])
                self.assertEqual(runs[0]["gate_summary"], runs[1]["gate_summary"])

                # Run 1 creates once; Run 2 is unchanged with zero duplicate comments or writes.
                self.assertEqual(pub_results[0].action, expected["run_1_comment_action"])
                self.assertEqual(pub_results[0].reason_code, expected["run_1_comment_reason_code"])
                self.assertEqual(pub_results[1].action, expected["run_2_comment_action"])
                self.assertEqual(pub_results[1].reason_code, expected["run_2_comment_reason_code"])
                self.assertEqual(pub_results[0].comment_id, pub_results[1].comment_id)
                self.assertEqual(len(comment_opener.comments), expected["expected_stored_comments"])

                write_methods = [m for (m, _, _) in comment_opener.requests if m in {"POST", "PATCH"}]
                self.assertEqual(write_methods, ["POST"])

    # ------------------------------------------------------------------
    # 9. missing_output.json
    # ------------------------------------------------------------------

    def test_missing_output(self) -> None:
        fixture = _load_json(FIXTURES_DIR / "missing_output.json")
        cfg = _config_from_dict(fixture["config"])
        event_payload = fixture["event_payload"]
        pr_obj = event_payload["pull_request"]
        head_sha = pr_obj["head"]["sha"]
        base_sha = pr_obj["base"]["sha"]

        # Direct parser verification on empty string -> MALFORMED_VERDICT.
        direct_empty = parse_and_validate_verdict(
            "",
            expected_head_sha=head_sha,
            expected_base_sha=base_sha,
            repository=fixture["repository"],
            pr_number=pr_obj["number"],
            provider=cfg.provider,
            model=cfg.model,
        )
        self.assertEqual(direct_empty.verdict, "FAIL")
        self.assertEqual(direct_empty.reason_code, "MALFORMED_VERDICT")
        self.assertFalse(direct_empty.exact_head_verified)

        # (a) Provider returning empty string, truncated JSON, non-JSON prose, max_tokens, empty block.
        observed_provider_codes: set[str] = set()
        for case in fixture["provider_output_cases"]:
            with self.subTest(case=case["case_id"]):
                gh_opener = _OfflineGitHubOpener(
                    pr_before=pr_obj,
                    compare_payload=fixture["compare_diff"],
                )
                gh_client = GitHubReadOnlyClient(OFFLINE_GITHUB_TOKEN, opener=gh_opener)

                if case["transport"] == "raw_provider":
                    provider: Any = _StaticRawTextAnthropicStub(case["raw_text"])
                else:
                    anthropic_opener = _OfflineAnthropicOpener(
                        model=cfg.model,
                        raw_text=case["raw_text"],
                        stop_reason=case["stop_reason"],
                    )
                    provider = AnthropicProvider(
                        api_key=OFFLINE_ANTHROPIC_KEY, opener=anthropic_opener
                    )

                res = self._run_full_pipeline(
                    event_name=fixture["event_name"],
                    repository=fixture["repository"],
                    event_payload=event_payload,
                    config=cfg,
                    github_client=gh_client,
                    provider=provider,
                )
                expected_code = case["expected_reason_code"]
                observed_provider_codes.add(expected_code)
                self._assert_visibly_unreviewed(
                    verdict=res["verdict"],
                    decision=res["decision"],
                    expected_reason_code=expected_code,
                    review_summary=res["review_summary"],
                    gate_summary=res["gate_summary"],
                    comment_markdown=res["comment_markdown"],
                )

        self.assertEqual(
            observed_provider_codes,
            {"MALFORMED_VERDICT", "PROVIDER_OUTPUT_TRUNCATED", "PROVIDER_ERROR"},
        )

        # (b) evaluate_gate receiving skipped/failed/empty upstream review job outputs.
        preflight, _ = run_preflight(
            event_name=fixture["event_name"],
            repository=fixture["repository"],
            event_payload=event_payload,
            config=cfg,
        )
        self.assertTrue(preflight.eligible)

        observed_upstream_codes: set[str] = set()
        for case in fixture["upstream_job_cases"]:
            with self.subTest(case=case["case_id"]):
                decision = evaluate_gate(
                    mode=cfg.mode,
                    preflight_result="success",
                    preflight_eligible=preflight.eligible,
                    preflight_reason_code=preflight.reason_code,
                    expected_head_sha=preflight.head_sha,
                    expected_base_sha=preflight.base_sha,
                    review_result=case["review_result"],
                    review_verdict=case["review_verdict"],
                    review_reason_code=case["review_reason_code"],
                    reviewed_head_sha=case["reviewed_head_sha"],
                    reviewed_base_sha=case["reviewed_base_sha"],
                    exact_head_verified=case["exact_head_verified"],
                    blocking_count=case["blocking_count"],
                    configured_provider=cfg.provider,
                    configured_model=cfg.model,
                    review_provider=case["review_provider"],
                    review_model=case["review_model"],
                )
                gate_summary = format_gate_summary(decision)
                final_b64 = finalize_gate_comment_payload_b64(
                    decision=decision,
                    preflight_eligible=preflight.eligible,
                    repository=fixture["repository"],
                    pr_number=preflight.pr_number,
                    review_comment_payload_b64="",
                )
                self.assertTrue(final_b64)
                decoded = decode_comment_payload(final_b64, require_final=True)
                comment_md = render_pr_comment_markdown(decoded)

                expected_code = case["expected_reason_code"]
                observed_upstream_codes.add(expected_code)
                self._assert_visibly_unreviewed(
                    verdict=None,
                    decision=decision,
                    expected_reason_code=expected_code,
                    review_summary=None,
                    gate_summary=gate_summary,
                    comment_markdown=comment_md,
                )

        self.assertEqual(
            observed_upstream_codes,
            {"UPSTREAM_JOB_SKIPPED", "UPSTREAM_JOB_FAILED", "MALFORMED_VERDICT"},
        )


if __name__ == "__main__":
    unittest.main()

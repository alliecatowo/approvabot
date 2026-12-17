"""Offline unit tests for preflight trust policy and gate decision logic."""

from __future__ import annotations

import json
import unittest
from dataclasses import replace
from pathlib import Path

from claude_review_gate.models import GateConfig
from claude_review_gate.policy import (
    context_from_github_event,
    evaluate_gate,
    evaluate_preflight,
    is_valid_sha,
    parse_allowed_associations,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def _load_fixture(name: str) -> dict:
    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


class TestPreflightPolicy(unittest.TestCase):
    def setUp(self) -> None:
        self.same_repo_payload = _load_fixture("pr_same_repo_opted_in.json")
        self.fork_payload = _load_fixture("pr_fork_untrusted.json")
        self.default_config = GateConfig()

    def test_same_repo_opted_in_passes_preflight(self) -> None:
        ctx = context_from_github_event("pull_request", "acme/widget", self.same_repo_payload)
        res = evaluate_preflight(ctx, self.default_config)
        self.assertTrue(res.eligible)
        self.assertEqual(res.reason_code, "ELIGIBLE")
        self.assertEqual(res.head_sha, "a" * 40)

    def test_always_same_repo_opt_in_passes_without_label(self) -> None:
        payload = json.loads(json.dumps(self.same_repo_payload))
        payload["pull_request"]["labels"] = []
        ctx = context_from_github_event("pull_request", "acme/widget", payload)
        cfg = GateConfig(opt_in_mode="always-same-repo")
        res = evaluate_preflight(ctx, cfg)
        self.assertTrue(res.eligible)
        self.assertEqual(res.reason_code, "ELIGIBLE")

    def test_missing_opt_in_label_fails_closed(self) -> None:
        payload = json.loads(json.dumps(self.same_repo_payload))
        payload["pull_request"]["labels"] = [{"name": "enhancement"}]
        ctx = context_from_github_event("pull_request", "acme/widget", payload)
        res = evaluate_preflight(ctx, self.default_config)
        self.assertFalse(res.eligible)
        self.assertEqual(res.reason_code, "OPT_IN_MISSING")

    def test_fork_pr_fails_closed(self) -> None:
        ctx = context_from_github_event("pull_request", "acme/widget", self.fork_payload)
        res = evaluate_preflight(ctx, self.default_config)
        self.assertFalse(res.eligible)
        self.assertEqual(res.reason_code, "UNTRUSTED_FORK_PR")

    def test_cross_repo_flag_without_fork_flag_still_fails_closed(self) -> None:
        ctx = context_from_github_event("pull_request", "acme/widget", self.same_repo_payload)
        tampered = replace(ctx, is_cross_repository=True)
        res = evaluate_preflight(tampered, self.default_config)
        self.assertFalse(res.eligible)
        self.assertEqual(res.reason_code, "UNTRUSTED_FORK_PR")

    def test_repo_name_or_id_mismatch_fails_closed(self) -> None:
        ctx = context_from_github_event("pull_request", "acme/widget", self.same_repo_payload)
        bad_name = replace(ctx, head_repo_full_name="evil/widget")
        res_name = evaluate_preflight(bad_name, self.default_config)
        self.assertFalse(res_name.eligible)
        self.assertEqual(res_name.reason_code, "UNTRUSTED_REPO_MISMATCH")

        bad_id = replace(ctx, head_repo_id=9999)
        res_id = evaluate_preflight(bad_id, self.default_config)
        self.assertFalse(res_id.eligible)
        self.assertEqual(res_id.reason_code, "UNTRUSTED_REPO_MISMATCH")

    def test_untrusted_events_fail_closed(self) -> None:
        for evt in ("pull_request_target", "workflow_run", "issue_comment", "push", ""):
            ctx = context_from_github_event(evt, "acme/widget", self.same_repo_payload)
            res = evaluate_preflight(ctx, self.default_config)
            self.assertFalse(res.eligible, f"Event {evt!r} should be rejected")
            self.assertEqual(res.reason_code, "UNTRUSTED_EVENT")

    def test_untrusted_pr_actions_fail_closed(self) -> None:
        payload = json.loads(json.dumps(self.same_repo_payload))
        payload["action"] = "edited"
        ctx = context_from_github_event("pull_request", "acme/widget", payload)
        res = evaluate_preflight(ctx, self.default_config)
        self.assertFalse(res.eligible)
        self.assertEqual(res.reason_code, "UNTRUSTED_ACTION")

    def test_untrusted_author_associations_fail_closed(self) -> None:
        for assoc in ("NONE", "FIRST_TIME_CONTRIBUTOR", "FIRST_TIMER", "CONTRIBUTOR", "MANNEQUIN"):
            ctx = context_from_github_event("pull_request", "acme/widget", self.same_repo_payload)
            untrusted = replace(ctx, author_association=assoc)
            res = evaluate_preflight(untrusted, self.default_config)
            self.assertFalse(res.eligible)
            self.assertEqual(res.reason_code, "UNTRUSTED_AUTHOR_ASSOCIATION")

    def test_config_cannot_allow_untrusted_associations(self) -> None:
        ctx = context_from_github_event("pull_request", "acme/widget", self.same_repo_payload)
        bad_cfg = GateConfig(
            allowed_associations=parse_allowed_associations("OWNER,FIRST_TIME_CONTRIBUTOR")
        )
        res = evaluate_preflight(ctx, bad_cfg)
        self.assertFalse(res.eligible)
        self.assertFalse(res.config_valid)
        self.assertEqual(res.reason_code, "INVALID_CONFIG")

    def test_draft_and_closed_prs_fail_closed(self) -> None:
        ctx = context_from_github_event("pull_request", "acme/widget", self.same_repo_payload)
        draft_res = evaluate_preflight(replace(ctx, draft=True), self.default_config)
        self.assertFalse(draft_res.eligible)
        self.assertEqual(draft_res.reason_code, "DRAFT_PR")

        closed_res = evaluate_preflight(replace(ctx, state="closed"), self.default_config)
        self.assertFalse(closed_res.eligible)
        self.assertEqual(closed_res.reason_code, "PR_NOT_OPEN")

    def test_invalid_shas_fail_closed(self) -> None:
        ctx = context_from_github_event("pull_request", "acme/widget", self.same_repo_payload)
        for bad_sha in ("", "abc", "A" * 40, "g" * 40, "a" * 39):
            self.assertFalse(is_valid_sha(bad_sha))
            res_head = evaluate_preflight(replace(ctx, head_sha=bad_sha), self.default_config)
            self.assertFalse(res_head.eligible)
            self.assertEqual(res_head.reason_code, "INVALID_HEAD_SHA")

            res_base = evaluate_preflight(replace(ctx, base_sha=bad_sha), self.default_config)
            self.assertFalse(res_base.eligible)
            self.assertEqual(res_base.reason_code, "INVALID_BASE_SHA")


class TestGateDecision(unittest.TestCase):
    HEAD = "a" * 40
    OTHER = "f" * 40

    def test_enforce_exact_head_pass(self) -> None:
        dec = evaluate_gate(
            mode="enforce",
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            review_result="success",
            review_verdict="PASS",
            review_reason_code="APPROVED",
            reviewed_head_sha=self.HEAD,
            exact_head_verified=True,
            blocking_count=0,
        )
        self.assertEqual(dec.verdict, "PASS")
        self.assertTrue(dec.gate_passed)
        self.assertEqual(dec.exit_code, 0)

    def test_report_only_fail_still_exits_zero(self) -> None:
        dec = evaluate_gate(
            mode="report-only",
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            review_result="success",
            review_verdict="FAIL",
            review_reason_code="PROVIDER_DISABLED",
            reviewed_head_sha="",
            exact_head_verified=False,
            blocking_count=0,
        )
        self.assertEqual(dec.verdict, "FAIL")
        self.assertFalse(dec.gate_passed)
        self.assertEqual(dec.exit_code, 0)
        self.assertEqual(dec.reason_code, "PROVIDER_DISABLED")

    def test_enforce_fail_exits_nonzero(self) -> None:
        dec = evaluate_gate(
            mode="enforce",
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            review_result="success",
            review_verdict="FAIL",
            review_reason_code="CHANGES_REQUESTED",
            reviewed_head_sha=self.HEAD,
            exact_head_verified=True,
            blocking_count=0,
        )
        self.assertEqual(dec.verdict, "FAIL")
        self.assertFalse(dec.gate_passed)
        self.assertEqual(dec.exit_code, 1)

    def test_invalid_mode_always_fails_closed(self) -> None:
        dec = evaluate_gate(
            mode="shadow",
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            review_result="success",
            review_verdict="PASS",
            review_reason_code="APPROVED",
            reviewed_head_sha=self.HEAD,
            exact_head_verified=True,
            blocking_count=0,
        )
        self.assertEqual(dec.verdict, "FAIL")
        self.assertEqual(dec.reason_code, "INVALID_CONFIG")
        self.assertEqual(dec.exit_code, 1)

    def test_sha_mismatch_or_skipped_or_blocking_fails_closed(self) -> None:
        mismatch = evaluate_gate(
            mode="enforce",
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            review_result="success",
            review_verdict="PASS",
            review_reason_code="APPROVED",
            reviewed_head_sha=self.OTHER,
            exact_head_verified=True,
            blocking_count=0,
        )
        self.assertEqual(mismatch.verdict, "FAIL")
        self.assertEqual(mismatch.reason_code, "HEAD_SHA_MISMATCH_VERDICT")
        self.assertEqual(mismatch.exit_code, 1)

        skipped = evaluate_gate(
            mode="enforce",
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            review_result="skipped",
            review_verdict="",
            review_reason_code="",
            reviewed_head_sha="",
            exact_head_verified=False,
            blocking_count=0,
        )
        self.assertEqual(skipped.verdict, "FAIL")
        self.assertEqual(skipped.reason_code, "UPSTREAM_JOB_SKIPPED")
        self.assertEqual(skipped.exit_code, 1)

        blocking = evaluate_gate(
            mode="enforce",
            preflight_result="success",
            preflight_eligible=True,
            preflight_reason_code="ELIGIBLE",
            expected_head_sha=self.HEAD,
            review_result="success",
            review_verdict="PASS",
            review_reason_code="APPROVED",
            reviewed_head_sha=self.HEAD,
            exact_head_verified=True,
            blocking_count=1,
        )
        self.assertEqual(blocking.verdict, "FAIL")
        self.assertEqual(blocking.reason_code, "BLOCKING_FINDINGS")
        self.assertEqual(blocking.exit_code, 1)


if __name__ == "__main__":
    unittest.main()

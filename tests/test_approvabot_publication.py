"""Comprehensive unit & security regression tests for approvabot_publication dry-run planner."""

from __future__ import annotations

import ast
import dataclasses
import json
import pathlib
import unittest

from approvabot_publication import (
    ACTION_PLAN_CREATE,
    ACTION_PLAN_NOOP_DUPLICATE,
    ACTION_PLAN_UPDATE,
    ACTION_REJECT,
    ALLOWED_MODES,
    ALLOWED_PUBLICATION_SURFACES,
    CONCLUSION_FAILURE,
    CONCLUSION_SUCCESS,
    DEFAULT_PUBLISHER_APP_SLUG,
    DIGEST_RE,
    DRY_RUN_PLAN_SCHEMA_VERSION,
    REASON_ARTIFACT_BINDING_MISMATCH,
    REASON_ARTIFACT_DIGEST_MISMATCH,
    REASON_CONTRADICTORY_REPORT_VERDICT,
    REASON_DRAFT_PR,
    REASON_DUPLICATE_RETRY_SKIPPED,
    REASON_INCOMPLETE_BINDING_IDENTITY,
    REASON_INSTALLATION_REVOKED,
    REASON_INVALID_REPORT_ARTIFACT,
    REASON_MISSING_REPORT_ARTIFACT,
    REASON_PLAN_CREATE_NEW,
    REASON_PLAN_UPDATE_EXISTING,
    REASON_PR_NOT_OPEN,
    REASON_PUBLISHER_DISABLED,
    REASON_REPOSITORY_NOT_ALLOWED,
    REASON_SNAPSHOT_TARGET_MISMATCH,
    REASON_STALE_BASE_SHA,
    REASON_STALE_HEAD_SHA,
    REASON_STALE_RUN_ATTEMPT,
    REASON_STALE_TRUSTED_SNAPSHOT,
    REASON_UNPINNED_WORKFLOW_IDENTITY,
    REASON_UNTRUSTED_FORK_PR,
    REPO_RE,
    SHA_RE,
    SURFACE_CHECK_RUN,
    SURFACE_SUMMARY_COMMENT,
    VERDICT_FAIL,
    VERDICT_PASS,
    ExistingPublicationRecord,
    PublicationDryRunPlan,
    PublicationTarget,
    ReportArtifact,
    TrustedSnapshot,
    compute_artifact_digest,
    compute_binding_digest,
    compute_idempotency_key,
    compute_target_key,
    plan_publication,
    serialize_dry_run_plan,
)

BASE_SHA = "1" * 40
HEAD_SHA = "2" * 40
ALT_HEAD_SHA = "3" * 40
ALT_BASE_SHA = "4" * 40
WORKFLOW_SHA = "a" * 40
ALT_WORKFLOW_SHA = "b" * 40
REPO = "alliecatowo/claude-review-gate"
PINNED_WORKFLOW = (
    f"alliecatowo/claude-review-gate-action/.github/workflows/claude-review-gate.yml@{WORKFLOW_SHA}"
)
NOW_EPOCH = 1_750_000_100
RAW_PASS_BYTES = b'{"schema":"1.0","verdict":"PASS","provider":"anthropic"}'
PASS_DIGEST = compute_artifact_digest(RAW_PASS_BYTES)
RAW_FAIL_BYTES = b'{"schema":"1.0","verdict":"FAIL","provider":"none"}'
FAIL_DIGEST = compute_artifact_digest(RAW_FAIL_BYTES)
ALT_DIGEST = compute_artifact_digest(b'{"schema":"1.0","verdict":"PASS","attempt":2}')


def _make_target(**overrides: object) -> PublicationTarget:
    defaults: dict[str, object] = {
        "repository": REPO,
        "pr_number": 42,
        "base_sha": BASE_SHA,
        "head_sha": HEAD_SHA,
        "workflow_identity": PINNED_WORKFLOW,
        "run_id": 9001,
        "run_attempt": 1,
        "artifact_digest": PASS_DIGEST,
        "surface": SURFACE_CHECK_RUN,
        "publisher_enabled": True,
        "expected_publisher_app_slug": DEFAULT_PUBLISHER_APP_SLUG,
    }
    defaults.update(overrides)
    return PublicationTarget(**defaults)  # type: ignore[arg-type]


def _make_snapshot(**overrides: object) -> TrustedSnapshot:
    defaults: dict[str, object] = {
        "repository": REPO,
        "pr_number": 42,
        "state": "open",
        "draft": False,
        "base_sha": BASE_SHA,
        "head_sha": HEAD_SHA,
        "is_cross_repository": False,
        "head_repo_fork": False,
        "installation_active": True,
        "installation_id": 777001,
        "allowed_repositories": (REPO,),
        "observed_at_epoch": NOW_EPOCH - 15,
        "max_age_seconds": 300,
    }
    defaults.update(overrides)
    return TrustedSnapshot(**defaults)  # type: ignore[arg-type]


def _make_artifact(**overrides: object) -> ReportArtifact:
    defaults: dict[str, object] = {
        "repository": REPO,
        "pr_number": 42,
        "base_sha": BASE_SHA,
        "head_sha": HEAD_SHA,
        "reviewed_base_sha": BASE_SHA,
        "reviewed_head_sha": HEAD_SHA,
        "verdict": VERDICT_PASS,
        "reason_code": "APPROVED",
        "provider": "anthropic",
        "model": "claude-sonnet-4-20250514",
        "enforcement_mode": "enforce",
        "gate_passed": True,
        "exact_head_verified": True,
        "findings_count": 0,
        "blocking_count": 0,
        "artifact_digest": PASS_DIGEST,
        "raw_payload_bytes": RAW_PASS_BYTES,
    }
    defaults.update(overrides)
    return ReportArtifact(**defaults)  # type: ignore[arg-type]


class TestDryRunPlanInvariantsAndCompatibility(unittest.TestCase):
    """Verify structural dry-run invariants, frozen models, and core convention compatibility."""

    def test_publication_dry_run_plan_rejects_dry_run_false(self) -> None:
        with self.assertRaises(ValueError):
            PublicationDryRunPlan(dry_run=False)

    def test_publication_dry_run_plan_rejects_non_bool_dry_run(self) -> None:
        for bad_value in (0, 1, "true", None):
            with self.subTest(bad_value=bad_value):
                with self.assertRaises(ValueError):
                    PublicationDryRunPlan(dry_run=bad_value)  # type: ignore[arg-type]

    def test_publication_dry_run_plan_forbids_neutral_and_skipped_conclusions(self) -> None:
        for bad_conclusion in ("neutral", "skipped", "cancelled", "action_required", ""):
            with self.subTest(bad_conclusion=bad_conclusion):
                with self.assertRaises(ValueError):
                    PublicationDryRunPlan(planned_conclusion=bad_conclusion)

    def test_publication_dry_run_plan_enforces_action_and_attestation_invariants(self) -> None:
        with self.assertRaises(ValueError):
            PublicationDryRunPlan(allowed=True, action=ACTION_REJECT)
        with self.assertRaises(ValueError):
            PublicationDryRunPlan(allowed=False, action=ACTION_PLAN_CREATE)
        with self.assertRaises(ValueError):
            PublicationDryRunPlan(
                allowed=False, action=ACTION_REJECT, planned_conclusion=CONCLUSION_SUCCESS
            )
        with self.assertRaises(ValueError):
            PublicationDryRunPlan(non_approval_attestation=False)
        with self.assertRaises(ValueError):
            PublicationDryRunPlan(requires_live_recheck_before_future_write=False)
        with self.assertRaises(ValueError):
            PublicationDryRunPlan(surface="pull_request_review")

    def test_models_are_frozen_and_fail_closed_by_default(self) -> None:
        target = PublicationTarget(
            repository=REPO,
            pr_number=1,
            base_sha=BASE_SHA,
            head_sha=HEAD_SHA,
            workflow_identity=PINNED_WORKFLOW,
            run_id=10,
            run_attempt=1,
            artifact_digest=PASS_DIGEST,
        )
        self.assertFalse(target.publisher_enabled)
        self.assertEqual(target.surface, SURFACE_CHECK_RUN)
        self.assertEqual(target.expected_publisher_app_slug, DEFAULT_PUBLISHER_APP_SLUG)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            target.publisher_enabled = True  # type: ignore[misc]

        default_snapshot = TrustedSnapshot(
            repository=REPO,
            pr_number=1,
            state="open",
            base_sha=BASE_SHA,
            head_sha=HEAD_SHA,
        )
        self.assertTrue(default_snapshot.is_cross_repository)
        self.assertTrue(default_snapshot.head_repo_fork)
        self.assertIsNone(default_snapshot.installation_id)
        self.assertEqual(default_snapshot.allowed_repositories, ())

    def test_conventions_match_claude_review_gate_models(self) -> None:
        from claude_review_gate import models as core_models

        self.assertEqual(SHA_RE.pattern, core_models.SHA_RE.pattern)
        self.assertEqual(DIGEST_RE.pattern, core_models.DIGEST_RE.pattern)
        self.assertEqual(REPO_RE.pattern, core_models.REPO_RE.pattern)
        self.assertEqual(VERDICT_PASS, core_models.VERDICT_PASS)
        self.assertEqual(VERDICT_FAIL, core_models.VERDICT_FAIL)
        self.assertEqual(ALLOWED_MODES, core_models.ALLOWED_MODES)
        self.assertEqual(
            ALLOWED_PUBLICATION_SURFACES,
            frozenset({SURFACE_CHECK_RUN, SURFACE_SUMMARY_COMMENT}),
        )


class TestKeysAndSerialization(unittest.TestCase):
    """Verify deterministic key/digest computation and pure JSON serialization."""

    def test_compute_artifact_digest_matches_sha256_and_rejects_non_bytes(self) -> None:
        empty_digest = compute_artifact_digest(b"")
        self.assertEqual(
            empty_digest,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        self.assertTrue(DIGEST_RE.fullmatch(PASS_DIGEST))
        with self.assertRaises(TypeError):
            compute_artifact_digest("not-bytes")  # type: ignore[arg-type]

    def test_target_idempotency_and_binding_keys_are_domain_separated_and_bound(self) -> None:
        target_a = _make_target(repository="AllieCatOwO/Claude-Review-Gate")
        target_b = _make_target(repository="alliecatowo/claude-review-gate")
        snap = _make_snapshot()

        tk_a = compute_target_key(target_a)
        tk_b = compute_target_key(target_b)
        ik_a = compute_idempotency_key(target_a)
        ik_b = compute_idempotency_key(target_b)
        bd_a = compute_binding_digest(target_a, snap)
        bd_b = compute_binding_digest(target_b, snap)

        self.assertEqual(tk_a, tk_b)
        self.assertEqual(ik_a, ik_b)
        self.assertEqual(bd_a, bd_b)
        self.assertEqual(len({tk_a, ik_a, bd_a}), 3)

        # Changing artifact_digest changes idempotency_key and binding_digest, NOT target_key.
        target_new_digest = _make_target(artifact_digest=ALT_DIGEST)
        self.assertEqual(compute_target_key(target_new_digest), tk_b)
        self.assertNotEqual(compute_idempotency_key(target_new_digest), ik_b)
        self.assertNotEqual(compute_binding_digest(target_new_digest, snap), bd_b)

        # Changing run_id / run_attempt / installation_id / observed_at_epoch changes binding_digest only.
        target_retry = _make_target(run_id=9002, run_attempt=2)
        self.assertEqual(compute_target_key(target_retry), tk_b)
        self.assertEqual(compute_idempotency_key(target_retry), ik_b)
        self.assertNotEqual(compute_binding_digest(target_retry, snap), bd_b)

        snap_later = _make_snapshot(observed_at_epoch=NOW_EPOCH - 5)
        self.assertNotEqual(compute_binding_digest(target_b, snap_later), bd_b)

        snap_other_install = _make_snapshot(installation_id=777002)
        self.assertNotEqual(compute_binding_digest(target_b, snap_other_install), bd_b)

        # Changing surface or workflow_identity changes target_key and idempotency_key.
        target_comment = _make_target(surface=SURFACE_SUMMARY_COMMENT)
        self.assertNotEqual(compute_target_key(target_comment), tk_b)
        self.assertNotEqual(compute_idempotency_key(target_comment), ik_b)

        alt_wf = f"alliecatowo/claude-review-gate-action/.github/workflows/claude-review-gate.yml@{ALT_WORKFLOW_SHA}"
        target_alt_wf = _make_target(workflow_identity=alt_wf)
        self.assertNotEqual(compute_target_key(target_alt_wf), tk_b)

    def test_serialize_dry_run_plan_is_pure_json_serializable(self) -> None:
        plan = plan_publication(
            target=_make_target(),
            snapshot=_make_snapshot(),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
        )
        serialized = serialize_dry_run_plan(plan)
        self.assertEqual(serialized["schema_version"], DRY_RUN_PLAN_SCHEMA_VERSION)
        self.assertIs(serialized["dry_run"], True)
        self.assertIs(serialized["allowed"], True)
        self.assertEqual(serialized["action"], ACTION_PLAN_CREATE)
        self.assertEqual(serialized["planned_conclusion"], CONCLUSION_SUCCESS)
        self.assertIs(serialized["requires_live_recheck_before_future_write"], True)
        self.assertIs(serialized["non_approval_attestation"], True)
        dumped = json.dumps(serialized, sort_keys=True)
        self.assertEqual(json.loads(dumped), serialized)


class TestPlannerHappyPathsAndDeduplication(unittest.TestCase):
    """Verify normal plan_create, deduplication, updates, stale attempt rejection, and foreign non-adoption."""

    def test_disabled_by_default_rejects_with_publisher_disabled(self) -> None:
        disabled_target = PublicationTarget(
            repository=REPO,
            pr_number=42,
            base_sha=BASE_SHA,
            head_sha=HEAD_SHA,
            workflow_identity=PINNED_WORKFLOW,
            run_id=9001,
            run_attempt=1,
            artifact_digest=PASS_DIGEST,
        )
        plan = plan_publication(
            target=disabled_target,
            snapshot=_make_snapshot(),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
        )
        self.assertTrue(plan.dry_run)
        self.assertFalse(plan.allowed)
        self.assertEqual(plan.action, ACTION_REJECT)
        self.assertEqual(plan.reason_code, REASON_PUBLISHER_DISABLED)
        self.assertEqual(plan.planned_conclusion, CONCLUSION_FAILURE)

    def test_disabled_runs_before_target_validation_and_rejects_non_bool_truthy(self) -> None:
        plan = plan_publication(
            target=_make_target(publisher_enabled=1, repository="invalid"),  # type: ignore[arg-type]
            snapshot=None,
            artifact=None,
            now_epoch=0,
        )
        self.assertFalse(plan.allowed)
        self.assertEqual(plan.reason_code, REASON_PUBLISHER_DISABLED)

    def test_normal_plan_create_pass_verified_provider(self) -> None:
        target = _make_target()
        snapshot = _make_snapshot()
        artifact = _make_artifact()
        plan = plan_publication(
            target=target,
            snapshot=snapshot,
            artifact=artifact,
            now_epoch=NOW_EPOCH,
        )
        self.assertTrue(plan.dry_run)
        self.assertTrue(plan.allowed)
        self.assertEqual(plan.action, ACTION_PLAN_CREATE)
        self.assertEqual(plan.reason_code, REASON_PLAN_CREATE_NEW)
        self.assertEqual(plan.planned_conclusion, CONCLUSION_SUCCESS)
        self.assertEqual(plan.target_key, compute_target_key(target))
        self.assertEqual(plan.idempotency_key, compute_idempotency_key(target))
        self.assertEqual(plan.binding_digest, compute_binding_digest(target, snapshot))
        self.assertIsNone(plan.matched_record_id)
        self.assertEqual(plan.surface, SURFACE_CHECK_RUN)
        self.assertTrue(plan.requires_live_recheck_before_future_write)
        self.assertTrue(plan.non_approval_attestation)

    def test_normal_plan_create_summary_comment_and_case_insensitive_repo(self) -> None:
        target = _make_target(
            repository="AllieCatOwO/Claude-Review-Gate",
            surface=SURFACE_SUMMARY_COMMENT,
        )
        snapshot = _make_snapshot(
            repository="alliecatowo/claude-review-gate",
            allowed_repositories=("ALLIECATOWO/CLAUDE-REVIEW-GATE",),
        )
        artifact = _make_artifact(repository="AllieCatOwO/claude-review-gate")
        plan = plan_publication(
            target=target,
            snapshot=snapshot,
            artifact=artifact,
            now_epoch=NOW_EPOCH,
        )
        self.assertTrue(plan.allowed)
        self.assertEqual(plan.action, ACTION_PLAN_CREATE)
        self.assertEqual(plan.surface, SURFACE_SUMMARY_COMMENT)
        self.assertEqual(plan.planned_conclusion, CONCLUSION_SUCCESS)

    def test_normal_plan_create_fail_unreviewed_provider_none_emits_failure_conclusion(self) -> None:
        target = _make_target(artifact_digest=FAIL_DIGEST)
        artifact = _make_artifact(
            verdict=VERDICT_FAIL,
            reason_code="PROVIDER_DISABLED",
            provider="none",
            model="",
            enforcement_mode="report-only",
            gate_passed=False,
            exact_head_verified=False,
            reviewed_base_sha="",
            reviewed_head_sha="",
            findings_count=0,
            blocking_count=0,
            artifact_digest=FAIL_DIGEST,
            raw_payload_bytes=RAW_FAIL_BYTES,
        )
        plan = plan_publication(
            target=target,
            snapshot=_make_snapshot(),
            artifact=artifact,
            now_epoch=NOW_EPOCH,
        )
        self.assertTrue(plan.dry_run)
        self.assertTrue(plan.allowed)
        self.assertEqual(plan.action, ACTION_PLAN_CREATE)
        self.assertEqual(plan.reason_code, REASON_PLAN_CREATE_NEW)
        self.assertEqual(plan.planned_conclusion, CONCLUSION_FAILURE)
        self.assertNotIn(plan.planned_conclusion, {"success", "neutral", "skipped"})

    def test_normal_plan_create_fail_verified_blocking_findings_emits_failure(self) -> None:
        raw = b'{"verdict":"FAIL","blocking_count":1}'
        digest = compute_artifact_digest(raw)
        plan = plan_publication(
            target=_make_target(artifact_digest=digest),
            snapshot=_make_snapshot(),
            artifact=_make_artifact(
                verdict=VERDICT_FAIL,
                reason_code="BLOCKING_FINDINGS",
                gate_passed=False,
                findings_count=3,
                blocking_count=1,
                artifact_digest=digest,
                raw_payload_bytes=raw,
            ),
            now_epoch=NOW_EPOCH,
        )
        self.assertTrue(plan.allowed)
        self.assertEqual(plan.action, ACTION_PLAN_CREATE)
        self.assertEqual(plan.planned_conclusion, CONCLUSION_FAILURE)

    def test_retry_deduplication_noop_on_identical_digest(self) -> None:
        target = _make_target(run_attempt=2)
        existing = ExistingPublicationRecord(
            record_id="check-run-1001",
            target_key=compute_target_key(target),
            idempotency_key=compute_idempotency_key(target),
            artifact_digest=target.artifact_digest,
            run_attempt=1,
            publisher_app_slug="ApprovaBot-Sandbox",  # case-insensitive match
            performed_via_github_app=True,
        )
        plan = plan_publication(
            target=target,
            snapshot=_make_snapshot(),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
            existing_records=(existing,),
        )
        self.assertTrue(plan.dry_run)
        self.assertTrue(plan.allowed)
        self.assertEqual(plan.action, ACTION_PLAN_NOOP_DUPLICATE)
        self.assertEqual(plan.reason_code, REASON_DUPLICATE_RETRY_SKIPPED)
        self.assertEqual(plan.matched_record_id, "check-run-1001")
        self.assertEqual(plan.planned_conclusion, CONCLUSION_SUCCESS)

    def test_retry_update_on_newer_attempt_with_updated_digest(self) -> None:
        old_target = _make_target(run_attempt=1, artifact_digest=FAIL_DIGEST)
        new_target = _make_target(run_attempt=2, artifact_digest=PASS_DIGEST)
        existing = ExistingPublicationRecord(
            record_id="check-run-1001",
            target_key=compute_target_key(old_target),
            idempotency_key=compute_idempotency_key(old_target),
            artifact_digest=FAIL_DIGEST,
            run_attempt=1,
            publisher_app_slug=DEFAULT_PUBLISHER_APP_SLUG,
            performed_via_github_app=True,
        )
        plan = plan_publication(
            target=new_target,
            snapshot=_make_snapshot(),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
            existing_records=(existing,),
        )
        self.assertTrue(plan.allowed)
        self.assertEqual(plan.action, ACTION_PLAN_UPDATE)
        self.assertEqual(plan.reason_code, REASON_PLAN_UPDATE_EXISTING)
        self.assertEqual(plan.matched_record_id, "check-run-1001")
        self.assertEqual(plan.planned_conclusion, CONCLUSION_SUCCESS)

    def test_older_run_attempt_rejected_as_stale_run_attempt(self) -> None:
        target_attempt_1 = _make_target(run_attempt=1, artifact_digest=PASS_DIGEST)
        target_attempt_3 = _make_target(run_attempt=3, artifact_digest=ALT_DIGEST)
        newer_existing = ExistingPublicationRecord(
            record_id="check-run-3003",
            target_key=compute_target_key(target_attempt_3),
            idempotency_key=compute_idempotency_key(target_attempt_3),
            artifact_digest=ALT_DIGEST,
            run_attempt=3,
            publisher_app_slug=DEFAULT_PUBLISHER_APP_SLUG,
            performed_via_github_app=True,
        )
        plan = plan_publication(
            target=target_attempt_1,
            snapshot=_make_snapshot(),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
            existing_records=(newer_existing,),
        )
        self.assertFalse(plan.allowed)
        self.assertEqual(plan.action, ACTION_REJECT)
        self.assertEqual(plan.reason_code, REASON_STALE_RUN_ATTEMPT)
        self.assertEqual(plan.matched_record_id, "check-run-3003")
        self.assertEqual(plan.planned_conclusion, CONCLUSION_FAILURE)

    def test_stale_run_attempt_rejected_even_when_older_record_matches_digest(self) -> None:
        target_a2 = _make_target(run_attempt=2, artifact_digest=PASS_DIGEST)
        rec_a1 = ExistingPublicationRecord(
            record_id="check-run-1",
            target_key=compute_target_key(target_a2),
            idempotency_key=compute_idempotency_key(target_a2),
            artifact_digest=PASS_DIGEST,
            run_attempt=1,
            publisher_app_slug=DEFAULT_PUBLISHER_APP_SLUG,
            performed_via_github_app=True,
        )
        rec_a3 = ExistingPublicationRecord(
            record_id="check-run-3",
            target_key=compute_target_key(target_a2),
            idempotency_key=compute_idempotency_key(_make_target(artifact_digest=ALT_DIGEST)),
            artifact_digest=ALT_DIGEST,
            run_attempt=3,
            publisher_app_slug=DEFAULT_PUBLISHER_APP_SLUG,
            performed_via_github_app=True,
        )
        plan = plan_publication(
            target=target_a2,
            snapshot=_make_snapshot(),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
            existing_records=(rec_a1, rec_a3),
        )
        self.assertFalse(plan.allowed)
        self.assertEqual(plan.reason_code, REASON_STALE_RUN_ATTEMPT)
        self.assertEqual(plan.matched_record_id, "check-run-3")

    def test_foreign_publisher_and_non_app_records_are_never_adopted(self) -> None:
        target = _make_target(run_attempt=1)
        tk = compute_target_key(target)
        ik = compute_idempotency_key(target)
        foreign_app = ExistingPublicationRecord(
            record_id="foreign-app-99",
            target_key=tk,
            idempotency_key=ik,
            artifact_digest=target.artifact_digest,
            run_attempt=99,  # higher attempt, but foreign app -> MUST be ignored
            publisher_app_slug="github-actions",
            performed_via_github_app=True,
        )
        human_or_pat = ExistingPublicationRecord(
            record_id="human-pat-100",
            target_key=tk,
            idempotency_key=ik,
            artifact_digest=target.artifact_digest,
            run_attempt=100,  # matching slug, but NOT via GitHub App -> MUST be ignored
            publisher_app_slug=DEFAULT_PUBLISHER_APP_SLUG,
            performed_via_github_app=False,
        )
        other_target = ExistingPublicationRecord(
            record_id="other-head-50",
            target_key=compute_target_key(_make_target(head_sha=ALT_HEAD_SHA)),
            idempotency_key=compute_idempotency_key(_make_target(head_sha=ALT_HEAD_SHA)),
            artifact_digest=target.artifact_digest,
            run_attempt=50,
            publisher_app_slug=DEFAULT_PUBLISHER_APP_SLUG,
            performed_via_github_app=True,
        )
        plan = plan_publication(
            target=target,
            snapshot=_make_snapshot(),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
            existing_records=(foreign_app, human_or_pat, other_target),
        )
        self.assertTrue(plan.allowed)
        self.assertEqual(plan.action, ACTION_PLAN_CREATE)
        self.assertEqual(plan.reason_code, REASON_PLAN_CREATE_NEW)
        self.assertIsNone(plan.matched_record_id)

    def test_multi_record_history_updates_instead_of_false_noop_on_superseded_digest(self) -> None:
        target_a3 = _make_target(run_attempt=3, artifact_digest=PASS_DIGEST)
        rec_a1 = ExistingPublicationRecord(
            record_id="check-run-1",
            target_key=compute_target_key(target_a3),
            idempotency_key=compute_idempotency_key(target_a3),
            artifact_digest=PASS_DIGEST,
            run_attempt=1,
            publisher_app_slug=DEFAULT_PUBLISHER_APP_SLUG,
            performed_via_github_app=True,
        )
        rec_a2 = ExistingPublicationRecord(
            record_id="check-run-2",
            target_key=compute_target_key(target_a3),
            idempotency_key=compute_idempotency_key(_make_target(artifact_digest=ALT_DIGEST)),
            artifact_digest=ALT_DIGEST,
            run_attempt=2,
            publisher_app_slug=DEFAULT_PUBLISHER_APP_SLUG,
            performed_via_github_app=True,
        )
        plan = plan_publication(
            target=target_a3,
            snapshot=_make_snapshot(),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
            existing_records=(rec_a1, rec_a2),
        )
        self.assertTrue(plan.allowed)
        self.assertEqual(plan.action, ACTION_PLAN_UPDATE)
        self.assertEqual(plan.reason_code, REASON_PLAN_UPDATE_EXISTING)
        self.assertEqual(plan.matched_record_id, "check-run-2")

    def test_corrupted_record_idempotency_without_matching_digest_does_not_noop(self) -> None:
        target = _make_target(run_attempt=2, artifact_digest=PASS_DIGEST)
        corrupted = ExistingPublicationRecord(
            record_id="check-run-bad",
            target_key=compute_target_key(target),
            idempotency_key=compute_idempotency_key(target),
            artifact_digest=ALT_DIGEST,
            run_attempt=1,
            publisher_app_slug=DEFAULT_PUBLISHER_APP_SLUG,
            performed_via_github_app=True,
        )
        plan = plan_publication(
            target=target,
            snapshot=_make_snapshot(),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
            existing_records=(corrupted,),
        )
        self.assertTrue(plan.allowed)
        self.assertEqual(plan.action, ACTION_PLAN_UPDATE)
        self.assertEqual(plan.matched_record_id, "check-run-bad")

    def test_raw_payload_bytes_none_and_yaml_workflow_and_mock_fail_and_determinism(self) -> None:
        yaml_wf = f"{REPO}/.github/workflows/approvabot.yaml@{WORKFLOW_SHA}"
        target = _make_target(workflow_identity=yaml_wf, artifact_digest=FAIL_DIGEST)
        snapshot = _make_snapshot()
        artifact = _make_artifact(
            verdict=VERDICT_FAIL,
            reason_code="MOCK_PROVIDER_NON_ENFORCING",
            provider="mock",
            model="mock-v1",
            enforcement_mode="report-only",
            gate_passed=False,
            exact_head_verified=False,
            reviewed_base_sha="",
            reviewed_head_sha="",
            artifact_digest=FAIL_DIGEST,
            raw_payload_bytes=None,
        )
        plan_1 = plan_publication(
            target=target, snapshot=snapshot, artifact=artifact, now_epoch=NOW_EPOCH
        )
        plan_2 = plan_publication(
            target=target, snapshot=snapshot, artifact=artifact, now_epoch=NOW_EPOCH
        )
        self.assertEqual(plan_1, plan_2)
        self.assertEqual(
            json.dumps(serialize_dry_run_plan(plan_1), sort_keys=True),
            json.dumps(serialize_dry_run_plan(plan_2), sort_keys=True),
        )
        self.assertTrue(plan_1.allowed)
        self.assertEqual(plan_1.action, ACTION_PLAN_CREATE)
        self.assertEqual(plan_1.planned_conclusion, CONCLUSION_FAILURE)


class TestFailClosedRejectionsAndRecovery(unittest.TestCase):
    """Verify every fail-closed rejection reason code and recovery path."""

    def test_incomplete_binding_identity_cases(self) -> None:
        bad_cases: list[tuple[str, dict[str, object]]] = [
            ("empty_repo", {"repository": ""}),
            ("missing_slash_repo", {"repository": "alliecatowo"}),
            ("traversal_repo", {"repository": "../evil"}),
            ("newline_repo", {"repository": f"{REPO}\n"}),
            ("zero_pr", {"pr_number": 0}),
            ("bool_pr", {"pr_number": True}),
            ("bad_base_sha", {"base_sha": "1234"}),
            ("uppercase_head_sha", {"head_sha": "A" * 40}),
            ("equal_base_and_head", {"base_sha": BASE_SHA, "head_sha": BASE_SHA}),
            ("unsupported_surface", {"surface": "pr_approval"}),
            ("empty_workflow", {"workflow_identity": ""}),
            ("non_workflow_path", {"workflow_identity": f"{REPO}/README.md@{WORKFLOW_SHA}"}),
            (
                "traversal_workflow",
                {
                    "workflow_identity": (
                        f"{REPO}/.github/workflows/../evil.yml@{WORKFLOW_SHA}"
                    )
                },
            ),
            ("zero_run_id", {"run_id": 0}),
            ("bool_run_id", {"run_id": True}),
            ("zero_run_attempt", {"run_attempt": 0}),
            ("bool_run_attempt", {"run_attempt": True}),
            ("short_digest", {"artifact_digest": "deadbeef"}),
            ("uppercase_digest", {"artifact_digest": "A" * 64}),
            ("empty_app_slug", {"expected_publisher_app_slug": "   "}),
            ("invalid_app_slug", {"expected_publisher_app_slug": "bad slug!"}),
        ]
        for label, overrides in bad_cases:
            with self.subTest(case=label):
                plan = plan_publication(
                    target=_make_target(**overrides),
                    snapshot=_make_snapshot(),
                    artifact=_make_artifact(),
                    now_epoch=NOW_EPOCH,
                )
                self.assertTrue(plan.dry_run)
                self.assertFalse(plan.allowed)
                self.assertEqual(plan.action, ACTION_REJECT)
                self.assertEqual(plan.reason_code, REASON_INCOMPLETE_BINDING_IDENTITY)
                self.assertEqual(plan.planned_conclusion, CONCLUSION_FAILURE)

    def test_unpinned_workflow_identity_rejected(self) -> None:
        unpinned_refs = [
            f"{REPO}/.github/workflows/claude-review-gate.yml@main",
            f"{REPO}/.github/workflows/claude-review-gate.yml@v1.0.0",
            f"{REPO}/.github/workflows/claude-review-gate.yml@refs/heads/main",
            f"{REPO}/.github/workflows/claude-review-gate.yml",
            f"{REPO}/.github/workflows/claude-review-gate.yml@{'A' * 40}",
            f"{REPO}/.github/workflows/claude-review-gate.yml@{'a' * 12}",
        ]
        for wf in unpinned_refs:
            with self.subTest(workflow_identity=wf):
                plan = plan_publication(
                    target=_make_target(workflow_identity=wf),
                    snapshot=_make_snapshot(),
                    artifact=_make_artifact(),
                    now_epoch=NOW_EPOCH,
                )
                self.assertFalse(plan.allowed)
                self.assertEqual(plan.reason_code, REASON_UNPINNED_WORKFLOW_IDENTITY)

    def test_snapshot_missing_expired_skewed_and_boundaries(self) -> None:
        # Missing snapshot
        plan_missing = plan_publication(
            target=_make_target(),
            snapshot=None,
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
        )
        self.assertFalse(plan_missing.allowed)
        self.assertEqual(plan_missing.reason_code, REASON_STALE_TRUSTED_SNAPSHOT)
        self.assertEqual(plan_missing.binding_digest, "")

        # Expired snapshot (301s > 300s)
        plan_expired = plan_publication(
            target=_make_target(),
            snapshot=_make_snapshot(observed_at_epoch=NOW_EPOCH - 301, max_age_seconds=300),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
        )
        self.assertFalse(plan_expired.allowed)
        self.assertEqual(plan_expired.reason_code, REASON_STALE_TRUSTED_SNAPSHOT)

        # Boundary exact age == max_age_seconds (300s) succeeds
        plan_exact_age = plan_publication(
            target=_make_target(),
            snapshot=_make_snapshot(observed_at_epoch=NOW_EPOCH - 300, max_age_seconds=300),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
        )
        self.assertTrue(plan_exact_age.allowed)

        # Future clock skew (31s > 30s) rejected
        plan_skewed = plan_publication(
            target=_make_target(),
            snapshot=_make_snapshot(observed_at_epoch=NOW_EPOCH + 31),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
        )
        self.assertFalse(plan_skewed.allowed)
        self.assertEqual(plan_skewed.reason_code, REASON_STALE_TRUSTED_SNAPSHOT)

        # Boundary exact future skew == 30s succeeds
        plan_exact_skew = plan_publication(
            target=_make_target(),
            snapshot=_make_snapshot(observed_at_epoch=NOW_EPOCH + 30),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
        )
        self.assertTrue(plan_exact_skew.allowed)

        # Invalid max_age_seconds bounds and invalid epochs
        for bad_max_age in (0, -1, 901, True):
            with self.subTest(max_age_seconds=bad_max_age):
                plan = plan_publication(
                    target=_make_target(),
                    snapshot=_make_snapshot(max_age_seconds=bad_max_age),
                    artifact=_make_artifact(),
                    now_epoch=NOW_EPOCH,
                )
                self.assertFalse(plan.allowed)
                self.assertEqual(plan.reason_code, REASON_STALE_TRUSTED_SNAPSHOT)

        for bad_now in (0, -5, True):
            with self.subTest(now_epoch=bad_now):
                plan = plan_publication(
                    target=_make_target(),
                    snapshot=_make_snapshot(),
                    artifact=_make_artifact(),
                    now_epoch=bad_now,  # type: ignore[arg-type]
                )
                self.assertFalse(plan.allowed)
                self.assertEqual(plan.reason_code, REASON_STALE_TRUSTED_SNAPSHOT)

    def test_snapshot_trust_checks_revoked_allowlist_closed_draft_fork(self) -> None:
        # Revoked installation / missing installation_id
        for overrides in (
            {"installation_active": False},
            {"installation_id": None},
            {"installation_id": 0},
            {"installation_id": True},
        ):
            with self.subTest(revoked=overrides):
                plan = plan_publication(
                    target=_make_target(),
                    snapshot=_make_snapshot(**overrides),
                    artifact=_make_artifact(),
                    now_epoch=NOW_EPOCH,
                )
                self.assertFalse(plan.allowed)
                self.assertEqual(plan.reason_code, REASON_INSTALLATION_REVOKED)

        # Repository allowlist failures (empty, mismatch, wildcard, bare str)
        for bad_allowlist in (
            (),
            ("other/repo",),
            ("alliecatowo/*",),
            REPO,  # bare string must NOT satisfy tuple allowlist
        ):
            with self.subTest(allowed_repositories=bad_allowlist):
                plan = plan_publication(
                    target=_make_target(),
                    snapshot=_make_snapshot(allowed_repositories=bad_allowlist),
                    artifact=_make_artifact(),
                    now_epoch=NOW_EPOCH,
                )
                self.assertFalse(plan.allowed)
                self.assertEqual(plan.reason_code, REASON_REPOSITORY_NOT_ALLOWED)

        # Closed PR
        plan_closed = plan_publication(
            target=_make_target(),
            snapshot=_make_snapshot(state="closed"),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
        )
        self.assertFalse(plan_closed.allowed)
        self.assertEqual(plan_closed.reason_code, REASON_PR_NOT_OPEN)

        # Draft PR rejected by default, allowed only with allow_draft=True
        plan_draft_denied = plan_publication(
            target=_make_target(),
            snapshot=_make_snapshot(draft=True),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
        )
        self.assertFalse(plan_draft_denied.allowed)
        self.assertEqual(plan_draft_denied.reason_code, REASON_DRAFT_PR)

        plan_draft_allowed = plan_publication(
            target=_make_target(),
            snapshot=_make_snapshot(draft=True),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
            allow_draft=True,
        )
        self.assertTrue(plan_draft_allowed.allowed)
        self.assertEqual(plan_draft_allowed.action, ACTION_PLAN_CREATE)

        # Fork & cross-repo PRs
        for overrides in (
            {"head_repo_fork": True},
            {"is_cross_repository": True},
        ):
            with self.subTest(fork=overrides):
                plan = plan_publication(
                    target=_make_target(),
                    snapshot=_make_snapshot(**overrides),
                    artifact=_make_artifact(),
                    now_epoch=NOW_EPOCH,
                )
                self.assertFalse(plan.allowed)
                self.assertEqual(plan.reason_code, REASON_UNTRUSTED_FORK_PR)

    def test_stale_head_and_base_sha_reject_then_recover_with_fresh_snapshot(self) -> None:
        # Target mismatch (repo / pr_number)
        plan_repo_mismatch = plan_publication(
            target=_make_target(),
            snapshot=_make_snapshot(
                repository="alliecatowo/other-repo",
                allowed_repositories=(REPO, "alliecatowo/other-repo"),
            ),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
        )
        self.assertFalse(plan_repo_mismatch.allowed)
        self.assertEqual(plan_repo_mismatch.reason_code, REASON_SNAPSHOT_TARGET_MISMATCH)

        plan_pr_mismatch = plan_publication(
            target=_make_target(),
            snapshot=_make_snapshot(pr_number=99),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
        )
        self.assertFalse(plan_pr_mismatch.allowed)
        self.assertEqual(plan_pr_mismatch.reason_code, REASON_SNAPSHOT_TARGET_MISMATCH)

        # Stale head SHA fails closed
        stale_head_plan = plan_publication(
            target=_make_target(head_sha=HEAD_SHA),
            snapshot=_make_snapshot(head_sha=ALT_HEAD_SHA),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
        )
        self.assertFalse(stale_head_plan.allowed)
        self.assertEqual(stale_head_plan.reason_code, REASON_STALE_HEAD_SHA)
        self.assertEqual(stale_head_plan.planned_conclusion, CONCLUSION_FAILURE)

        # Stale base SHA fails closed
        stale_base_plan = plan_publication(
            target=_make_target(base_sha=BASE_SHA),
            snapshot=_make_snapshot(base_sha=ALT_BASE_SHA),
            artifact=_make_artifact(),
            now_epoch=NOW_EPOCH,
        )
        self.assertFalse(stale_base_plan.allowed)
        self.assertEqual(stale_base_plan.reason_code, REASON_STALE_BASE_SHA)

        # Recovery: fresh snapshot matching new head/base + freshly bound target & artifact succeeds
        recovered_target = _make_target(
            base_sha=ALT_BASE_SHA, head_sha=ALT_HEAD_SHA, run_attempt=2
        )
        recovered_snapshot = _make_snapshot(
            base_sha=ALT_BASE_SHA,
            head_sha=ALT_HEAD_SHA,
            observed_at_epoch=NOW_EPOCH + 10,
        )
        recovered_artifact = _make_artifact(
            base_sha=ALT_BASE_SHA,
            head_sha=ALT_HEAD_SHA,
            reviewed_base_sha=ALT_BASE_SHA,
            reviewed_head_sha=ALT_HEAD_SHA,
        )
        recovered_plan = plan_publication(
            target=recovered_target,
            snapshot=recovered_snapshot,
            artifact=recovered_artifact,
            now_epoch=NOW_EPOCH + 20,
        )
        self.assertTrue(recovered_plan.allowed)
        self.assertEqual(recovered_plan.action, ACTION_PLAN_CREATE)
        self.assertEqual(recovered_plan.reason_code, REASON_PLAN_CREATE_NEW)
        self.assertEqual(recovered_plan.planned_conclusion, CONCLUSION_SUCCESS)

    def test_artifact_missing_binding_mismatch_and_digest_tampering(self) -> None:
        plan_missing = plan_publication(
            target=_make_target(),
            snapshot=_make_snapshot(),
            artifact=None,
            now_epoch=NOW_EPOCH,
        )
        self.assertFalse(plan_missing.allowed)
        self.assertEqual(plan_missing.reason_code, REASON_MISSING_REPORT_ARTIFACT)

        # Artifact binding mismatches
        for overrides in (
            {"repository": "other/repo"},
            {"pr_number": 999},
            {"base_sha": ALT_BASE_SHA},
            {"head_sha": ALT_HEAD_SHA},
        ):
            with self.subTest(binding_mismatch=overrides):
                plan = plan_publication(
                    target=_make_target(),
                    snapshot=_make_snapshot(),
                    artifact=_make_artifact(**overrides),
                    now_epoch=NOW_EPOCH,
                )
                self.assertFalse(plan.allowed)
                self.assertEqual(plan.reason_code, REASON_ARTIFACT_BINDING_MISMATCH)

        # Digest mismatch & tampered raw bytes (including falsy b"")
        for overrides in (
            {"artifact_digest": ALT_DIGEST},
            {"raw_payload_bytes": b'{"tampered":true}'},
            {"raw_payload_bytes": b""},
        ):
            with self.subTest(digest_mismatch=overrides):
                plan = plan_publication(
                    target=_make_target(),
                    snapshot=_make_snapshot(),
                    artifact=_make_artifact(**overrides),
                    now_epoch=NOW_EPOCH,
                )
                self.assertFalse(plan.allowed)
                self.assertEqual(plan.reason_code, REASON_ARTIFACT_DIGEST_MISMATCH)

    def test_artifact_invalid_and_contradictory_verdicts(self) -> None:
        invalid_cases: list[tuple[str, dict[str, object]]] = [
            ("unknown_verdict", {"verdict": "MAYBE"}),
            ("bad_mode", {"enforcement_mode": "bypass"}),
            ("empty_reason", {"reason_code": "   "}),
            ("empty_provider", {"provider": ""}),
            ("negative_findings", {"findings_count": -1}),
            ("negative_blocking", {"blocking_count": -1}),
            ("bool_blocking", {"blocking_count": True}),
        ]
        for label, overrides in invalid_cases:
            with self.subTest(invalid=label):
                plan = plan_publication(
                    target=_make_target(),
                    snapshot=_make_snapshot(),
                    artifact=_make_artifact(**overrides),
                    now_epoch=NOW_EPOCH,
                )
                self.assertFalse(plan.allowed)
                self.assertEqual(plan.reason_code, REASON_INVALID_REPORT_ARTIFACT)

        contradictory_cases: list[tuple[str, dict[str, object]]] = [
            ("pass_on_none", {"provider": "none", "verdict": VERDICT_PASS, "gate_passed": True}),
            (
                "pass_on_none_uppercase",
                {"provider": "NONE", "verdict": VERDICT_PASS, "gate_passed": False},
            ),
            ("fail_gate_passed_on_none", {"provider": "none", "verdict": VERDICT_FAIL, "gate_passed": True}),
            ("pass_on_mock", {"provider": "mock", "verdict": VERDICT_PASS, "gate_passed": True}),
            ("fail_gate_passed_on_mock", {"provider": "mock", "verdict": VERDICT_FAIL, "gate_passed": True}),
            ("pass_not_verified", {"exact_head_verified": False}),
            ("pass_with_blocking", {"findings_count": 1, "blocking_count": 1}),
            ("pass_wrong_reviewed_head", {"reviewed_head_sha": ALT_HEAD_SHA}),
            ("pass_wrong_reviewed_base", {"reviewed_base_sha": ALT_BASE_SHA}),
            ("pass_with_gate_passed_false", {"gate_passed": False}),
            (
                "fail_with_gate_passed_true",
                {"verdict": VERDICT_FAIL, "reason_code": "CHANGES_REQUESTED", "gate_passed": True},
            ),
            (
                "fail_with_approved_reason",
                {"verdict": VERDICT_FAIL, "reason_code": "APPROVED", "gate_passed": False},
            ),
            (
                "blocking_exceeds_findings",
                {
                    "verdict": VERDICT_FAIL,
                    "reason_code": "BLOCKING_FINDINGS",
                    "gate_passed": False,
                    "findings_count": 1,
                    "blocking_count": 2,
                },
            ),
        ]
        for label, overrides in contradictory_cases:
            with self.subTest(contradictory=label):
                plan = plan_publication(
                    target=_make_target(),
                    snapshot=_make_snapshot(),
                    artifact=_make_artifact(**overrides),
                    now_epoch=NOW_EPOCH,
                )
                self.assertFalse(plan.allowed)
                self.assertEqual(plan.reason_code, REASON_CONTRADICTORY_REPORT_VERDICT)
                self.assertEqual(plan.planned_conclusion, CONCLUSION_FAILURE)


class TestStaticImportBoundaryAudit(unittest.TestCase):
    """Static AST audit proving zero networking, subprocess, or GitHub client imports."""

    FORBIDDEN_PREFIXES = (
        "urllib",
        "http",
        "socket",
        "ssl",
        "subprocess",
        "requests",
        "httpx",
        "aiohttp",
        "ftplib",
        "smtplib",
        "xmlrpc",
        "claude_review_gate.comment",
        "claude_review_gate.github_api",
        "claude_review_gate",
    )

    ALLOWED_STDLIB_IMPORTS = frozenset(
        {
            "__future__",
            "collections.abc",
            "dataclasses",
            "hashlib",
            "json",
            "re",
            "typing",
        }
    )

    def test_approvabot_publication_has_zero_network_or_github_client_imports(self) -> None:
        pkg_dir = pathlib.Path(__file__).resolve().parent.parent / "src" / "approvabot_publication"
        py_files = sorted(pkg_dir.glob("*.py"))
        self.assertEqual(
            [p.name for p in py_files],
            ["__init__.py", "models.py", "planner.py"],
        )

        for py_file in py_files:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        name = alias.name
                        for forbidden in self.FORBIDDEN_PREFIXES:
                            self.assertFalse(
                                name == forbidden or name.startswith(f"{forbidden}."),
                                f"{py_file.name} imports forbidden module {name!r}",
                            )
                        self.assertIn(
                            name,
                            self.ALLOWED_STDLIB_IMPORTS,
                            f"{py_file.name} imports unexpected module {name!r}",
                        )
                elif isinstance(node, ast.ImportFrom):
                    if node.level > 0:
                        # Relative import inside approvabot_publication package only
                        self.assertIn(node.module, {"models", "planner"})
                        continue
                    module = node.module or ""
                    for forbidden in self.FORBIDDEN_PREFIXES:
                        self.assertFalse(
                            module == forbidden or module.startswith(f"{forbidden}."),
                            f"{py_file.name} imports from forbidden module {module!r}",
                        )
                    self.assertIn(
                        module,
                        self.ALLOWED_STDLIB_IMPORTS,
                        f"{py_file.name} imports from unexpected module {module!r}",
                    )


if __name__ == "__main__":
    unittest.main()

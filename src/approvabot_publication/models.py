"""Frozen data models, strict bounds, and reason codes for ApprovaBot dry-run publication."""

from __future__ import annotations

import re
from dataclasses import dataclass

# Compatible SHA, digest, repository, mode, and verdict conventions with claude_review_gate.models
# Defined locally to keep approvabot_publication strictly decoupled from any HTTP/comment clients.
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
WORKFLOW_PATH_RE = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/\.github/workflows/[A-Za-z0-9_-][A-Za-z0-9_.-]*\.(?:yml|yaml)$"
)
APP_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

VERDICT_PASS = "PASS"
VERDICT_FAIL = "FAIL"
VALID_VERDICTS = frozenset({VERDICT_PASS, VERDICT_FAIL})

ALLOWED_MODES = frozenset({"report-only", "enforce"})
NON_ENFORCING_PROVIDERS = frozenset({"none", "mock"})

SURFACE_CHECK_RUN = "check_run"
SURFACE_SUMMARY_COMMENT = "summary_comment"
ALLOWED_PUBLICATION_SURFACES = frozenset({SURFACE_CHECK_RUN, SURFACE_SUMMARY_COMMENT})

ACTION_PLAN_CREATE = "plan_create"
ACTION_PLAN_UPDATE = "plan_update"
ACTION_PLAN_NOOP_DUPLICATE = "plan_noop_duplicate"
ACTION_REJECT = "reject"
ALLOWED_PLAN_ACTIONS = frozenset(
    {
        ACTION_PLAN_CREATE,
        ACTION_PLAN_UPDATE,
        ACTION_PLAN_NOOP_DUPLICATE,
        ACTION_REJECT,
    }
)

CONCLUSION_SUCCESS = "success"
CONCLUSION_FAILURE = "failure"
ALLOWED_CONCLUSIONS = frozenset({CONCLUSION_SUCCESS, CONCLUSION_FAILURE})

DEFAULT_PUBLISHER_APP_SLUG = "approvabot-sandbox"
MIN_SNAPSHOT_MAX_AGE_SECONDS = 1
MAX_SNAPSHOT_MAX_AGE_SECONDS = 900
MAX_FUTURE_CLOCK_SKEW_SECONDS = 30
DRY_RUN_PLAN_SCHEMA_VERSION = "1.0"

# Deterministic fail-closed and planning reason codes
REASON_PUBLISHER_DISABLED = "PUBLISHER_DISABLED"
REASON_INCOMPLETE_BINDING_IDENTITY = "INCOMPLETE_BINDING_IDENTITY"
REASON_UNPINNED_WORKFLOW_IDENTITY = "UNPINNED_WORKFLOW_IDENTITY"
REASON_STALE_TRUSTED_SNAPSHOT = "STALE_TRUSTED_SNAPSHOT"
REASON_INSTALLATION_REVOKED = "INSTALLATION_REVOKED"
REASON_REPOSITORY_NOT_ALLOWED = "REPOSITORY_NOT_ALLOWED"
REASON_PR_NOT_OPEN = "PR_NOT_OPEN"
REASON_DRAFT_PR = "DRAFT_PR"
REASON_UNTRUSTED_FORK_PR = "UNTRUSTED_FORK_PR"
REASON_SNAPSHOT_TARGET_MISMATCH = "SNAPSHOT_TARGET_MISMATCH"
REASON_STALE_HEAD_SHA = "STALE_HEAD_SHA"
REASON_STALE_BASE_SHA = "STALE_BASE_SHA"
REASON_MISSING_REPORT_ARTIFACT = "MISSING_REPORT_ARTIFACT"
REASON_ARTIFACT_BINDING_MISMATCH = "ARTIFACT_BINDING_MISMATCH"
REASON_ARTIFACT_DIGEST_MISMATCH = "ARTIFACT_DIGEST_MISMATCH"
REASON_CONTRADICTORY_REPORT_VERDICT = "CONTRADICTORY_REPORT_VERDICT"
REASON_INVALID_REPORT_ARTIFACT = "INVALID_REPORT_ARTIFACT"
REASON_DUPLICATE_RETRY_SKIPPED = "DUPLICATE_RETRY_SKIPPED"
REASON_STALE_RUN_ATTEMPT = "STALE_RUN_ATTEMPT"
REASON_PLAN_UPDATE_EXISTING = "PLAN_UPDATE_EXISTING"
REASON_PLAN_CREATE_NEW = "PLAN_CREATE_NEW"

VALID_REASON_CODES = frozenset(
    {
        REASON_PUBLISHER_DISABLED,
        REASON_INCOMPLETE_BINDING_IDENTITY,
        REASON_UNPINNED_WORKFLOW_IDENTITY,
        REASON_STALE_TRUSTED_SNAPSHOT,
        REASON_INSTALLATION_REVOKED,
        REASON_REPOSITORY_NOT_ALLOWED,
        REASON_PR_NOT_OPEN,
        REASON_DRAFT_PR,
        REASON_UNTRUSTED_FORK_PR,
        REASON_SNAPSHOT_TARGET_MISMATCH,
        REASON_STALE_HEAD_SHA,
        REASON_STALE_BASE_SHA,
        REASON_MISSING_REPORT_ARTIFACT,
        REASON_ARTIFACT_BINDING_MISMATCH,
        REASON_ARTIFACT_DIGEST_MISMATCH,
        REASON_CONTRADICTORY_REPORT_VERDICT,
        REASON_INVALID_REPORT_ARTIFACT,
        REASON_DUPLICATE_RETRY_SKIPPED,
        REASON_STALE_RUN_ATTEMPT,
        REASON_PLAN_UPDATE_EXISTING,
        REASON_PLAN_CREATE_NEW,
    }
)


@dataclass(frozen=True)
class PublicationTarget:
    """Identity and run coordinates for a candidate ApprovaBot dry-run publication."""

    repository: str
    pr_number: int
    base_sha: str
    head_sha: str
    workflow_identity: str
    run_id: int
    run_attempt: int
    artifact_digest: str
    surface: str = SURFACE_CHECK_RUN
    publisher_enabled: bool = False
    expected_publisher_app_slug: str = DEFAULT_PUBLISHER_APP_SLUG


@dataclass(frozen=True)
class TrustedSnapshot:
    """Fresh live pull-request and GitHub App installation trust snapshot."""

    repository: str
    pr_number: int
    state: str
    base_sha: str
    head_sha: str
    draft: bool = False
    is_cross_repository: bool = True
    head_repo_fork: bool = True
    installation_active: bool = True
    installation_id: int | None = None
    allowed_repositories: tuple[str, ...] = ()
    observed_at_epoch: int = 0
    max_age_seconds: int = 300


@dataclass(frozen=True)
class ReportArtifact:
    """Immutable review report artifact metadata and optional raw payload bytes."""

    repository: str
    pr_number: int
    base_sha: str
    head_sha: str
    reviewed_base_sha: str
    reviewed_head_sha: str
    verdict: str
    reason_code: str
    provider: str
    model: str
    enforcement_mode: str
    gate_passed: bool
    exact_head_verified: bool
    findings_count: int
    blocking_count: int
    artifact_digest: str
    raw_payload_bytes: bytes | None = None


@dataclass(frozen=True)
class ExistingPublicationRecord:
    """Previously published record owned by a GitHub App or external actor."""

    record_id: str
    target_key: str
    idempotency_key: str
    artifact_digest: str
    run_attempt: int
    publisher_app_slug: str
    performed_via_github_app: bool = True


@dataclass(frozen=True)
class PublicationDryRunPlan:
    """Strictly dry-run publication plan. Live write execution is structurally forbidden."""

    dry_run: bool = True
    allowed: bool = False
    action: str = ACTION_REJECT
    reason_code: str = ""
    reason_detail: str = ""
    target_key: str = ""
    idempotency_key: str = ""
    binding_digest: str = ""
    matched_record_id: str | None = None
    surface: str = SURFACE_CHECK_RUN
    requires_live_recheck_before_future_write: bool = True
    non_approval_attestation: bool = True
    planned_conclusion: str = CONCLUSION_FAILURE

    def __post_init__(self) -> None:
        if self.dry_run is not True:
            raise ValueError(
                "PublicationDryRunPlan is strictly dry-run only; dry_run must be True"
            )
        if not isinstance(self.allowed, bool):
            raise ValueError("allowed must be a boolean")
        if self.action not in ALLOWED_PLAN_ACTIONS:
            raise ValueError(
                f"Unsupported publication plan action {self.action!r}; "
                f"expected one of {sorted(ALLOWED_PLAN_ACTIONS)}"
            )
        if self.surface not in ALLOWED_PUBLICATION_SURFACES:
            raise ValueError(
                f"Unsupported publication surface {self.surface!r}; "
                f"expected one of {sorted(ALLOWED_PUBLICATION_SURFACES)}"
            )
        if self.planned_conclusion not in ALLOWED_CONCLUSIONS:
            raise ValueError(
                f"Unsupported planned_conclusion {self.planned_conclusion!r}; "
                f"expected one of {sorted(ALLOWED_CONCLUSIONS)}"
            )
        if self.allowed and self.action == ACTION_REJECT:
            raise ValueError("allowed=True cannot be combined with action='reject'")
        if not self.allowed and self.action != ACTION_REJECT:
            raise ValueError("allowed=False must use action='reject'")
        if not self.allowed and self.planned_conclusion != CONCLUSION_FAILURE:
            raise ValueError(
                "Rejected publication plans must always emit planned_conclusion='failure'"
            )
        if self.requires_live_recheck_before_future_write is not True:
            raise ValueError(
                "requires_live_recheck_before_future_write must remain True"
            )
        if self.non_approval_attestation is not True:
            raise ValueError("non_approval_attestation must remain True")

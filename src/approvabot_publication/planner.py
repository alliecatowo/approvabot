"""Pure, deterministic, fail-closed dry-run planner for optional ApprovaBot publication.

This module performs local binding, trust-snapshot freshness, artifact integrity,
and deduplication checks ONLY. It intentionally contains zero HTTP, socket, TLS,
subprocess, secret-handling, or GitHub API write code.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from typing import Any

from .models import (
    ACTION_PLAN_CREATE,
    ACTION_PLAN_NOOP_DUPLICATE,
    ACTION_PLAN_UPDATE,
    ACTION_REJECT,
    ALLOWED_MODES,
    ALLOWED_PUBLICATION_SURFACES,
    APP_SLUG_RE,
    CONCLUSION_FAILURE,
    CONCLUSION_SUCCESS,
    DIGEST_RE,
    DRY_RUN_PLAN_SCHEMA_VERSION,
    MAX_FUTURE_CLOCK_SKEW_SECONDS,
    MAX_SNAPSHOT_MAX_AGE_SECONDS,
    MIN_SNAPSHOT_MAX_AGE_SECONDS,
    NON_ENFORCING_PROVIDERS,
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
    VALID_VERDICTS,
    VERDICT_FAIL,
    VERDICT_PASS,
    WORKFLOW_PATH_RE,
    ExistingPublicationRecord,
    PublicationDryRunPlan,
    PublicationTarget,
    ReportArtifact,
    TrustedSnapshot,
)

_TARGET_KEY_DOMAIN = "approvabot:publication_target:v1"
_IDEMPOTENCY_KEY_DOMAIN = "approvabot:publication_idempotency:v1"
_BINDING_DIGEST_DOMAIN = "approvabot:publication_binding:v1"


def _is_strict_int(value: Any) -> bool:
    """Return True only for genuine ints (explicitly excluding bool)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _has_no_newlines(value: str) -> bool:
    return "\n" not in value and "\r" not in value


def _is_valid_sha(value: Any) -> bool:
    """Return True only for a strict 40-character lowercase hex SHA."""
    return isinstance(value, str) and _has_no_newlines(value) and bool(SHA_RE.fullmatch(value))


def _is_valid_digest(value: Any) -> bool:
    """Return True only for a strict 64-character lowercase hex SHA-256 digest."""
    return isinstance(value, str) and _has_no_newlines(value) and bool(DIGEST_RE.fullmatch(value))


def _is_valid_repo(value: Any) -> bool:
    """Return True only for a clean exact owner/repo identifier without path traversal."""
    if not isinstance(value, str) or not _has_no_newlines(value):
        return False
    if value != value.strip() or not REPO_RE.fullmatch(value):
        return False
    owner, repo = value.split("/", 1)
    if owner in {".", ".."} or repo in {".", ".."}:
        return False
    return True


def _is_valid_app_slug(value: Any) -> bool:
    """Return True only for a non-empty valid GitHub App slug."""
    if not isinstance(value, str) or not _has_no_newlines(value):
        return False
    cleaned = value.strip().lower()
    return bool(cleaned) and bool(APP_SLUG_RE.fullmatch(cleaned))


def _validate_workflow_identity(value: Any) -> tuple[bool, str, str]:
    """Validate a strictly SHA-pinned GitHub Actions workflow reference."""
    if not isinstance(value, str) or not value or not _has_no_newlines(value):
        return (
            False,
            REASON_INCOMPLETE_BINDING_IDENTITY,
            "workflow_identity must be a non-empty string",
        )
    if value != value.strip():
        return (
            False,
            REASON_INCOMPLETE_BINDING_IDENTITY,
            "workflow_identity must not contain leading or trailing whitespace",
        )
    if "@" not in value:
        return (
            False,
            REASON_UNPINNED_WORKFLOW_IDENTITY,
            "workflow_identity must be pinned with @<40-char lowercase hex SHA>",
        )
    if value.count("@") != 1:
        return (
            False,
            REASON_INCOMPLETE_BINDING_IDENTITY,
            "workflow_identity must contain exactly one '@' ref separator",
        )
    wf_path, wf_ref = value.split("@", 1)
    if not _is_valid_sha(wf_ref):
        return (
            False,
            REASON_UNPINNED_WORKFLOW_IDENTITY,
            f"workflow_identity ref {wf_ref!r} must be a strict 40-char lowercase hex SHA",
        )
    if not WORKFLOW_PATH_RE.fullmatch(wf_path):
        return (
            False,
            REASON_INCOMPLETE_BINDING_IDENTITY,
            f"workflow_identity path {wf_path!r} is not a valid GitHub workflow path",
        )
    parts = wf_path.split("/")
    owner, repo, filename = parts[0], parts[1], parts[-1]
    if owner in {".", ".."} or repo in {".", ".."} or ".." in filename:
        return (
            False,
            REASON_INCOMPLETE_BINDING_IDENTITY,
            f"workflow_identity path {wf_path!r} contains disallowed traversal segments",
        )
    return True, "", ""


def _canonical_sha256(payload: list[Any]) -> str:
    """Compute SHA-256 hex digest over a canonical JSON array."""
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_artifact_digest(raw_bytes: bytes) -> str:
    """Compute the strict 64-char lowercase hex SHA-256 digest of raw artifact bytes."""
    if not isinstance(raw_bytes, bytes):
        raise TypeError("raw_bytes must be bytes")
    return hashlib.sha256(raw_bytes).hexdigest()


def compute_target_key(target: PublicationTarget) -> str:
    """Compute deterministic target key binding repo (lowercased), PR, SHAs, workflow, surface."""
    if not isinstance(target, PublicationTarget):
        raise TypeError("target must be a PublicationTarget")
    return _canonical_sha256(
        [
            _TARGET_KEY_DOMAIN,
            target.repository.strip().lower(),
            target.pr_number,
            target.base_sha,
            target.head_sha,
            target.workflow_identity,
            target.surface,
        ]
    )


def compute_idempotency_key(target: PublicationTarget) -> str:
    """Compute SHA-256 idempotency key over target coordinates plus artifact_digest."""
    if not isinstance(target, PublicationTarget):
        raise TypeError("target must be a PublicationTarget")
    return _canonical_sha256(
        [
            _IDEMPOTENCY_KEY_DOMAIN,
            target.repository.strip().lower(),
            target.pr_number,
            target.base_sha,
            target.head_sha,
            target.workflow_identity,
            target.surface,
            target.artifact_digest,
        ]
    )


def compute_binding_digest(target: PublicationTarget, snapshot: TrustedSnapshot) -> str:
    """Compute SHA-256 binding digest across run, snapshot observation, and target fields."""
    if not isinstance(target, PublicationTarget):
        raise TypeError("target must be a PublicationTarget")
    if not isinstance(snapshot, TrustedSnapshot):
        raise TypeError("snapshot must be a TrustedSnapshot")
    return _canonical_sha256(
        [
            _BINDING_DIGEST_DOMAIN,
            target.repository.strip().lower(),
            target.pr_number,
            target.base_sha,
            target.head_sha,
            target.workflow_identity,
            target.surface,
            target.artifact_digest,
            target.run_id,
            target.run_attempt,
            target.expected_publisher_app_slug.strip().lower(),
            snapshot.repository.strip().lower(),
            snapshot.pr_number,
            snapshot.base_sha,
            snapshot.head_sha,
            snapshot.installation_id,
            snapshot.observed_at_epoch,
        ]
    )


def _safe_compute_binding_digest(
    target: PublicationTarget, snapshot: TrustedSnapshot | None
) -> str:
    """Best-effort binding digest helper for rejected plans when snapshot may be partial."""
    if not isinstance(snapshot, TrustedSnapshot):
        return ""
    if (
        not isinstance(snapshot.repository, str)
        or not isinstance(snapshot.base_sha, str)
        or not isinstance(snapshot.head_sha, str)
        or not _is_strict_int(snapshot.pr_number)
        or not _is_strict_int(snapshot.observed_at_epoch)
        or not (snapshot.installation_id is None or _is_strict_int(snapshot.installation_id))
    ):
        return ""
    return compute_binding_digest(target, snapshot)


def _safe_surface(surface: Any) -> str:
    if isinstance(surface, str) and surface in ALLOWED_PUBLICATION_SURFACES:
        return surface
    return SURFACE_CHECK_RUN


def _reject(
    *,
    reason_code: str,
    reason_detail: str,
    surface: str = SURFACE_CHECK_RUN,
    target_key: str = "",
    idempotency_key: str = "",
    binding_digest: str = "",
    matched_record_id: str | None = None,
) -> PublicationDryRunPlan:
    return PublicationDryRunPlan(
        dry_run=True,
        allowed=False,
        action=ACTION_REJECT,
        reason_code=reason_code,
        reason_detail=reason_detail,
        target_key=target_key,
        idempotency_key=idempotency_key,
        binding_digest=binding_digest,
        matched_record_id=matched_record_id,
        surface=_safe_surface(surface),
        requires_live_recheck_before_future_write=True,
        non_approval_attestation=True,
        planned_conclusion=CONCLUSION_FAILURE,
    )


def _compute_planned_conclusion(allowed: bool, artifact: ReportArtifact | None) -> str:
    """Compute fail-closed check_run/plan conclusion: strictly 'success' or 'failure'."""
    if not allowed or artifact is None:
        return CONCLUSION_FAILURE
    provider_norm = (
        artifact.provider.strip().lower() if isinstance(artifact.provider, str) else ""
    )
    if (
        artifact.verdict == VERDICT_PASS
        and artifact.gate_passed is True
        and artifact.exact_head_verified is True
        and bool(provider_norm)
        and provider_norm not in NON_ENFORCING_PROVIDERS
    ):
        return CONCLUSION_SUCCESS
    return CONCLUSION_FAILURE


def _validate_target(target: PublicationTarget) -> tuple[bool, str, str]:
    """Validate Step 2 target binding coordinates strictly."""
    if not _is_valid_repo(target.repository):
        return (
            False,
            REASON_INCOMPLETE_BINDING_IDENTITY,
            f"Invalid repository identifier {target.repository!r}",
        )
    if not _is_strict_int(target.pr_number) or target.pr_number <= 0:
        return (
            False,
            REASON_INCOMPLETE_BINDING_IDENTITY,
            f"Invalid pull request number {target.pr_number!r}; expected positive int",
        )
    if not _is_valid_sha(target.base_sha):
        return (
            False,
            REASON_INCOMPLETE_BINDING_IDENTITY,
            f"Invalid base_sha {target.base_sha!r}; expected 40-char lowercase hex",
        )
    if not _is_valid_sha(target.head_sha):
        return (
            False,
            REASON_INCOMPLETE_BINDING_IDENTITY,
            f"Invalid head_sha {target.head_sha!r}; expected 40-char lowercase hex",
        )
    if target.base_sha == target.head_sha:
        return (
            False,
            REASON_INCOMPLETE_BINDING_IDENTITY,
            "head_sha must differ from base_sha (empty diff fails closed)",
        )
    if (
        not isinstance(target.surface, str)
        or target.surface not in ALLOWED_PUBLICATION_SURFACES
    ):
        return (
            False,
            REASON_INCOMPLETE_BINDING_IDENTITY,
            f"Unsupported publication surface {target.surface!r}; "
            f"expected one of {sorted(ALLOWED_PUBLICATION_SURFACES)}",
        )
    wf_ok, wf_code, wf_detail = _validate_workflow_identity(target.workflow_identity)
    if not wf_ok:
        return False, wf_code, wf_detail
    if not _is_strict_int(target.run_id) or target.run_id <= 0:
        return (
            False,
            REASON_INCOMPLETE_BINDING_IDENTITY,
            f"Invalid run_id {target.run_id!r}; expected positive int",
        )
    if not _is_strict_int(target.run_attempt) or target.run_attempt < 1:
        return (
            False,
            REASON_INCOMPLETE_BINDING_IDENTITY,
            f"Invalid run_attempt {target.run_attempt!r}; expected int >= 1",
        )
    if not _is_valid_digest(target.artifact_digest):
        return (
            False,
            REASON_INCOMPLETE_BINDING_IDENTITY,
            f"Invalid artifact_digest {target.artifact_digest!r}; expected 64-char lowercase hex",
        )
    if not _is_valid_app_slug(target.expected_publisher_app_slug):
        return (
            False,
            REASON_INCOMPLETE_BINDING_IDENTITY,
            f"Invalid expected_publisher_app_slug {target.expected_publisher_app_slug!r}",
        )
    return True, "", ""


def plan_publication(
    *,
    target: PublicationTarget,
    snapshot: TrustedSnapshot | None,
    artifact: ReportArtifact | None,
    now_epoch: int,
    existing_records: Sequence[ExistingPublicationRecord] = (),
    allow_draft: bool = False,
) -> PublicationDryRunPlan:
    """Produce a strictly dry-run, fail-closed ApprovaBot publication plan.

    Evaluates checks in deterministic fail-closed order:
      1. Publisher enabled flag
      2. Target identity completeness & workflow SHA pinning
      3. Trusted snapshot presence, bounds, freshness, and clock skew
      4. Snapshot trust (installation, allowlist, open state, draft, fork/cross-repo)
      5. Snapshot target binding (repository, PR number, head SHA, base SHA)
      6. ReportArtifact presence, target binding, and SHA-256 digest integrity
      7. ReportArtifact structural and semantic consistency
      8. Deduplication & run-attempt monotonicity across owned GitHub App records
    """
    if not isinstance(target, PublicationTarget):
        return _reject(
            reason_code=REASON_INCOMPLETE_BINDING_IDENTITY,
            reason_detail="target must be a PublicationTarget instance",
        )

    surface = _safe_surface(target.surface)

    # Step 1: Publisher disabled check (fail-closed default)
    if target.publisher_enabled is not True:
        return _reject(
            reason_code=REASON_PUBLISHER_DISABLED,
            reason_detail="Publisher is disabled (publisher_enabled must be explicitly True)",
            surface=surface,
        )

    # Step 2: Complete target identity and pinned workflow verification
    target_ok, target_code, target_detail = _validate_target(target)
    if not target_ok:
        return _reject(
            reason_code=target_code,
            reason_detail=target_detail,
            surface=surface,
        )

    target_key = compute_target_key(target)
    idempotency_key = compute_idempotency_key(target)
    binding_digest = _safe_compute_binding_digest(target, snapshot)

    # Step 3: Snapshot presence, bounds, freshness, and clock skew
    if snapshot is None or not isinstance(snapshot, TrustedSnapshot):
        return _reject(
            reason_code=REASON_STALE_TRUSTED_SNAPSHOT,
            reason_detail="Missing live TrustedSnapshot",
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest="",
        )
    if not _is_strict_int(now_epoch) or now_epoch <= 0:
        return _reject(
            reason_code=REASON_STALE_TRUSTED_SNAPSHOT,
            reason_detail=f"Invalid now_epoch {now_epoch!r}; expected positive int",
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )
    if not _is_strict_int(snapshot.observed_at_epoch) or snapshot.observed_at_epoch <= 0:
        return _reject(
            reason_code=REASON_STALE_TRUSTED_SNAPSHOT,
            reason_detail=(
                f"Invalid snapshot observed_at_epoch {snapshot.observed_at_epoch!r}; "
                "expected positive int"
            ),
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )
    if not _is_strict_int(snapshot.max_age_seconds) or not (
        MIN_SNAPSHOT_MAX_AGE_SECONDS <= snapshot.max_age_seconds <= MAX_SNAPSHOT_MAX_AGE_SECONDS
    ):
        return _reject(
            reason_code=REASON_STALE_TRUSTED_SNAPSHOT,
            reason_detail=(
                f"Invalid snapshot max_age_seconds {snapshot.max_age_seconds!r}; "
                f"must be within [{MIN_SNAPSHOT_MAX_AGE_SECONDS}, {MAX_SNAPSHOT_MAX_AGE_SECONDS}]"
            ),
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )
    age_seconds = now_epoch - snapshot.observed_at_epoch
    if age_seconds > snapshot.max_age_seconds:
        return _reject(
            reason_code=REASON_STALE_TRUSTED_SNAPSHOT,
            reason_detail=(
                f"TrustedSnapshot expired: age {age_seconds}s exceeds "
                f"max_age_seconds {snapshot.max_age_seconds}s"
            ),
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )
    future_skew_seconds = snapshot.observed_at_epoch - now_epoch
    if future_skew_seconds > MAX_FUTURE_CLOCK_SKEW_SECONDS:
        return _reject(
            reason_code=REASON_STALE_TRUSTED_SNAPSHOT,
            reason_detail=(
                f"TrustedSnapshot observed_at_epoch is {future_skew_seconds}s in the future "
                f"(exceeds {MAX_FUTURE_CLOCK_SKEW_SECONDS}s skew tolerance)"
            ),
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )

    # Step 4: Snapshot trust checks
    if snapshot.installation_active is not True:
        return _reject(
            reason_code=REASON_INSTALLATION_REVOKED,
            reason_detail="GitHub App installation is inactive or revoked",
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )
    if not _is_strict_int(snapshot.installation_id) or snapshot.installation_id <= 0:
        return _reject(
            reason_code=REASON_INSTALLATION_REVOKED,
            reason_detail=(
                f"Invalid installation_id {snapshot.installation_id!r}; "
                "positive integer installation_id required"
            ),
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )
    if (
        not isinstance(snapshot.allowed_repositories, (tuple, list, frozenset))
        or not snapshot.allowed_repositories
    ):
        return _reject(
            reason_code=REASON_REPOSITORY_NOT_ALLOWED,
            reason_detail="Repository allowlist is empty; failing closed",
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )
    allowed_repo_set = {
        entry.lower() for entry in snapshot.allowed_repositories if _is_valid_repo(entry)
    }
    if target.repository.lower() not in allowed_repo_set:
        return _reject(
            reason_code=REASON_REPOSITORY_NOT_ALLOWED,
            reason_detail=f"Repository {target.repository!r} is not in allowed_repositories",
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )
    if not isinstance(snapshot.state, str) or snapshot.state != "open":
        return _reject(
            reason_code=REASON_PR_NOT_OPEN,
            reason_detail=f"Pull request state is {snapshot.state!r}, expected 'open'",
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )
    allow_draft_flag = allow_draft is True
    if not isinstance(snapshot.draft, bool) or (snapshot.draft and not allow_draft_flag):
        return _reject(
            reason_code=REASON_DRAFT_PR,
            reason_detail="Draft pull requests are rejected unless allow_draft=True",
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )
    if (
        not isinstance(snapshot.head_repo_fork, bool)
        or not isinstance(snapshot.is_cross_repository, bool)
        or snapshot.head_repo_fork
        or snapshot.is_cross_repository
    ):
        return _reject(
            reason_code=REASON_UNTRUSTED_FORK_PR,
            reason_detail="Forked or cross-repository pull requests are not trusted for publication",
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )

    # Step 5: Snapshot target binding checks
    if (
        not _is_valid_repo(snapshot.repository)
        or snapshot.repository.lower() != target.repository.lower()
    ):
        return _reject(
            reason_code=REASON_SNAPSHOT_TARGET_MISMATCH,
            reason_detail=(
                f"Snapshot repository {snapshot.repository!r} does not match "
                f"target repository {target.repository!r}"
            ),
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )
    if not _is_strict_int(snapshot.pr_number) or snapshot.pr_number != target.pr_number:
        return _reject(
            reason_code=REASON_SNAPSHOT_TARGET_MISMATCH,
            reason_detail=(
                f"Snapshot PR #{snapshot.pr_number!r} does not match "
                f"target PR #{target.pr_number}"
            ),
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )
    if not _is_valid_sha(snapshot.head_sha) or snapshot.head_sha != target.head_sha:
        return _reject(
            reason_code=REASON_STALE_HEAD_SHA,
            reason_detail=(
                f"Snapshot head_sha {snapshot.head_sha!r} does not match "
                f"target head_sha {target.head_sha!r}"
            ),
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )
    if not _is_valid_sha(snapshot.base_sha) or snapshot.base_sha != target.base_sha:
        return _reject(
            reason_code=REASON_STALE_BASE_SHA,
            reason_detail=(
                f"Snapshot base_sha {snapshot.base_sha!r} does not match "
                f"target base_sha {target.base_sha!r}"
            ),
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )

    # Recompute canonical binding digest now that target + snapshot are fully validated
    binding_digest = compute_binding_digest(target, snapshot)

    # Step 6: ReportArtifact presence, target binding, and digest integrity
    if artifact is None or not isinstance(artifact, ReportArtifact):
        return _reject(
            reason_code=REASON_MISSING_REPORT_ARTIFACT,
            reason_detail="Missing ReportArtifact for publication planning",
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )
    if (
        not _is_valid_repo(artifact.repository)
        or artifact.repository.lower() != target.repository.lower()
        or not _is_strict_int(artifact.pr_number)
        or artifact.pr_number != target.pr_number
        or not _is_valid_sha(artifact.base_sha)
        or artifact.base_sha != target.base_sha
        or not _is_valid_sha(artifact.head_sha)
        or artifact.head_sha != target.head_sha
    ):
        return _reject(
            reason_code=REASON_ARTIFACT_BINDING_MISMATCH,
            reason_detail=(
                "ReportArtifact target fields (repository, pr_number, base_sha, head_sha) "
                "do not match PublicationTarget"
            ),
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )
    if (
        not _is_valid_digest(artifact.artifact_digest)
        or artifact.artifact_digest != target.artifact_digest
    ):
        return _reject(
            reason_code=REASON_ARTIFACT_DIGEST_MISMATCH,
            reason_detail=(
                f"ReportArtifact digest {artifact.artifact_digest!r} does not match "
                f"target artifact_digest {target.artifact_digest!r}"
            ),
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )
    if artifact.raw_payload_bytes is not None:
        if not isinstance(artifact.raw_payload_bytes, bytes):
            return _reject(
                reason_code=REASON_ARTIFACT_DIGEST_MISMATCH,
                reason_detail="ReportArtifact raw_payload_bytes must be bytes when provided",
                surface=surface,
                target_key=target_key,
                idempotency_key=idempotency_key,
                binding_digest=binding_digest,
            )
        actual_digest = compute_artifact_digest(artifact.raw_payload_bytes)
        if actual_digest != artifact.artifact_digest or actual_digest != target.artifact_digest:
            return _reject(
                reason_code=REASON_ARTIFACT_DIGEST_MISMATCH,
                reason_detail=(
                    f"SHA-256 of raw_payload_bytes ({actual_digest}) does not match "
                    f"declared artifact_digest ({target.artifact_digest})"
                ),
                surface=surface,
                target_key=target_key,
                idempotency_key=idempotency_key,
                binding_digest=binding_digest,
            )

    # Step 7: ReportArtifact structural & semantic consistency
    if not isinstance(artifact.verdict, str) or artifact.verdict not in VALID_VERDICTS:
        return _reject(
            reason_code=REASON_INVALID_REPORT_ARTIFACT,
            reason_detail=(
                f"Invalid artifact verdict {artifact.verdict!r}; "
                f"expected one of {sorted(VALID_VERDICTS)}"
            ),
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )
    if (
        not isinstance(artifact.reason_code, str)
        or not artifact.reason_code.strip()
        or not isinstance(artifact.provider, str)
        or not artifact.provider.strip()
        or not isinstance(artifact.model, str)
        or not isinstance(artifact.enforcement_mode, str)
        or artifact.enforcement_mode not in ALLOWED_MODES
        or not isinstance(artifact.gate_passed, bool)
        or not isinstance(artifact.exact_head_verified, bool)
        or not isinstance(artifact.reviewed_head_sha, str)
        or not isinstance(artifact.reviewed_base_sha, str)
        or not _is_strict_int(artifact.findings_count)
        or artifact.findings_count < 0
        or not _is_strict_int(artifact.blocking_count)
        or artifact.blocking_count < 0
    ):
        return _reject(
            reason_code=REASON_INVALID_REPORT_ARTIFACT,
            reason_detail="ReportArtifact contains invalid or out-of-range metadata fields",
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )

    provider_norm = artifact.provider.strip().lower()
    if artifact.blocking_count > artifact.findings_count:
        return _reject(
            reason_code=REASON_CONTRADICTORY_REPORT_VERDICT,
            reason_detail=(
                f"blocking_count ({artifact.blocking_count}) exceeds "
                f"findings_count ({artifact.findings_count})"
            ),
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )
    if provider_norm in NON_ENFORCING_PROVIDERS and (
        artifact.verdict == VERDICT_PASS or artifact.gate_passed is True
    ):
        return _reject(
            reason_code=REASON_CONTRADICTORY_REPORT_VERDICT,
            reason_detail=(
                f"Non-enforcing provider {provider_norm!r} cannot emit "
                "verdict='PASS' or gate_passed=True"
            ),
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
        )
    if artifact.verdict == VERDICT_PASS:
        if (
            artifact.gate_passed is not True
            or artifact.exact_head_verified is not True
            or artifact.blocking_count > 0
            or not _is_valid_sha(artifact.reviewed_head_sha)
            or artifact.reviewed_head_sha != target.head_sha
            or not _is_valid_sha(artifact.reviewed_base_sha)
            or artifact.reviewed_base_sha != target.base_sha
        ):
            return _reject(
                reason_code=REASON_CONTRADICTORY_REPORT_VERDICT,
                reason_detail=(
                    "PASS verdict requires gate_passed=True, exact_head_verified=True, "
                    "blocking_count=0, and exact reviewed_base_sha/reviewed_head_sha match"
                ),
                surface=surface,
                target_key=target_key,
                idempotency_key=idempotency_key,
                binding_digest=binding_digest,
            )
    elif artifact.verdict == VERDICT_FAIL:
        if artifact.gate_passed is True or artifact.reason_code.strip() == "APPROVED":
            return _reject(
                reason_code=REASON_CONTRADICTORY_REPORT_VERDICT,
                reason_detail="FAIL verdict cannot claim gate_passed=True or reason_code='APPROVED'",
                surface=surface,
                target_key=target_key,
                idempotency_key=idempotency_key,
                binding_digest=binding_digest,
            )

    # Step 8: Deduplication & run-attempt monotonicity across owned GitHub App records
    expected_slug_norm = target.expected_publisher_app_slug.strip().lower()
    owned_matching: list[ExistingPublicationRecord] = []
    if not isinstance(existing_records, (str, bytes)):
        for record in existing_records:
            if not isinstance(record, ExistingPublicationRecord):
                continue
            if record.performed_via_github_app is not True:
                continue
            if (
                not isinstance(record.publisher_app_slug, str)
                or record.publisher_app_slug.strip().lower() != expected_slug_norm
            ):
                continue
            if not isinstance(record.target_key, str) or record.target_key != target_key:
                continue
            if not isinstance(record.record_id, str) or not record.record_id.strip():
                continue
            if not _is_strict_int(record.run_attempt) or record.run_attempt < 1:
                continue
            owned_matching.append(record)

    planned_conclusion = _compute_planned_conclusion(True, artifact)

    if not owned_matching:
        return PublicationDryRunPlan(
            dry_run=True,
            allowed=True,
            action=ACTION_PLAN_CREATE,
            reason_code=REASON_PLAN_CREATE_NEW,
            reason_detail=(
                f"Dry-run plan ready to create new {surface} for "
                f"{target.repository}#{target.pr_number}@{target.head_sha[:12]}"
            ),
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
            matched_record_id=None,
            surface=surface,
            requires_live_recheck_before_future_write=True,
            non_approval_attestation=True,
            planned_conclusion=planned_conclusion,
        )

    newest_record = max(owned_matching, key=lambda rec: rec.run_attempt)
    if newest_record.run_attempt > target.run_attempt:
        return _reject(
            reason_code=REASON_STALE_RUN_ATTEMPT,
            reason_detail=(
                f"Existing owned record {newest_record.record_id!r} has newer "
                f"run_attempt={newest_record.run_attempt} than target run_attempt={target.run_attempt}"
            ),
            surface=surface,
            target_key=target_key,
            idempotency_key=idempotency_key,
            binding_digest=binding_digest,
            matched_record_id=newest_record.record_id,
        )

    for rec in owned_matching:
        if (
            rec.run_attempt == newest_record.run_attempt
            and isinstance(rec.idempotency_key, str)
            and rec.idempotency_key == idempotency_key
            and isinstance(rec.artifact_digest, str)
            and rec.artifact_digest == target.artifact_digest
        ):
            return PublicationDryRunPlan(
                dry_run=True,
                allowed=True,
                action=ACTION_PLAN_NOOP_DUPLICATE,
                reason_code=REASON_DUPLICATE_RETRY_SKIPPED,
                reason_detail=(
                    f"Existing owned record {rec.record_id!r} already matches "
                    "target_key and artifact_digest; skipping duplicate retry"
                ),
                target_key=target_key,
                idempotency_key=idempotency_key,
                binding_digest=binding_digest,
                matched_record_id=rec.record_id,
                surface=surface,
                requires_live_recheck_before_future_write=True,
                non_approval_attestation=True,
                planned_conclusion=planned_conclusion,
            )

    return PublicationDryRunPlan(
        dry_run=True,
        allowed=True,
        action=ACTION_PLAN_UPDATE,
        reason_code=REASON_PLAN_UPDATE_EXISTING,
        reason_detail=(
            f"Dry-run plan ready to update existing owned record {newest_record.record_id!r} "
            f"for {target.repository}#{target.pr_number}@{target.head_sha[:12]}"
        ),
        target_key=target_key,
        idempotency_key=idempotency_key,
        binding_digest=binding_digest,
        matched_record_id=newest_record.record_id,
        surface=surface,
        requires_live_recheck_before_future_write=True,
        non_approval_attestation=True,
        planned_conclusion=planned_conclusion,
    )


def serialize_dry_run_plan(plan: PublicationDryRunPlan) -> dict[str, Any]:
    """Serialize a PublicationDryRunPlan into a pure JSON-serializable audit dictionary."""
    if not isinstance(plan, PublicationDryRunPlan):
        raise TypeError("plan must be a PublicationDryRunPlan")
    if plan.dry_run is not True:
        raise ValueError("Refusing to serialize non-dry-run publication plan")
    return {
        "schema_version": DRY_RUN_PLAN_SCHEMA_VERSION,
        "dry_run": plan.dry_run,
        "allowed": plan.allowed,
        "action": plan.action,
        "reason_code": plan.reason_code,
        "reason_detail": plan.reason_detail,
        "target_key": plan.target_key,
        "idempotency_key": plan.idempotency_key,
        "binding_digest": plan.binding_digest,
        "matched_record_id": plan.matched_record_id,
        "surface": plan.surface,
        "requires_live_recheck_before_future_write": (
            plan.requires_live_recheck_before_future_write
        ),
        "non_approval_attestation": plan.non_approval_attestation,
        "planned_conclusion": plan.planned_conclusion,
    }

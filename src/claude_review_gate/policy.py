"""Fail-closed trust policy, preflight, and gate evaluation logic."""

from __future__ import annotations

from typing import Any

from .models import (
    ALLOWED_EVENTS,
    ALLOWED_MODES,
    ALLOWED_OPT_IN_MODES,
    ALLOWED_PR_ACTIONS,
    ALLOWED_PROVIDERS,
    MAX_TRUSTED_ASSOCIATIONS,
    REPO_RE,
    SHA_RE,
    VERDICT_FAIL,
    VERDICT_PASS,
    GateConfig,
    GateDecision,
    PreflightResult,
    PullRequestContext,
)


def is_valid_sha(value: str | None) -> bool:
    """Return True only for a strict 40-character lowercase hex SHA."""
    return isinstance(value, str) and bool(SHA_RE.fullmatch(value))


def parse_allowed_associations(raw: str) -> tuple[str, ...]:
    """Parse a comma-separated list of GitHub author_association strings."""
    if not isinstance(raw, str):
        return ()
    parts: list[str] = []
    for item in raw.split(","):
        cleaned = item.strip().upper()
        if cleaned and cleaned not in parts:
            parts.append(cleaned)
    return tuple(parts)


def validate_config(config: GateConfig) -> tuple[bool, str, str]:
    """Validate gate configuration; fail closed on any invalid or unsafe value."""
    if config.mode not in ALLOWED_MODES:
        return (
            False,
            "INVALID_CONFIG",
            f"Unsupported mode {config.mode!r}; expected one of {sorted(ALLOWED_MODES)}",
        )
    if config.opt_in_mode not in ALLOWED_OPT_IN_MODES:
        return (
            False,
            "INVALID_CONFIG",
            f"Unsupported opt_in_mode {config.opt_in_mode!r}",
        )
    if config.opt_in_mode == "label" and not config.opt_in_label.strip():
        return (
            False,
            "INVALID_CONFIG",
            "opt_in_label must be non-empty when opt_in_mode is 'label'",
        )
    if config.provider not in ALLOWED_PROVIDERS:
        return (
            False,
            "INVALID_CONFIG",
            f"Unsupported provider {config.provider!r}",
        )
    if not isinstance(config.model, str) or not config.model.strip():
        return False, "INVALID_CONFIG", "model must be a non-empty string"
    if not (1024 <= config.max_diff_bytes <= 500_000):
        return (
            False,
            "INVALID_CONFIG",
            f"max_diff_bytes ({config.max_diff_bytes}) must be within [1024, 500000]",
        )
    if not (1 <= config.max_files <= 200):
        return (
            False,
            "INVALID_CONFIG",
            f"max_files ({config.max_files}) must be within [1, 200]",
        )
    if not config.allowed_associations:
        return False, "INVALID_CONFIG", "allowed_associations must not be empty"
    disallowed = set(config.allowed_associations) - MAX_TRUSTED_ASSOCIATIONS
    if disallowed:
        return (
            False,
            "INVALID_CONFIG",
            f"Disallowed author associations in config: {sorted(disallowed)}",
        )
    return True, "VALID", "Configuration is valid"


def _extract_repo_info(obj: Any) -> tuple[str, int | None, bool]:
    """Extract (full_name, repo_id, fork_flag) safely with fail-closed defaults."""
    if not isinstance(obj, dict):
        return "", None, True
    repo = obj.get("repo")
    if not isinstance(repo, dict):
        return "", None, True
    full_name = str(repo.get("full_name") or "").strip()
    raw_id = repo.get("id")
    repo_id = raw_id if isinstance(raw_id, int) and not isinstance(raw_id, bool) else None
    raw_fork = repo.get("fork")
    fork_flag = raw_fork if isinstance(raw_fork, bool) else True
    return full_name, repo_id, fork_flag


def _extract_labels(raw_labels: Any) -> tuple[str, ...]:
    """Extract label names safely from GitHub PR JSON."""
    if not isinstance(raw_labels, list):
        return ()
    names: list[str] = []
    for item in raw_labels:
        if isinstance(item, dict):
            name = item.get("name")
            if isinstance(name, str) and name:
                names.append(name)
        elif isinstance(item, str) and item:
            names.append(item)
    return tuple(names)


def _extract_sha(ref_obj: Any) -> str:
    """Extract commit SHA from head/base ref dict."""
    if not isinstance(ref_obj, dict):
        return ""
    sha = ref_obj.get("sha")
    return sha.strip() if isinstance(sha, str) else ""


def _parse_pr_dict(
    event_name: str, action: str, repository: str, pr: dict[str, Any]
) -> PullRequestContext:
    """Normalize a GitHub PR payload dict into PullRequestContext."""
    raw_number = pr.get("number")
    pr_number = raw_number if isinstance(raw_number, int) and not isinstance(raw_number, bool) else 0
    state = str(pr.get("state") or "").strip().lower()
    raw_draft = pr.get("draft")
    draft = raw_draft if isinstance(raw_draft, bool) else True

    head_obj = pr.get("head")
    base_obj = pr.get("base")
    head_sha = _extract_sha(head_obj)
    base_sha = _extract_sha(base_obj)

    head_name, head_id, head_fork = _extract_repo_info(head_obj)
    base_name, base_id, _ = _extract_repo_info(base_obj)

    cross_repo_raw = pr.get("head_repo_cross_repository")
    if isinstance(cross_repo_raw, bool):
        is_cross_repo = cross_repo_raw
    else:
        is_cross_repo = not (
            head_name
            and base_name
            and head_name.lower() == base_name.lower()
            and not head_fork
        )

    user_obj = pr.get("user")
    author_login = ""
    if isinstance(user_obj, dict) and isinstance(user_obj.get("login"), str):
        author_login = user_obj["login"].strip()

    author_association = str(pr.get("author_association") or "NONE").strip().upper()
    labels = _extract_labels(pr.get("labels"))
    title = str(pr.get("title") or "")
    body = str(pr.get("body") or "")

    return PullRequestContext(
        event_name=event_name.strip(),
        action=action.strip(),
        repository=repository.strip(),
        pr_number=pr_number,
        state=state,
        draft=draft,
        head_sha=head_sha,
        base_sha=base_sha,
        head_repo_full_name=head_name,
        head_repo_id=head_id,
        head_repo_fork=head_fork,
        base_repo_full_name=base_name,
        base_repo_id=base_id,
        is_cross_repository=is_cross_repo,
        author_login=author_login,
        author_association=author_association,
        labels=labels,
        title=title,
        body=body,
    )


def context_from_github_event(
    event_name: str, repository: str, payload: dict[str, Any]
) -> PullRequestContext:
    """Build PullRequestContext from a GitHub Actions event payload."""
    if not isinstance(payload, dict):
        payload = {}
    action = str(payload.get("action") or "").strip()
    pr = payload.get("pull_request")
    if not isinstance(pr, dict):
        pr = {}
    return _parse_pr_dict(event_name=event_name, action=action, repository=repository, pr=pr)


def context_from_live_pr(
    event_ctx: PullRequestContext, live_pr: dict[str, Any]
) -> PullRequestContext:
    """Refresh PullRequestContext from a live GitHub REST API PR response."""
    if not isinstance(live_pr, dict):
        live_pr = {}
    return _parse_pr_dict(
        event_name=event_ctx.event_name,
        action=event_ctx.action,
        repository=event_ctx.repository,
        pr=live_pr,
    )


def _preflight_fail(
    ctx: PullRequestContext,
    config: GateConfig,
    reason_code: str,
    reason_detail: str,
    *,
    config_valid: bool = True,
) -> PreflightResult:
    return PreflightResult(
        eligible=False,
        reason_code=reason_code,
        reason_detail=reason_detail,
        mode=config.mode,
        head_sha=ctx.head_sha,
        base_sha=ctx.base_sha,
        pr_number=ctx.pr_number,
        repository=ctx.repository,
        config_valid=config_valid,
    )


def evaluate_preflight(ctx: PullRequestContext, config: GateConfig) -> PreflightResult:
    """Evaluate strict fail-closed preflight eligibility for a pull request."""
    cfg_ok, cfg_code, cfg_detail = validate_config(config)
    if not cfg_ok:
        return _preflight_fail(ctx, config, cfg_code, cfg_detail, config_valid=False)

    if ctx.event_name not in ALLOWED_EVENTS:
        return _preflight_fail(
            ctx,
            config,
            "UNTRUSTED_EVENT",
            f"Event {ctx.event_name!r} is not allowed; only {sorted(ALLOWED_EVENTS)} permitted",
        )

    if ctx.action not in ALLOWED_PR_ACTIONS:
        return _preflight_fail(
            ctx,
            config,
            "UNTRUSTED_ACTION",
            f"PR action {ctx.action!r} is not in allowed actions {sorted(ALLOWED_PR_ACTIONS)}",
        )

    if not REPO_RE.fullmatch(ctx.repository):
        return _preflight_fail(
            ctx,
            config,
            "UNTRUSTED_REPO_MISMATCH",
            f"Invalid repository identifier {ctx.repository!r}",
        )

    if not is_valid_sha(ctx.head_sha):
        return _preflight_fail(
            ctx,
            config,
            "INVALID_HEAD_SHA",
            f"Invalid head SHA {ctx.head_sha!r}",
        )

    if not is_valid_sha(ctx.base_sha):
        return _preflight_fail(
            ctx,
            config,
            "INVALID_BASE_SHA",
            f"Invalid base SHA {ctx.base_sha!r}",
        )

    if ctx.pr_number <= 0:
        return _preflight_fail(
            ctx,
            config,
            "INVALID_CONFIG",
            f"Invalid pull request number: {ctx.pr_number}",
        )

    if ctx.state != "open":
        return _preflight_fail(
            ctx,
            config,
            "PR_NOT_OPEN",
            f"Pull request state is {ctx.state!r}, expected 'open'",
        )

    if ctx.draft and not config.allow_draft:
        return _preflight_fail(
            ctx,
            config,
            "DRAFT_PR",
            "Draft pull requests are excluded unless allow_draft is true",
        )

    if ctx.head_repo_fork or ctx.is_cross_repository:
        return _preflight_fail(
            ctx,
            config,
            "UNTRUSTED_FORK_PR",
            "Cross-repository or forked pull requests are not eligible for automated review",
        )

    repo_lower = ctx.repository.lower()
    head_lower = ctx.head_repo_full_name.lower()
    base_lower = ctx.base_repo_full_name.lower()
    if not head_lower or not base_lower or head_lower != repo_lower or base_lower != repo_lower:
        return _preflight_fail(
            ctx,
            config,
            "UNTRUSTED_REPO_MISMATCH",
            (
                f"Repository mismatch: repo={ctx.repository!r}, "
                f"head={ctx.head_repo_full_name!r}, base={ctx.base_repo_full_name!r}"
            ),
        )

    if ctx.head_repo_id is not None or ctx.base_repo_id is not None:
        if ctx.head_repo_id is None or ctx.base_repo_id is None or ctx.head_repo_id != ctx.base_repo_id:
            return _preflight_fail(
                ctx,
                config,
                "UNTRUSTED_REPO_MISMATCH",
                f"Repository ID mismatch: head={ctx.head_repo_id}, base={ctx.base_repo_id}",
            )

    if (
        ctx.author_association not in config.allowed_associations
        or ctx.author_association not in MAX_TRUSTED_ASSOCIATIONS
    ):
        return _preflight_fail(
            ctx,
            config,
            "UNTRUSTED_AUTHOR_ASSOCIATION",
            f"Author association {ctx.author_association!r} is not trusted",
        )

    if config.opt_in_mode == "label" and config.opt_in_label not in ctx.labels:
        return _preflight_fail(
            ctx,
            config,
            "OPT_IN_MISSING",
            f"Required opt-in label {config.opt_in_label!r} is not present on PR #{ctx.pr_number}",
        )

    return PreflightResult(
        eligible=True,
        reason_code="ELIGIBLE",
        reason_detail=f"PR #{ctx.pr_number} on {ctx.head_sha} is eligible for read-only review",
        mode=config.mode,
        head_sha=ctx.head_sha,
        base_sha=ctx.base_sha,
        pr_number=ctx.pr_number,
        repository=ctx.repository,
        config_valid=True,
    )


def evaluate_gate(
    *,
    mode: str,
    preflight_result: str,
    preflight_eligible: bool,
    preflight_reason_code: str,
    expected_head_sha: str,
    review_result: str,
    review_verdict: str,
    review_reason_code: str,
    reviewed_head_sha: str,
    exact_head_verified: bool,
    blocking_count: int = 0,
) -> GateDecision:
    """Compute final fail-closed gate verdict and exit code."""
    if mode not in ALLOWED_MODES:
        return GateDecision(
            verdict=VERDICT_FAIL,
            reason_code="INVALID_CONFIG",
            reason_detail=f"Invalid gate enforcement mode {mode!r}; failing closed",
            enforcement_mode=mode,
            exit_code=1,
            gate_passed=False,
            reviewed_head_sha=reviewed_head_sha,
            expected_head_sha=expected_head_sha,
        )

    verdict = VERDICT_FAIL
    reason_code = "UPSTREAM_JOB_FAILED"
    reason_detail = "Gate failed closed due to unverified or failing upstream state"

    if preflight_result != "success":
        reason_code = "UPSTREAM_JOB_FAILED"
        reason_detail = f"Preflight job did not succeed (result={preflight_result!r})"
    elif not preflight_eligible:
        reason_code = preflight_reason_code or "PREFLIGHT_REJECTED"
        reason_detail = f"Preflight marked PR ineligible ({reason_code})"
    elif not is_valid_sha(expected_head_sha):
        reason_code = "INVALID_HEAD_SHA"
        reason_detail = f"Expected head SHA is invalid: {expected_head_sha!r}"
    elif review_result == "skipped":
        reason_code = "UPSTREAM_JOB_SKIPPED"
        reason_detail = "Review job was skipped despite preflight eligibility"
    elif review_result != "success":
        reason_code = "UPSTREAM_JOB_FAILED"
        reason_detail = f"Review job did not succeed (result={review_result!r})"
    elif review_verdict == VERDICT_FAIL:
        reason_code = review_reason_code or "CHANGES_REQUESTED"
        reason_detail = f"Review failed closed with reason {reason_code}"
    elif review_verdict != VERDICT_PASS:
        reason_code = "MALFORMED_VERDICT"
        reason_detail = f"Unrecognized review verdict {review_verdict!r}"
    elif not exact_head_verified or not is_valid_sha(reviewed_head_sha) or reviewed_head_sha != expected_head_sha:
        reason_code = "HEAD_SHA_MISMATCH_VERDICT"
        reason_detail = (
            f"Reviewed head SHA {reviewed_head_sha!r} does not match expected "
            f"{expected_head_sha!r} (verified={exact_head_verified})"
        )
    elif blocking_count > 0:
        reason_code = "BLOCKING_FINDINGS"
        reason_detail = f"Review reported {blocking_count} blocking finding(s)"
    else:
        verdict = VERDICT_PASS
        reason_code = review_reason_code or "APPROVED"
        reason_detail = f"Strict exact-head defensive review passed for {expected_head_sha}"

    gate_passed = verdict == VERDICT_PASS
    exit_code = 0 if mode == "report-only" else (0 if gate_passed else 1)

    return GateDecision(
        verdict=verdict,
        reason_code=reason_code,
        reason_detail=reason_detail,
        enforcement_mode=mode,
        exit_code=exit_code,
        gate_passed=gate_passed,
        reviewed_head_sha=reviewed_head_sha,
        expected_head_sha=expected_head_sha,
    )

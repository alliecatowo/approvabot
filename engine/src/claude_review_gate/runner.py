"""Workflow step runners (preflight, review, gate, publish-comment) and safe GitHub output helpers."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .comment import GitHubCommentClient, publish_deduped_comment
from .github_api import GitHubAPIError, GitHubReadOnlyClient
from .models import (
    BLOCKING_SEVERITIES,
    COMMENT_PAYLOAD_SCHEMA_VERSION,
    VERDICT_FAIL,
    VERDICT_PASS,
    CommentPayload,
    CommentPublishResult,
    GateConfig,
    GateDecision,
    PreflightResult,
    PullRequestContext,
    ReviewVerdict,
)
from .policy import (
    context_from_github_event,
    context_from_live_pr,
    evaluate_gate,
    evaluate_preflight,
    is_valid_sha,
    validate_config,
)
from .prompts import build_system_prompt, build_user_prompt
from .provider import (
    CREDENTIAL_KIND_API_KEY,
    CREDENTIAL_KIND_WIF,
    CredentialSource,
    DEFAULT_REGISTRY,
    ProviderRegistry,
    ReviewProvider,
    ReviewRequest,
    create_provider,
    select_credential_source,
)
from .sanitize import (
    decode_comment_payload,
    encode_comment_payload,
    format_gate_summary,
    format_preflight_summary,
    format_review_summary,
    sanitize_markdown_text,
    validate_comment_payload,
)
from .verdict import parse_and_validate_verdict

_OUTPUT_KEY_RE = re.compile(r"^[a-z0-9_]+$")


def write_github_output(output_path: str | None, values: dict[str, str]) -> None:
    """Safely append single-line key=value pairs to GITHUB_OUTPUT."""
    if not output_path:
        return
    lines: list[str] = []
    for key, raw_val in values.items():
        if not _OUTPUT_KEY_RE.fullmatch(key):
            raise ValueError(f"Unsafe GITHUB_OUTPUT key: {key!r}")
        val = str(raw_val)
        if "\n" in val or "\r" in val:
            raise ValueError(f"Newline rejected in GITHUB_OUTPUT value for key {key!r}")
        lines.append(f"{key}={val}\n")

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.writelines(lines)


def append_step_summary(summary_path: str | None, markdown: str) -> None:
    """Append markdown report to GITHUB_STEP_SUMMARY when configured."""
    if not summary_path:
        return
    path = Path(summary_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(markdown.rstrip() + "\n\n")


def load_event_payload(event_path: str) -> dict[str, Any]:
    """Load GitHub Actions event JSON safely."""
    raw = Path(event_path).read_text(encoding="utf-8")
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("GitHub event payload must be a JSON object")
    return parsed


def run_preflight(
    *,
    event_name: str,
    repository: str,
    event_payload: dict[str, Any],
    config: GateConfig,
    registry: ProviderRegistry | None = None,
) -> tuple[PreflightResult, PullRequestContext]:
    """Evaluate preflight eligibility from the GitHub event payload."""
    ctx = context_from_github_event(event_name, repository, event_payload)
    result = evaluate_preflight(ctx, config, registry=registry)
    return result, ctx


def _fail_review(
    *,
    reason_code: str,
    reason_detail: str,
    ctx: PullRequestContext,
    config: GateConfig,
    reviewed_head_sha: str = "",
    provider_name: str | None = None,
) -> ReviewVerdict:
    return ReviewVerdict(
        verdict=VERDICT_FAIL,
        reason_code=reason_code,
        reason_detail=reason_detail,
        reviewed_head_sha=reviewed_head_sha,
        base_sha=ctx.base_sha,
        repository=ctx.repository,
        pr_number=ctx.pr_number,
        summary=reason_detail,
        findings=(),
        provider=provider_name if provider_name is not None else config.provider,
        model=config.model,
        exact_head_verified=False,
    )


def run_review(
    *,
    event_name: str,
    repository: str,
    event_payload: dict[str, Any],
    config: GateConfig,
    github_client: GitHubReadOnlyClient,
    provider: ReviewProvider | None = None,
    anthropic_api_key: str = "",
    anthropic_auth: str = CREDENTIAL_KIND_API_KEY,
    wif_source: CredentialSource | None = None,
    registry: ProviderRegistry | None = None,
) -> ReviewVerdict:
    """Execute read-only, exact-head review with full diff coverage & pre/post TOCTOU checks."""
    active_registry = registry or DEFAULT_REGISTRY
    event_ctx = context_from_github_event(event_name, repository, event_payload)

    cfg_ok, cfg_code, cfg_detail = validate_config(config, registry=active_registry)
    if not cfg_ok:
        return _fail_review(
            reason_code=cfg_code,
            reason_detail=cfg_detail,
            ctx=event_ctx,
            config=config,
        )

    event_preflight = evaluate_preflight(event_ctx, config, registry=active_registry)
    if not event_preflight.eligible:
        return _fail_review(
            reason_code=event_preflight.reason_code,
            reason_detail=event_preflight.reason_detail,
            ctx=event_ctx,
            config=config,
        )

    # The WIF pilot is report-only and cannot be routed through a custom provider or registry.
    if anthropic_auth != CREDENTIAL_KIND_API_KEY or wif_source is not None:
        if (
            anthropic_auth != CREDENTIAL_KIND_WIF
            or config.provider != "anthropic"
            or config.mode != "report-only"
            or anthropic_api_key
            or provider is not None
            or registry is not None
            or wif_source is None
            or getattr(wif_source, "kind", None) != CREDENTIAL_KIND_WIF
            or not callable(getattr(wif_source, "resolve_bearer", None))
        ):
            return _fail_review(
                reason_code="PROVIDER_NOT_CONFIGURED",
                reason_detail="Invalid or ambiguous WIF configuration; no credential fallback",
                ctx=event_ctx,
                config=config,
            )

    # Fetch live PR state before diffing/reviewing to guard against stale event metadata.
    try:
        live_pr_before = github_client.get_pull_request(event_ctx.repository, event_ctx.pr_number)
    except GitHubAPIError as exc:
        return _fail_review(
            reason_code="GITHUB_API_ERROR",
            reason_detail=str(exc),
            ctx=event_ctx,
            config=config,
        )

    live_ctx_before = context_from_live_pr(event_ctx, live_pr_before)
    live_preflight = evaluate_preflight(live_ctx_before, config, registry=active_registry)
    if not live_preflight.eligible:
        return _fail_review(
            reason_code=live_preflight.reason_code,
            reason_detail=live_preflight.reason_detail,
            ctx=live_ctx_before,
            config=config,
        )

    if live_ctx_before.head_sha != event_ctx.head_sha:
        return _fail_review(
            reason_code="HEAD_SHA_MISMATCH_PRE",
            reason_detail=(
                f"Live PR head SHA ({live_ctx_before.head_sha}) differs from "
                f"event head SHA ({event_ctx.head_sha}); failing closed"
            ),
            ctx=live_ctx_before,
            config=config,
        )

    if live_ctx_before.base_sha != event_ctx.base_sha:
        return _fail_review(
            reason_code="BASE_SHA_MISMATCH_PRE",
            reason_detail=(
                f"Live PR base SHA ({live_ctx_before.base_sha}) differs from "
                f"event base SHA ({event_ctx.base_sha}); failing closed"
            ),
            ctx=live_ctx_before,
            config=config,
        )

    if anthropic_auth == CREDENTIAL_KIND_WIF:
        active_provider = create_provider(
            config.provider,
            credential_source=select_credential_source(anthropic_auth, wif_source=wif_source),
        )
    else:
        active_provider = provider or create_provider(
            config.provider, api_key=anthropic_api_key, registry=active_registry
        )

    # Short-circuit disabled provider before touching compare diff or secrets.
    if config.provider == "none" or active_provider.name == "none":
        resp = active_provider.review(
            ReviewRequest(
                system_prompt="",
                user_prompt="",
                expected_head_sha=live_ctx_before.head_sha,
                model=config.model,
            )
        )
        return _fail_review(
            reason_code=resp.reason_code,
            reason_detail=resp.reason_detail,
            ctx=live_ctx_before,
            config=config,
            provider_name=active_provider.name,
        )

    # Defense-in-depth: never permit non-enforcement-capable providers in enforce mode.
    if config.mode == "enforce" and not active_provider.capabilities.enforcement_capable:
        code = (
            "MOCK_PROVIDER_FORBIDDEN_IN_ENFORCE"
            if active_provider.name == "mock"
            else "PROVIDER_NOT_ENFORCEMENT_CAPABLE"
        )
        return _fail_review(
            reason_code=code,
            reason_detail=f"Provider {active_provider.name!r} cannot run in 'enforce' mode",
            ctx=live_ctx_before,
            config=config,
            provider_name=active_provider.name,
        )

    # Fetch bounded, full-coverage immutable diff between base_sha and head_sha.
    try:
        diff_bundle, diff_code, diff_detail = github_client.get_compare_diff(
            live_ctx_before.repository,
            live_ctx_before.base_sha,
            live_ctx_before.head_sha,
            max_files=config.max_files,
            max_diff_bytes=config.max_diff_bytes,
            expected_changed_files=live_ctx_before.changed_files,
            expected_additions=live_ctx_before.additions,
            expected_deletions=live_ctx_before.deletions,
        )
    except GitHubAPIError as exc:
        return _fail_review(
            reason_code="GITHUB_API_ERROR",
            reason_detail=str(exc),
            ctx=live_ctx_before,
            config=config,
            provider_name=active_provider.name,
        )

    if diff_bundle is None:
        return _fail_review(
            reason_code=diff_code,
            reason_detail=diff_detail,
            ctx=live_ctx_before,
            config=config,
            provider_name=active_provider.name,
        )

    system_prompt = build_system_prompt()
    user_prompt = build_user_prompt(live_ctx_before, diff_bundle)
    provider_resp = active_provider.review(
        ReviewRequest(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            expected_head_sha=live_ctx_before.head_sha,
            model=config.model,
        )
    )
    if not provider_resp.ok:
        return _fail_review(
            reason_code=provider_resp.reason_code,
            reason_detail=provider_resp.reason_detail,
            ctx=live_ctx_before,
            config=config,
            provider_name=active_provider.name,
        )

    if (
        active_provider.capabilities.requires_model
        and provider_resp.model
        and provider_resp.model.strip() != config.model.strip()
    ):
        return _fail_review(
            reason_code="MODEL_MISMATCH",
            reason_detail=(
                f"Provider returned model {provider_resp.model!r}, expected {config.model!r}"
            ),
            ctx=live_ctx_before,
            config=config,
            provider_name=active_provider.name,
        )

    verdict = parse_and_validate_verdict(
        provider_resp.raw_text,
        expected_head_sha=live_ctx_before.head_sha,
        expected_base_sha=live_ctx_before.base_sha,
        repository=live_ctx_before.repository,
        pr_number=live_ctx_before.pr_number,
        provider=active_provider.name,
        model=config.model,
        diff_bundle=diff_bundle,
    )

    # Post-review TOCTOU check: re-fetch live PR metadata and verify exact head/base/eligibility.
    try:
        live_pr_after = github_client.get_pull_request(event_ctx.repository, event_ctx.pr_number)
    except GitHubAPIError as exc:
        return _fail_review(
            reason_code="GITHUB_API_ERROR",
            reason_detail=f"Post-review head SHA verification failed: {exc}",
            ctx=live_ctx_before,
            config=config,
            reviewed_head_sha=verdict.reviewed_head_sha,
            provider_name=active_provider.name,
        )

    live_ctx_after = context_from_live_pr(event_ctx, live_pr_after)
    if live_ctx_after.head_sha != event_ctx.head_sha:
        return _fail_review(
            reason_code="HEAD_SHA_MISMATCH_POST",
            reason_detail=(
                f"PR head SHA changed during review: expected {event_ctx.head_sha}, "
                f"observed {live_ctx_after.head_sha}"
            ),
            ctx=live_ctx_after,
            config=config,
            reviewed_head_sha=verdict.reviewed_head_sha,
            provider_name=active_provider.name,
        )

    if live_ctx_after.base_sha != event_ctx.base_sha:
        return _fail_review(
            reason_code="BASE_SHA_MISMATCH_POST",
            reason_detail=(
                f"PR base SHA changed during review: expected {event_ctx.base_sha}, "
                f"observed {live_ctx_after.base_sha}"
            ),
            ctx=live_ctx_after,
            config=config,
            reviewed_head_sha=verdict.reviewed_head_sha,
            provider_name=active_provider.name,
        )

    live_preflight_after = evaluate_preflight(live_ctx_after, config, registry=active_registry)
    if not live_preflight_after.eligible:
        return _fail_review(
            reason_code=live_preflight_after.reason_code,
            reason_detail=(
                f"PR eligibility changed during review: {live_preflight_after.reason_detail}"
            ),
            ctx=live_ctx_after,
            config=config,
            reviewed_head_sha=verdict.reviewed_head_sha,
            provider_name=active_provider.name,
        )

    return verdict


def build_review_comment_payload_b64(
    verdict: ReviewVerdict,
    *,
    expected_head_sha: str,
    expected_base_sha: str = "",
    enforcement_mode: str,
) -> str:
    """Encode a sanitized, bounded comment payload from a ReviewVerdict."""
    resolved_base_sha = expected_base_sha.strip() or verdict.base_sha.strip()
    if (
        not is_valid_sha(expected_head_sha)
        or not is_valid_sha(resolved_base_sha)
        or expected_head_sha == resolved_base_sha
        or verdict.pr_number <= 0
        or not verdict.repository
    ):
        return ""
    payload = CommentPayload(
        schema_version=COMMENT_PAYLOAD_SCHEMA_VERSION,
        repository=verdict.repository,
        pr_number=verdict.pr_number,
        expected_head_sha=expected_head_sha,
        reviewed_head_sha=verdict.reviewed_head_sha,
        expected_base_sha=resolved_base_sha,
        reviewed_base_sha=verdict.base_sha if verdict.exact_head_verified else "",
        verdict=verdict.verdict,
        reason_code=verdict.reason_code,
        enforcement_mode=enforcement_mode,
        gate_passed=False,  # Authoritative gate_passed is finalized only by the gate job.
        provider=verdict.provider,
        model=verdict.model,
        blocking_count=verdict.blocking_count,
        total_findings=len(verdict.findings),
        deduplicated_count=verdict.deduplicated_count,
        summary=verdict.summary,
        findings=verdict.findings,
    )
    return encode_comment_payload(payload)


def finalize_gate_comment_payload_b64(
    *,
    decision: GateDecision,
    preflight_eligible: bool,
    repository: str,
    pr_number: int,
    review_comment_payload_b64: str = "",
) -> str:
    """Produce final gate-bound sanitized comment payload (empty for ineligible/untrusted PRs)."""
    if (
        not preflight_eligible
        or not is_valid_sha(decision.expected_head_sha)
        or not is_valid_sha(decision.expected_base_sha)
        or decision.expected_head_sha == decision.expected_base_sha
    ):
        return ""
    if not repository.strip() or pr_number <= 0:
        return ""

    findings = ()
    blocking_count = 0
    total_findings = 0
    deduplicated_count = 0
    summary = decision.reason_detail

    if review_comment_payload_b64.strip():
        try:
            rev_payload = decode_comment_payload(review_comment_payload_b64, require_final=False)
            same_target = (
                rev_payload.repository.lower() == repository.strip().lower()
                and rev_payload.pr_number == pr_number
                and rev_payload.expected_head_sha == decision.expected_head_sha
                and rev_payload.expected_base_sha == decision.expected_base_sha
            )
            rev_has_blocking = rev_payload.blocking_count > 0 or any(
                f.severity in BLOCKING_SEVERITIES for f in rev_payload.findings
            )
            pass_consistent = (
                not decision.gate_passed
                or (
                    rev_payload.verdict == VERDICT_PASS
                    and not rev_has_blocking
                    and rev_payload.reviewed_head_sha == decision.expected_head_sha
                    and rev_payload.reviewed_base_sha == decision.expected_base_sha
                )
            )
            if same_target and pass_consistent:
                findings = rev_payload.findings
                blocking_count = rev_payload.blocking_count
                total_findings = rev_payload.total_findings
                deduplicated_count = rev_payload.deduplicated_count
                # Preserve review summary only when consistent with final gate reason.
                if decision.reason_code == rev_payload.reason_code or decision.gate_passed:
                    summary = rev_payload.summary
                else:
                    summary = f"{decision.reason_detail}. Review note: {rev_payload.summary}"
        except ValueError:
            pass

    final_payload = CommentPayload(
        schema_version=COMMENT_PAYLOAD_SCHEMA_VERSION,
        repository=repository.strip(),
        pr_number=pr_number,
        expected_head_sha=decision.expected_head_sha,
        reviewed_head_sha=decision.reviewed_head_sha,
        expected_base_sha=decision.expected_base_sha,
        reviewed_base_sha=decision.reviewed_base_sha,
        verdict=decision.verdict,
        reason_code=decision.reason_code,
        enforcement_mode=decision.enforcement_mode,
        gate_passed=decision.gate_passed,
        provider=decision.provider,
        model=decision.model,
        blocking_count=blocking_count,
        total_findings=total_findings,
        deduplicated_count=deduplicated_count,
        summary=summary,
        findings=findings,
    )
    try:
        validate_comment_payload(final_payload, require_final=True)
    except ValueError:
        return ""
    return encode_comment_payload(final_payload)


def run_gate(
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
    blocking_count: int | None = None,
    configured_provider: str = "none",
    configured_model: str = "",
    review_provider: str = "",
    review_model: str = "",
    expected_base_sha: str = "",
    reviewed_base_sha: str = "",
    registry: ProviderRegistry | None = None,
) -> GateDecision:
    """Delegate gate decision to policy.evaluate_gate."""
    return evaluate_gate(
        mode=mode,
        preflight_result=preflight_result,
        preflight_eligible=preflight_eligible,
        preflight_reason_code=preflight_reason_code,
        expected_head_sha=expected_head_sha,
        review_result=review_result,
        review_verdict=review_verdict,
        review_reason_code=review_reason_code,
        reviewed_head_sha=reviewed_head_sha,
        exact_head_verified=exact_head_verified,
        blocking_count=blocking_count,
        configured_provider=configured_provider,
        configured_model=configured_model,
        review_provider=review_provider,
        review_model=review_model,
        expected_base_sha=expected_base_sha,
        reviewed_base_sha=reviewed_base_sha,
        registry=registry,
    )


def run_publish_comment(
    *,
    publish_enabled: bool,
    comment_payload_b64: str,
    event_name: str,
    repository: str,
    event_payload: dict[str, Any],
    trust_config: GateConfig,
    comment_client: GitHubCommentClient,
) -> CommentPublishResult:
    """Delegate optional deduplicated PR comment publishing to comment.publish_deduped_comment."""
    return publish_deduped_comment(
        publish_enabled=publish_enabled,
        comment_payload_b64=comment_payload_b64,
        event_name=event_name,
        repository=repository,
        event_payload=event_payload,
        trust_config=trust_config,
        comment_client=comment_client,
    )


def format_comment_publish_summary(result: CommentPublishResult) -> str:
    """Render sanitized Markdown summary for the optional comment publishing job."""
    safe_detail = sanitize_markdown_text(result.reason_detail, max_chars=500, single_line=True)
    return "\n".join(
        [
            "### Claude Review Gate — Optional Comment Publisher",
            f"- **Action:** `{result.action}`",
            f"- **Reason:** `{result.reason_code}` — {safe_detail}",
            f"- **Comment ID:** `{result.comment_id if result.comment_id is not None else 'n/a'}`",
        ]
    )


__all__ = [
    "append_step_summary",
    "build_review_comment_payload_b64",
    "finalize_gate_comment_payload_b64",
    "format_comment_publish_summary",
    "format_gate_summary",
    "format_preflight_summary",
    "format_review_summary",
    "load_event_payload",
    "run_gate",
    "run_preflight",
    "run_publish_comment",
    "run_review",
    "write_github_output",
]

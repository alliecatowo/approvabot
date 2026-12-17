"""Workflow step runners (preflight, review, gate) and safe GitHub output helpers."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .github_api import GitHubAPIError, GitHubReadOnlyClient
from .models import (
    VERDICT_FAIL,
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
    validate_config,
)
from .prompts import build_system_prompt, build_user_prompt
from .provider import ReviewProvider, create_provider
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
) -> tuple[PreflightResult, PullRequestContext]:
    """Evaluate preflight eligibility from the GitHub event payload."""
    ctx = context_from_github_event(event_name, repository, event_payload)
    result = evaluate_preflight(ctx, config)
    return result, ctx


def _fail_review(
    *,
    reason_code: str,
    reason_detail: str,
    ctx: PullRequestContext,
    config: GateConfig,
    reviewed_head_sha: str = "",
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
        provider=config.provider,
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
) -> ReviewVerdict:
    """Execute read-only, exact-head review with pre/post TOCTOU head SHA verification."""
    event_ctx = context_from_github_event(event_name, repository, event_payload)

    cfg_ok, cfg_code, cfg_detail = validate_config(config)
    if not cfg_ok:
        return _fail_review(
            reason_code=cfg_code,
            reason_detail=cfg_detail,
            ctx=event_ctx,
            config=config,
        )

    event_preflight = evaluate_preflight(event_ctx, config)
    if not event_preflight.eligible:
        return _fail_review(
            reason_code=event_preflight.reason_code,
            reason_detail=event_preflight.reason_detail,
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
    live_preflight = evaluate_preflight(live_ctx_before, config)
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
            reviewed_head_sha=live_ctx_before.head_sha,
        )

    # Short-circuit disabled provider before touching compare diff or secrets.
    active_provider = provider or create_provider(config.provider, api_key=anthropic_api_key)
    if config.provider == "none":
        resp = active_provider.review(
            system_prompt="",
            user_prompt="",
            expected_head_sha=live_ctx_before.head_sha,
            model=config.model,
        )
        return _fail_review(
            reason_code=resp.reason_code,
            reason_detail=resp.reason_detail,
            ctx=live_ctx_before,
            config=config,
        )

    # Fetch bounded immutable diff between base_sha and head_sha.
    try:
        diff_bundle, diff_code, diff_detail = github_client.get_compare_diff(
            live_ctx_before.repository,
            live_ctx_before.base_sha,
            live_ctx_before.head_sha,
            max_files=config.max_files,
            max_diff_bytes=config.max_diff_bytes,
        )
    except GitHubAPIError as exc:
        return _fail_review(
            reason_code="GITHUB_API_ERROR",
            reason_detail=str(exc),
            ctx=live_ctx_before,
            config=config,
        )

    if diff_bundle is None:
        return _fail_review(
            reason_code=diff_code,
            reason_detail=diff_detail,
            ctx=live_ctx_before,
            config=config,
        )

    system_prompt = build_system_prompt()
    user_prompt = build_user_prompt(live_ctx_before, diff_bundle)
    provider_resp = active_provider.review(
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        expected_head_sha=live_ctx_before.head_sha,
        model=config.model,
    )
    if not provider_resp.ok:
        return _fail_review(
            reason_code=provider_resp.reason_code,
            reason_detail=provider_resp.reason_detail,
            ctx=live_ctx_before,
            config=config,
        )

    verdict = parse_and_validate_verdict(
        provider_resp.raw_text,
        expected_head_sha=live_ctx_before.head_sha,
        expected_base_sha=live_ctx_before.base_sha,
        repository=live_ctx_before.repository,
        pr_number=live_ctx_before.pr_number,
        provider=active_provider.name,
        model=config.model,
    )

    # Post-review TOCTOU check: re-fetch PR head SHA and require exact match.
    try:
        live_pr_after = github_client.get_pull_request(event_ctx.repository, event_ctx.pr_number)
    except GitHubAPIError as exc:
        return _fail_review(
            reason_code="GITHUB_API_ERROR",
            reason_detail=f"Post-review head SHA verification failed: {exc}",
            ctx=live_ctx_before,
            config=config,
            reviewed_head_sha=verdict.reviewed_head_sha,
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
        )

    return verdict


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
    blocking_count: int = 0,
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
    )


def format_preflight_summary(result: PreflightResult) -> str:
    """Render concise Markdown summary for preflight."""
    return "\n".join(
        [
            "### Claude Review Gate — Preflight",
            f"- **Eligible:** `{str(result.eligible).lower()}`",
            f"- **Reason:** `{result.reason_code}` — {result.reason_detail}",
            f"- **Mode:** `{result.mode}`",
            f"- **PR:** `{result.repository}#{result.pr_number}`",
            f"- **Head SHA:** `{result.head_sha or 'n/a'}`",
        ]
    )


def format_review_summary(verdict: ReviewVerdict) -> str:
    """Render defensive review findings summary without echoing raw untrusted prompt blobs."""
    lines = [
        "### Claude Review Gate — Read-Only Defensive Review",
        f"- **Verdict:** `{verdict.verdict}` (`{verdict.reason_code}`)",
        f"- **Exact Head Verified:** `{str(verdict.exact_head_verified).lower()}`",
        f"- **Reviewed Head SHA:** `{verdict.reviewed_head_sha or 'n/a'}`",
        f"- **Provider / Model:** `{verdict.provider}` / `{verdict.model}`",
        f"- **Blocking Findings:** `{verdict.blocking_count}` (total `{len(verdict.findings)}`)",
        "",
        f"**Summary:** {verdict.summary}",
    ]
    if verdict.findings:
        lines.append("")
        lines.append("| Severity | Category | File | Line | Title |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in verdict.findings[:25]:
            safe_file = f.file.replace("|", "\\|").replace("\n", " ")
            safe_title = f.title.replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| `{f.severity}` | `{f.category}` | `{safe_file}` | {f.line} | {safe_title} |"
            )
    return "\n".join(lines)


def format_gate_summary(decision: GateDecision) -> str:
    """Render concise Markdown summary for the gate decision."""
    return "\n".join(
        [
            "### Claude Review Gate — Final Decision",
            f"- **Verdict:** `{decision.verdict}` (`{decision.reason_code}`)",
            f"- **Enforcement Mode:** `{decision.enforcement_mode}`",
            f"- **Gate Passed:** `{str(decision.gate_passed).lower()}`",
            f"- **Expected Head SHA:** `{decision.expected_head_sha or 'n/a'}`",
            f"- **Reviewed Head SHA:** `{decision.reviewed_head_sha or 'n/a'}`",
            f"- **Detail:** {decision.reason_detail}",
        ]
    )

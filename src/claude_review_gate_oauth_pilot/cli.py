"""Isolated advisory-only CLI for the Claude Code OAuth CLI pilot (preflight, review, gate)."""

from __future__ import annotations

import argparse
import os
import re
import sys
from typing import Sequence

from claude_review_gate.github_api import GitHubReadOnlyClient
from claude_review_gate.models import GateConfig
from claude_review_gate.policy import parse_allowed_associations
from claude_review_gate.provider import ProviderRegistry
from claude_review_gate.runner import (
    append_step_summary,
    format_gate_summary,
    format_preflight_summary,
    format_review_summary,
    load_event_payload,
    run_gate,
    run_preflight,
    run_review,
    write_github_output,
)
from claude_review_gate.sanitize import sanitize_error_detail

from .provider import build_oauth_pilot_registry


def _parse_bool(raw: str, *, default: bool = False) -> bool:
    if not raw:
        return default
    lowered = raw.strip().lower()
    if lowered in {"1", "true", "yes"}:
        return True
    if lowered in {"0", "false", "no"}:
        return False
    return default


def _parse_int(raw: str, *, default: int) -> int:
    try:
        return int(raw.strip())
    except (AttributeError, ValueError):
        return default


def _config_from_env() -> GateConfig:
    return GateConfig(
        mode=os.environ.get("CLAUDE_GATE_MODE", "report-only").strip(),
        opt_in_mode=os.environ.get("CLAUDE_GATE_OPT_IN_MODE", "label").strip(),
        opt_in_label=os.environ.get("CLAUDE_GATE_OPT_IN_LABEL", "claude-review").strip(),
        provider=os.environ.get("CLAUDE_GATE_PROVIDER", "none").strip(),
        model=os.environ.get("CLAUDE_GATE_MODEL", "").strip(),
        max_diff_bytes=_parse_int(
            os.environ.get("CLAUDE_GATE_MAX_DIFF_BYTES", "120000"), default=120_000
        ),
        max_files=_parse_int(os.environ.get("CLAUDE_GATE_MAX_FILES", "40"), default=40),
        allowed_associations=parse_allowed_associations(
            os.environ.get("CLAUDE_GATE_ALLOWED_ASSOCIATIONS", "OWNER,MEMBER,COLLABORATOR")
        ),
        allow_draft=_parse_bool(os.environ.get("CLAUDE_GATE_ALLOW_DRAFT", "false"), default=False),
    )


def _build_pilot_registry_from_env() -> ProviderRegistry:
    pilot_enabled = _parse_bool(
        os.environ.get("CLAUDE_OAUTH_PILOT_ENABLED", "false"),
        default=False,
    )
    oauth_token = os.environ.get("CLAUDE_CODE_OAUTH_TOKEN", "")
    raw_cli_path = os.environ.get("CLAUDE_OAUTH_CLI_PATH")
    executable_path = raw_cli_path if raw_cli_path else None
    workspace_dir = os.environ.get("GITHUB_WORKSPACE", "")
    return build_oauth_pilot_registry(
        oauth_token=oauth_token,
        pilot_enabled=pilot_enabled,
        executable_path=executable_path,
        workspace_dir=workspace_dir,
    )


def _cmd_preflight() -> int:
    config = _config_from_env()
    pilot_registry = _build_pilot_registry_from_env()
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    github_output = os.environ.get("GITHUB_OUTPUT")
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")

    payload = load_event_payload(event_path)
    result, _ = run_preflight(
        event_name=event_name,
        repository=repository,
        event_payload=payload,
        config=config,
        registry=pilot_registry,
    )

    write_github_output(
        github_output,
        {
            "eligible": "true" if result.eligible else "false",
            "reason_code": result.reason_code,
            "head_sha": result.head_sha,
            "base_sha": result.base_sha,
            "pr_number": str(result.pr_number),
            "repository": result.repository,
            "enforcement_mode": result.mode,
            "config_valid": "true" if result.config_valid else "false",
        },
    )
    append_step_summary(step_summary, format_preflight_summary(result))
    print(
        f"[oauth-pilot:preflight] eligible={result.eligible} "
        f"reason={result.reason_code}: {result.reason_detail}"
    )
    return 0 if result.config_valid else 1


def _cmd_review() -> int:
    config = _config_from_env()
    pilot_registry = _build_pilot_registry_from_env()
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    github_output = os.environ.get("GITHUB_OUTPUT")
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    github_token = os.environ.get("GITHUB_TOKEN", "")
    github_api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com")

    payload = load_event_payload(event_path)
    client = GitHubReadOnlyClient(token=github_token, api_url=github_api_url)
    verdict = run_review(
        event_name=event_name,
        repository=repository,
        event_payload=payload,
        config=config,
        github_client=client,
        anthropic_api_key="",
        registry=pilot_registry,
    )

    reviewed_base_sha = verdict.base_sha if verdict.exact_head_verified else ""
    write_github_output(
        github_output,
        {
            "verdict": verdict.verdict,
            "reason_code": verdict.reason_code,
            "reviewed_head_sha": verdict.reviewed_head_sha,
            "reviewed_base_sha": reviewed_base_sha,
            "exact_head_verified": "true" if verdict.exact_head_verified else "false",
            "blocking_count": str(verdict.blocking_count),
            "findings_count": str(len(verdict.findings)),
            "provider": verdict.provider,
            "model": verdict.model,
        },
    )
    append_step_summary(step_summary, format_review_summary(verdict))
    print(
        f"[oauth-pilot:review] verdict={verdict.verdict} reason={verdict.reason_code} "
        f"provider={verdict.provider} exact_head_verified={verdict.exact_head_verified}"
    )
    return 0


def _cmd_gate() -> int:
    mode = os.environ.get("CLAUDE_GATE_MODE", "report-only").strip()
    configured_provider = os.environ.get("CLAUDE_GATE_PROVIDER", "none").strip()
    pilot_registry = _build_pilot_registry_from_env()
    github_output = os.environ.get("GITHUB_OUTPUT")
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")

    preflight_eligible = _parse_bool(os.environ.get("PREFLIGHT_ELIGIBLE", "false"), default=False)
    raw_blocking = os.environ.get("BLOCKING_COUNT", "")
    blocking_count = int(raw_blocking) if re.fullmatch(r"0|[1-9][0-9]{0,8}", raw_blocking) else None

    decision = run_gate(
        mode=mode,
        configured_provider=configured_provider,
        configured_model=os.environ.get("CLAUDE_GATE_MODEL", "").strip(),
        preflight_result=os.environ.get("PREFLIGHT_RESULT", "").strip(),
        preflight_eligible=preflight_eligible,
        preflight_reason_code=os.environ.get("PREFLIGHT_REASON_CODE", "").strip(),
        expected_head_sha=os.environ.get("EXPECTED_HEAD_SHA", "").strip(),
        expected_base_sha=os.environ.get("EXPECTED_BASE_SHA", "").strip(),
        review_result=os.environ.get("REVIEW_RESULT", "").strip(),
        review_verdict=os.environ.get("REVIEW_VERDICT", "").strip(),
        review_reason_code=os.environ.get("REVIEW_REASON_CODE", "").strip(),
        reviewed_head_sha=os.environ.get("REVIEWED_HEAD_SHA", "").strip(),
        reviewed_base_sha=os.environ.get("REVIEWED_BASE_SHA", "").strip(),
        exact_head_verified=_parse_bool(
            os.environ.get("EXACT_HEAD_VERIFIED", "false"), default=False
        ),
        blocking_count=blocking_count,
        review_provider=os.environ.get("REVIEW_PROVIDER", "").strip(),
        review_model=os.environ.get("REVIEW_MODEL", "").strip(),
        registry=pilot_registry,
    )

    write_github_output(
        github_output,
        {
            "verdict": decision.verdict,
            "reason_code": decision.reason_code,
            "reviewed_head_sha": decision.reviewed_head_sha,
            "expected_head_sha": decision.expected_head_sha,
            "reviewed_base_sha": decision.reviewed_base_sha,
            "expected_base_sha": decision.expected_base_sha,
            "enforcement_mode": decision.enforcement_mode,
            "gate_passed": "true" if decision.gate_passed else "false",
        },
    )
    append_step_summary(step_summary, format_gate_summary(decision))
    print(
        f"[oauth-pilot:gate] verdict={decision.verdict} reason={decision.reason_code} "
        f"mode={decision.enforcement_mode} exit_code={decision.exit_code}"
    )
    return decision.exit_code


def main(argv: Sequence[str] | None = None) -> int:
    """Isolated advisory pilot CLI dispatcher failing closed on any unhandled error."""
    parser = argparse.ArgumentParser(prog="claude-review-gate-oauth-pilot")
    parser.add_argument(
        "command",
        choices=["preflight", "review", "gate"],
    )
    args = parser.parse_args(argv)

    try:
        if args.command == "preflight":
            return _cmd_preflight()
        if args.command == "review":
            return _cmd_review()
        if args.command == "gate":
            return _cmd_gate()
        return 1
    except Exception as exc:  # pragma: no cover - fail closed safety net
        safe_exc = sanitize_error_detail(
            str(exc),
            secrets=(
                os.environ.get("CLAUDE_CODE_OAUTH_TOKEN", ""),
                os.environ.get("GITHUB_TOKEN", ""),
                os.environ.get("ANTHROPIC_API_KEY", ""),
            ),
            fallback=type(exc).__name__,
        )
        print(
            f"[oauth-pilot:{args.command}] fatal error (failing closed): {safe_exc}",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

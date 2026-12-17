"""Command-line entry point for preflight, review, and gate workflow steps."""

from __future__ import annotations

import argparse
import os
import sys
from typing import Sequence

from .github_api import GitHubReadOnlyClient
from .models import GateConfig
from .policy import parse_allowed_associations
from .runner import (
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
        model=os.environ.get("CLAUDE_GATE_MODEL", "claude-sonnet-4-20250514").strip(),
        max_diff_bytes=_parse_int(
            os.environ.get("CLAUDE_GATE_MAX_DIFF_BYTES", "120000"), default=120_000
        ),
        max_files=_parse_int(os.environ.get("CLAUDE_GATE_MAX_FILES", "40"), default=40),
        allowed_associations=parse_allowed_associations(
            os.environ.get("CLAUDE_GATE_ALLOWED_ASSOCIATIONS", "OWNER,MEMBER,COLLABORATOR")
        ),
        allow_draft=_parse_bool(os.environ.get("CLAUDE_GATE_ALLOW_DRAFT", "false")),
    )


def _cmd_preflight() -> int:
    config = _config_from_env()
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
    )

    write_github_output(
        github_output,
        {
            "eligible": "true" if result.eligible else "false",
            "reason_code": result.reason_code,
            "head_sha": result.head_sha,
            "base_sha": result.base_sha,
            "pr_number": str(result.pr_number),
            "enforcement_mode": result.mode,
            "config_valid": "true" if result.config_valid else "false",
        },
    )
    append_step_summary(step_summary, format_preflight_summary(result))
    print(f"[preflight] eligible={result.eligible} reason={result.reason_code}: {result.reason_detail}")
    return 0 if result.config_valid else 1


def _cmd_review() -> int:
    config = _config_from_env()
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    github_output = os.environ.get("GITHUB_OUTPUT")
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    github_token = os.environ.get("GITHUB_TOKEN", "")
    github_api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    anthropic_api_key = os.environ.get("ANTHROPIC_API_KEY", "")

    payload = load_event_payload(event_path)
    client = GitHubReadOnlyClient(token=github_token, api_url=github_api_url)
    verdict = run_review(
        event_name=event_name,
        repository=repository,
        event_payload=payload,
        config=config,
        github_client=client,
        anthropic_api_key=anthropic_api_key,
    )

    write_github_output(
        github_output,
        {
            "verdict": verdict.verdict,
            "reason_code": verdict.reason_code,
            "reviewed_head_sha": verdict.reviewed_head_sha,
            "exact_head_verified": "true" if verdict.exact_head_verified else "false",
            "blocking_count": str(verdict.blocking_count),
            "findings_count": str(len(verdict.findings)),
        },
    )
    append_step_summary(step_summary, format_review_summary(verdict))
    print(
        f"[review] verdict={verdict.verdict} reason={verdict.reason_code} "
        f"exact_head_verified={verdict.exact_head_verified}"
    )
    return 0


def _cmd_gate() -> int:
    mode = os.environ.get("CLAUDE_GATE_MODE", "report-only").strip()
    github_output = os.environ.get("GITHUB_OUTPUT")
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")

    decision = run_gate(
        mode=mode,
        preflight_result=os.environ.get("PREFLIGHT_RESULT", "").strip(),
        preflight_eligible=_parse_bool(os.environ.get("PREFLIGHT_ELIGIBLE", "false")),
        preflight_reason_code=os.environ.get("PREFLIGHT_REASON_CODE", "").strip(),
        expected_head_sha=os.environ.get("EXPECTED_HEAD_SHA", "").strip(),
        review_result=os.environ.get("REVIEW_RESULT", "").strip(),
        review_verdict=os.environ.get("REVIEW_VERDICT", "").strip(),
        review_reason_code=os.environ.get("REVIEW_REASON_CODE", "").strip(),
        reviewed_head_sha=os.environ.get("REVIEWED_HEAD_SHA", "").strip(),
        exact_head_verified=_parse_bool(os.environ.get("EXACT_HEAD_VERIFIED", "false")),
        blocking_count=_parse_int(os.environ.get("BLOCKING_COUNT", "0"), default=0),
    )

    write_github_output(
        github_output,
        {
            "verdict": decision.verdict,
            "reason_code": decision.reason_code,
            "reviewed_head_sha": decision.reviewed_head_sha,
            "enforcement_mode": decision.enforcement_mode,
            "gate_passed": "true" if decision.gate_passed else "false",
        },
    )
    append_step_summary(step_summary, format_gate_summary(decision))
    print(
        f"[gate] verdict={decision.verdict} reason={decision.reason_code} "
        f"mode={decision.enforcement_mode} exit_code={decision.exit_code}"
    )
    return decision.exit_code


def main(argv: Sequence[str] | None = None) -> int:
    """CLI dispatcher failing closed on any unhandled error."""
    parser = argparse.ArgumentParser(prog="claude-review-gate")
    parser.add_argument("command", choices=["preflight", "review", "gate"])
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
        print(f"[{args.command}] fatal error (failing closed): {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Offline CLI to validate base-owned ApprovaBot policy and preview precedence.

This tool is strictly offline config validation only: it performs zero network
calls, reads zero credentials or environment secrets, and never invokes model
providers or approves pull requests.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
if _SRC_DIR.is_dir():
    _src_str = str(_SRC_DIR)
    if _src_str not in sys.path:
        sys.path.insert(0, _src_str)

from approvabot_policy_config import (  # noqa: E402
    CallerPolicy,
    EffectivePolicy,
    LocalBaseCheckoutFetcher,
    resolve_effective_policy,
)
from claude_review_gate.models import GateConfig  # noqa: E402

_OFFLINE_NOTICE = (
    "Offline config validation only: this tool does not invoke providers, "
    "inspect credentials, make network calls, or approve PRs."
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="approvabot-config-check",
        description=(
            "Offline validation and precedence preview for base-owned "
            ".github/approvabot.json and REVIEWERS.md."
        ),
    )
    parser.add_argument(
        "--repo-dir",
        default=".",
        help="Local trusted base checkout directory (default: .)",
    )
    parser.add_argument(
        "--base-sha",
        required=True,
        help="Expected 40-hex base commit SHA of the local checkout (required)",
    )
    parser.add_argument(
        "--head-sha",
        required=True,
        help="PR head 40-hex commit SHA being reviewed, != --base-sha (required)",
    )
    parser.add_argument(
        "--live-base-sha",
        default=None,
        help=(
            "Optional observed/simulated live base 40-hex SHA "
            "(defaults to --base-sha; mismatch triggers CONFIG_STALE_BASE)"
        ),
    )
    parser.add_argument(
        "--changed-file",
        action="append",
        default=[],
        dest="changed_files",
        help=(
            "Repeatable repo-relative path modified in the PR to test "
            "policy_change_detected warnings"
        ),
    )
    parser.add_argument(
        "--provider",
        choices=("none", "anthropic"),
        default="none",
        help="Caller provider setting (default: none, safe report-only default)",
    )
    parser.add_argument(
        "--model",
        default="",
        help="Optional caller pinned model ID (default: empty)",
    )
    parser.add_argument(
        "--strictness",
        choices=("standard", "strict"),
        default=None,
        help="Optional caller strictness override (standard|strict)",
    )
    parser.add_argument(
        "--max-diff-bytes",
        type=int,
        default=None,
        help="Optional caller max_diff_bytes override",
    )
    parser.add_argument(
        "--max-files",
        type=int,
        default=None,
        help="Optional caller max_files override",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="emit_json",
        help="Emit deterministic JSON receipt instead of human-readable summary",
    )
    return parser


def _policy_to_receipt(
    policy: EffectivePolicy,
    *,
    repo_dir: str,
    live_base_sha: str,
) -> dict[str, Any]:
    return {
        "offline_only": True,
        "notice": _OFFLINE_NOTICE,
        "repo_dir": repo_dir,
        "valid": policy.valid,
        "reason_code": policy.reason_code,
        "reason_detail": policy.reason_detail,
        "base_sha": policy.base_sha,
        "head_sha": policy.head_sha,
        "live_base_sha": live_base_sha,
        "config_source": policy.config_source,
        "config_sha256": policy.config_sha256,
        "reviewers_md_loaded": policy.reviewers_md_loaded,
        "reviewers_md_sha256": policy.reviewers_md_sha256,
        "reviewers_md_truncated": policy.reviewers_md_truncated,
        "policy_change_detected": policy.policy_change_detected,
        "pr_modifies_policy_files": list(policy.pr_modifies_policy_files),
        "provider": policy.provider,
        "effective_model": policy.model,
        "depth": policy.depth,
        "max_turns": policy.max_turns,
        "strictness": policy.strictness,
        "blocking_severities": list(policy.blocking_severities),
        "max_diff_bytes": policy.max_diff_bytes,
        "max_files": policy.max_files,
        "use_reviewers_md": policy.use_reviewers_md,
        "max_reviewers_md_bytes": policy.max_reviewers_md_bytes,
        "docs_pointers": list(policy.docs_pointers),
        "include_agents_files": policy.include_agents_files,
        "exclude_guidance_paths": list(policy.exclude_guidance_paths),
        "required_criteria": list(policy.required_criteria),
        "command_policy_mode": policy.command_policy_mode,
        "precedence_trace": list(policy.precedence_trace),
    }


def _format_human_summary(
    policy: EffectivePolicy,
    *,
    repo_dir: str,
    live_base_sha: str,
) -> str:
    status_label = "VALID" if policy.valid else "INVALID"
    lines: list[str] = [
        "ApprovaBot Base Policy Check",
        "============================",
        f"Note: {_OFFLINE_NOTICE}",
        "",
        f"Status: {status_label}",
        f"reason_code: {policy.reason_code}",
        f"reason_detail: {policy.reason_detail}",
        f"repo_dir: {repo_dir}",
        f"base_sha: {policy.base_sha}",
        f"head_sha: {policy.head_sha}",
        f"live_base_sha: {live_base_sha}",
        "",
        "Base Discovery:",
        f"  config_source: {policy.config_source}",
        f"  config_sha256: {policy.config_sha256 or '(none)'}",
        f"  reviewers_md_loaded: {policy.reviewers_md_loaded}",
        f"  reviewers_md_sha256: {policy.reviewers_md_sha256 or '(none)'}",
        f"  reviewers_md_truncated: {policy.reviewers_md_truncated}",
        "",
        "Resolved Effective Settings:",
        f"  provider: {policy.provider}",
        f"  effective_model: {policy.model or '(unset)'}",
        f"  depth: {policy.depth}",
        f"  max_turns: {policy.max_turns}",
        f"  strictness: {policy.strictness}",
        f"  blocking_severities: {', '.join(policy.blocking_severities)}",
        f"  max_diff_bytes: {policy.max_diff_bytes}",
        f"  max_files: {policy.max_files}",
        f"  command_policy_mode: {policy.command_policy_mode}",
        f"  use_reviewers_md: {policy.use_reviewers_md}",
        f"  max_reviewers_md_bytes: {policy.max_reviewers_md_bytes}",
        f"  include_agents_files: {policy.include_agents_files}",
        f"  docs_pointers: {', '.join(policy.docs_pointers) if policy.docs_pointers else '(none)'}",
        (
            "  exclude_guidance_paths: "
            f"{', '.join(policy.exclude_guidance_paths) if policy.exclude_guidance_paths else '(none)'}"
        ),
        (
            "  required_criteria: "
            f"{len(policy.required_criteria)} criterion/criteria"
        ),
    ]
    for idx, criterion in enumerate(policy.required_criteria, start=1):
        lines.append(f"    {idx}. {criterion}")

    lines.append("")
    lines.append(f"policy_change_detected: {policy.policy_change_detected}")
    if policy.policy_change_detected:
        modified = ", ".join(policy.pr_modifies_policy_files)
        lines.append(
            f"WARNING: PR modifies base policy/guidance file(s): [{modified}]. "
            "Resolution still enforces only the trusted base_sha snapshot; "
            "human reviewers must audit these policy changes carefully."
        )
    else:
        lines.append("pr_modifies_policy_files: (none)")

    lines.append("")
    lines.append("Precedence Trace:")
    if policy.precedence_trace:
        for idx, step in enumerate(policy.precedence_trace, start=1):
            lines.append(f"  {idx}. {step}")
    else:
        lines.append("  (none)")

    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if not isinstance(args.repo_dir, str) or not args.repo_dir.strip():
        parser.error("--repo-dir must be a non-empty filesystem path")

    live_base_sha = args.live_base_sha if args.live_base_sha is not None else args.base_sha

    defaults = GateConfig()
    gate_cfg = GateConfig(
        provider=args.provider,
        model=args.model,
        max_diff_bytes=args.max_diff_bytes if args.max_diff_bytes is not None else defaults.max_diff_bytes,
        max_files=args.max_files if args.max_files is not None else defaults.max_files,
    )
    caller_overrides: dict[str, Any] = {}
    if args.strictness is not None:
        caller_overrides["strictness"] = args.strictness

    caller_policy = CallerPolicy.from_gate_config(gate_cfg, **caller_overrides)
    fetcher = LocalBaseCheckoutFetcher(args.repo_dir, checkout_sha=args.base_sha)

    policy = resolve_effective_policy(
        expected_base_sha=args.base_sha,
        expected_head_sha=args.head_sha,
        live_base_sha=live_base_sha,
        fetcher=fetcher,
        caller_policy=caller_policy,
        changed_files=tuple(args.changed_files),
        gate_config=gate_cfg,
    )

    if args.emit_json:
        receipt = _policy_to_receipt(
            policy,
            repo_dir=args.repo_dir,
            live_base_sha=live_base_sha,
        )
        print(json.dumps(receipt, indent=2, sort_keys=True))
    else:
        print(
            _format_human_summary(
                policy,
                repo_dir=args.repo_dir,
                live_base_sha=live_base_sha,
            )
        )

    return 0 if policy.valid else 1


if __name__ == "__main__":
    sys.exit(main())

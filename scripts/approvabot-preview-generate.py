#!/usr/bin/env python3
"""Deterministic offline generator for ApprovaBot normalized preview fixture reports."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0"
DEFAULT_REPOSITORY = "example-org/sample-service"
DEFAULT_PR_NUMBER = 42
DEFAULT_SOURCE_LINKS_BASE = "https://github.com/example-org/sample-service"
DEFAULT_MODEL = "claude-sonnet-4-5-20250929"

DEFAULT_BASE_SHA = "1111000011110000111100001111000011110000"
DEFAULT_HEAD_SHA = "aaaa2222aaaa2222aaaa2222aaaa2222aaaa2222"
DEFAULT_FRESH_HEAD_SHA = "bbbb3333bbbb3333bbbb3333bbbb3333bbbb3333"
ALT_PRIOR_HEAD_SHA = "cccc4444cccc4444cccc4444cccc4444cccc4444"

SCENARIOS = ("normal", "missing-provider", "stale-head", "fresh-recovered")
BLOCKING_SEVERITIES = frozenset({"critical", "high"})
SHA_RE = re.compile(r"^[0-9a-f]{40}$")

DEFAULT_REVIEWER_IDENTITY: dict[str, str] = {
    "app_slug": "approvabot-sandbox",
    "bot_login": "approvabot-sandbox[bot]",
    "trust_zone": "read-only-preview",
    "non_approval_notice": (
        "Report-only preview. Does not approve or merge pull requests; "
        "required human reviews and branch protections remain enforced."
    ),
}

try:
    from claude_review_gate.sanitize import sanitize_markdown_text as _sanitize_markdown_text
except ImportError:  # pragma: no cover - stdlib fallback when invoked without PYTHONPATH=src
    _CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
    _BIDI_CHARS_RE = re.compile(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069]")
    _SECRET_PATTERNS = (
        re.compile(r"sk-ant-[A-Za-z0-9_-]{8,}"),
        re.compile(r"gh[pousr]_[A-Za-z0-9]{16,}"),
        re.compile(r"github_pat_[A-Za-z0-9_]{16,}"),
        re.compile(r"AKIA[0-9A-Z]{16}"),
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"),
    )
    _MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\([^)]*\)")
    _MD_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
    _MENTION_RE = re.compile(
        r"(?<![A-Za-z0-9_`-])@([A-Za-z0-9](?:[A-Za-z0-9_/-]{0,62}[A-Za-z0-9])?)"
    )
    _WS_RE = re.compile(r"\s+")

    def _sanitize_markdown_text(
        text: str, *, max_chars: int = 2000, single_line: bool = False
    ) -> str:
        cleaned = _CONTROL_CHARS_RE.sub("", text or "")
        cleaned = _BIDI_CHARS_RE.sub("", cleaned)
        for pattern in _SECRET_PATTERNS:
            cleaned = pattern.sub("[REDACTED]", cleaned)
        cleaned = cleaned.replace("<!--", "[comment-open]").replace("-->", "[comment-close]")
        cleaned = _MD_IMAGE_RE.sub(
            lambda m: f"[image: {m.group(1).strip() or 'removed'}]", cleaned
        )
        cleaned = _MD_LINK_RE.sub(lambda m: m.group(1), cleaned)
        cleaned = cleaned.replace("<", "&lt;").replace(">", "&gt;")
        cleaned = _MENTION_RE.sub(r"[@]\1", cleaned)
        cleaned = cleaned.replace("```", "'''")
        if single_line:
            cleaned = _WS_RE.sub(" ", cleaned).strip()
        else:
            lines = [
                line.rstrip()
                for line in cleaned.replace("\r\n", "\n").replace("\r", "\n").split("\n")
            ]
            cleaned = "\n".join(lines).strip()
        if len(cleaned) > max_chars:
            cleaned = cleaned[: max_chars - 3].rstrip() + "..."
        return cleaned


def validate_sha(value: str, label: str) -> str:
    """Validate a strict lowercase 40-hex Git commit SHA."""
    normalized = (value or "").strip().lower()
    if not SHA_RE.fullmatch(normalized):
        raise ValueError(f"{label} must be a 40-character lowercase hex SHA, got {value!r}")
    return normalized


def compute_report_sha256(report: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 digest over the canonical report body."""
    body = {k: v for k, v in report.items() if k != "report_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )
    return hashlib.sha256(canonical).hexdigest()


def _sanitize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    return {
        "severity": str(finding["severity"]).strip().lower(),
        "category": str(finding["category"]).strip().lower(),
        "file": str(finding["file"]).strip(),
        "line": int(finding["line"]),
        "side": str(finding.get("side", "RIGHT")).strip().upper(),
        "title": _sanitize_markdown_text(
            str(finding["title"]), max_chars=240, single_line=True
        ),
        "evidence": _sanitize_markdown_text(
            str(finding["evidence"]), max_chars=600, single_line=False
        ),
        "description": _sanitize_markdown_text(
            str(finding["description"]), max_chars=1200, single_line=False
        ),
        "recommendation": _sanitize_markdown_text(
            str(finding["recommendation"]), max_chars=1200, single_line=False
        ),
    }


def _sample_findings() -> list[dict[str, Any]]:
    return [
        {
            "severity": "high",
            "category": "security",
            "file": "src/service/account_lookup.py",
            "line": 64,
            "side": "RIGHT",
            "title": "Interpolated SQL filter in account lookup query",
            "evidence": (
                'cursor.execute(f"SELECT id, status FROM accounts '
                "WHERE org_slug = '{org_slug}'\")"
            ),
            "description": (
                "Building the SQL WHERE clause with string interpolation allows "
                "untrusted org_slug input to alter query semantics or expose "
                "cross-tenant account records."
            ),
            "recommendation": (
                "Pass org_slug as a bound query parameter: "
                'cursor.execute("SELECT id, status FROM accounts WHERE org_slug = %s", '
                "(org_slug,))."
            ),
        },
        {
            "severity": "medium",
            "category": "reliability",
            "file": "src/service/webhook_client.py",
            "line": 118,
            "side": "RIGHT",
            "title": "Outbound webhook call omits an explicit socket timeout",
            "evidence": "response = opener.open(request)  # missing timeout parameter",
            "description": (
                "Calling opener.open without a bounded timeout can stall review "
                "worker threads indefinitely if the remote endpoint stops responding."
            ),
            "recommendation": (
                "Specify an explicit timeout such as timeout=10 and handle "
                "urllib.error.URLError cleanly with bounded retries."
            ),
        },
    ]


def build_scenario_report(
    scenario: str,
    *,
    head_sha: str | None = None,
    base_sha: str | None = None,
) -> dict[str, Any]:
    """Build a deterministic normalized ApprovaBot preview report for a scenario."""
    if scenario not in SCENARIOS:
        raise ValueError(f"Unsupported scenario {scenario!r}; expected one of {SCENARIOS}")

    resolved_base = (
        validate_sha(base_sha, "--base-sha") if base_sha is not None else DEFAULT_BASE_SHA
    )

    reviewer_identity = {
        "app_slug": DEFAULT_REVIEWER_IDENTITY["app_slug"],
        "bot_login": DEFAULT_REVIEWER_IDENTITY["bot_login"],
        "trust_zone": DEFAULT_REVIEWER_IDENTITY["trust_zone"],
        "non_approval_notice": _sanitize_markdown_text(
            DEFAULT_REVIEWER_IDENTITY["non_approval_notice"],
            max_chars=500,
            single_line=True,
        ),
    }

    if scenario == "normal":
        resolved_head = (
            validate_sha(head_sha, "--head-sha") if head_sha is not None else DEFAULT_HEAD_SHA
        )
        findings = [_sanitize_finding(item) for item in _sample_findings()]
        report: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "scenario": "normal",
            "repository": DEFAULT_REPOSITORY,
            "pr_number": DEFAULT_PR_NUMBER,
            "expected_base_sha": resolved_base,
            "reviewed_base_sha": resolved_base,
            "live_base_sha": resolved_base,
            "expected_head_sha": resolved_head,
            "reviewed_head_sha": resolved_head,
            "live_head_sha": resolved_head,
            "verdict": "FAIL",
            "reason_code": "BLOCKING_FINDINGS",
            "reason_detail": _sanitize_markdown_text(
                "2 defensive review findings identified (1 high blocking, "
                "1 medium advisory) on exact verified head commit.",
                max_chars=500,
                single_line=True,
            ),
            "enforcement_mode": "report-only",
            "gate_passed": False,
            "exact_head_verified": True,
            "provider": "anthropic",
            "model": DEFAULT_MODEL,
            "reviewer_identity": reviewer_identity,
            "source_links_base": DEFAULT_SOURCE_LINKS_BASE,
            "summary": _sanitize_markdown_text(
                f"Report-only defensive review for PR #{DEFAULT_PR_NUMBER} on verified "
                f"head {resolved_head[:12]} found 1 high-severity SQL parameter binding "
                "issue and 1 medium-severity outbound timeout omission.",
                max_chars=1200,
                single_line=False,
            ),
            "deduplicated_count": 0,
            "findings": findings,
        }
    elif scenario == "missing-provider":
        resolved_head = (
            validate_sha(head_sha, "--head-sha") if head_sha is not None else DEFAULT_HEAD_SHA
        )
        findings = []
        report = {
            "schema_version": SCHEMA_VERSION,
            "scenario": "missing-provider",
            "repository": DEFAULT_REPOSITORY,
            "pr_number": DEFAULT_PR_NUMBER,
            "expected_base_sha": resolved_base,
            "reviewed_base_sha": "",
            "live_base_sha": resolved_base,
            "expected_head_sha": resolved_head,
            "reviewed_head_sha": "",
            "live_head_sha": resolved_head,
            "verdict": "FAIL",
            "reason_code": "PROVIDER_DISABLED",
            "reason_detail": _sanitize_markdown_text(
                "Review provider is disabled (provider=none). No model inference "
                "occurred, and report-only exit 0 is NOT an approval.",
                max_chars=500,
                single_line=True,
            ),
            "enforcement_mode": "report-only",
            "gate_passed": False,
            "exact_head_verified": False,
            "provider": "none",
            "model": "",
            "reviewer_identity": reviewer_identity,
            "source_links_base": DEFAULT_SOURCE_LINKS_BASE,
            "summary": _sanitize_markdown_text(
                "UNREVIEWED: No review provider is configured (provider=none). "
                "No model inference occurred against this pull request. Report-only "
                "exit 0 is strictly informational and is NOT an approval.",
                max_chars=1200,
                single_line=False,
            ),
            "deduplicated_count": 0,
            "findings": findings,
        }
    elif scenario == "stale-head":
        live_head = (
            validate_sha(head_sha, "--head-sha")
            if head_sha is not None
            else DEFAULT_FRESH_HEAD_SHA
        )
        prior_head = DEFAULT_HEAD_SHA if live_head != DEFAULT_HEAD_SHA else ALT_PRIOR_HEAD_SHA
        findings = [_sanitize_finding(_sample_findings()[0])]
        report = {
            "schema_version": SCHEMA_VERSION,
            "scenario": "stale-head",
            "repository": DEFAULT_REPOSITORY,
            "pr_number": DEFAULT_PR_NUMBER,
            "expected_base_sha": resolved_base,
            "reviewed_base_sha": resolved_base,
            "live_base_sha": resolved_base,
            "expected_head_sha": prior_head,
            "reviewed_head_sha": prior_head,
            "live_head_sha": live_head,
            "verdict": "FAIL",
            "reason_code": "HEAD_SHA_MISMATCH_PRE",
            "reason_detail": _sanitize_markdown_text(
                f"STALE REPORT: Pull request head advanced from {prior_head[:12]} "
                f"to live head {live_head[:12]}. Generate a fresh report for the live head.",
                max_chars=500,
                single_line=True,
            ),
            "enforcement_mode": "report-only",
            "gate_passed": False,
            "exact_head_verified": False,
            "provider": "anthropic",
            "model": DEFAULT_MODEL,
            "reviewer_identity": reviewer_identity,
            "source_links_base": DEFAULT_SOURCE_LINKS_BASE,
            "summary": _sanitize_markdown_text(
                f"STALE REPORT: This review analyzed superseded head {prior_head[:12]}, "
                f"but the live pull request head is now {live_head[:12]}. Re-run review "
                "generation against the live head before relying on this report.",
                max_chars=1200,
                single_line=False,
            ),
            "recovery_hint": _sanitize_markdown_text(
                "python3 scripts/approvabot-preview-generate.py "
                "--scenario fresh-recovered --output ACTIVE_REPORT_PATH",
                max_chars=500,
                single_line=True,
            ),
            "deduplicated_count": 0,
            "findings": findings,
        }
    else:  # fresh-recovered
        resolved_head = (
            validate_sha(head_sha, "--head-sha")
            if head_sha is not None
            else DEFAULT_FRESH_HEAD_SHA
        )
        findings = []
        report = {
            "schema_version": SCHEMA_VERSION,
            "scenario": "fresh-recovered",
            "repository": DEFAULT_REPOSITORY,
            "pr_number": DEFAULT_PR_NUMBER,
            "expected_base_sha": resolved_base,
            "reviewed_base_sha": resolved_base,
            "live_base_sha": resolved_base,
            "expected_head_sha": resolved_head,
            "reviewed_head_sha": resolved_head,
            "live_head_sha": resolved_head,
            "verdict": "PASS",
            "reason_code": "APPROVED",
            "reason_detail": _sanitize_markdown_text(
                f"Fresh review verified on live head {resolved_head[:12]} with zero "
                "findings. Report-only mode is informational and NOT a GitHub approval.",
                max_chars=500,
                single_line=True,
            ),
            "enforcement_mode": "report-only",
            "gate_passed": True,
            "exact_head_verified": True,
            "provider": "anthropic",
            "model": DEFAULT_MODEL,
            "reviewer_identity": reviewer_identity,
            "source_links_base": DEFAULT_SOURCE_LINKS_BASE,
            "summary": _sanitize_markdown_text(
                f"Fresh defensive review passed on exact live head {resolved_head[:12]} "
                "after remediation with zero findings. Report-only preview only: "
                "does not approve or merge the pull request.",
                max_chars=1200,
                single_line=False,
            ),
            "deduplicated_count": 0,
            "findings": findings,
        }

    report["blocking_count"] = sum(
        1 for item in report["findings"] if item.get("severity") in BLOCKING_SEVERITIES
    )
    report["total_findings"] = len(report["findings"])
    report["report_sha256"] = compute_report_sha256(report)
    return report


def write_report_atomic(output_path: Path, report: dict[str, Any]) -> None:
    """Atomically write report JSON using a same-directory temp file and os.replace."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(report, indent=2, ensure_ascii=True) + "\n"
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(output_path.parent),
            prefix=f".{output_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = handle.name
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, output_path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate deterministic normalized ApprovaBot preview fixture reports."
    )
    parser.add_argument(
        "--scenario",
        required=True,
        choices=SCENARIOS,
        help="Fixture scenario to generate.",
    )
    parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="Destination path for the normalized JSON report.",
    )
    parser.add_argument(
        "--head-sha",
        default=None,
        help="Optional 40-hex head commit SHA override.",
    )
    parser.add_argument(
        "--base-sha",
        default=None,
        help="Optional 40-hex base commit SHA override.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        report = build_scenario_report(
            args.scenario,
            head_sha=args.head_sha,
            base_sha=args.base_sha,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    write_report_atomic(args.output, report)
    summary = {
        "ok": True,
        "scenario": args.scenario,
        "output": str(args.output),
        "report_sha256": report["report_sha256"],
    }
    print(json.dumps(summary, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

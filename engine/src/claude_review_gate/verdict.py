"""Strict fail-closed JSON verdict parser, exact-head validator, and evidence verifier."""

from __future__ import annotations

import json
import re
from typing import Any

from .diff import validate_finding_against_diff
from .models import (
    BLOCKING_SEVERITIES,
    VALID_CATEGORIES,
    VALID_SEVERITIES,
    VALID_SIDES,
    VALID_VERDICTS,
    VERDICT_FAIL,
    VERDICT_PASS,
    VERDICT_SCHEMA_VERSION,
    DiffBundle,
    Finding,
    ReviewVerdict,
)
from .policy import is_valid_sha
from .sanitize import deduplicate_findings

_FENCED_JSON_RE = re.compile(r"^```(?:json)?\s*\n(.*?)\n```\s*$", re.DOTALL)


def _fail_verdict(
    *,
    reason_code: str,
    reason_detail: str,
    expected_head_sha: str,
    expected_base_sha: str,
    repository: str,
    pr_number: int,
    provider: str,
    model: str,
    reviewed_head_sha: str = "",
    summary: str = "",
    findings: tuple[Finding, ...] = (),
    exact_head_verified: bool = False,
    deduplicated_count: int = 0,
    rejected_findings_count: int = 0,
) -> ReviewVerdict:
    return ReviewVerdict(
        verdict=VERDICT_FAIL,
        reason_code=reason_code,
        reason_detail=reason_detail,
        reviewed_head_sha=reviewed_head_sha,
        base_sha=expected_base_sha,
        repository=repository,
        pr_number=pr_number,
        summary=summary or reason_detail,
        findings=findings,
        provider=provider,
        model=model,
        exact_head_verified=exact_head_verified,
        deduplicated_count=deduplicated_count,
        rejected_findings_count=rejected_findings_count,
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _extract_json_object(raw_text: str) -> dict[str, Any] | None:
    """Parse raw JSON object or a single fenced json block with zero surrounding prose."""
    if not isinstance(raw_text, str):
        return None
    stripped = raw_text.strip()
    if not stripped:
        return None

    candidate = stripped
    if stripped.startswith("```"):
        match = _FENCED_JSON_RE.fullmatch(stripped)
        if not match:
            return None
        candidate = match.group(1).strip()

    try:
        parsed = json.loads(candidate, object_pairs_hook=_reject_duplicate_json_keys)
    except (json.JSONDecodeError, ValueError):
        return None

    return parsed if isinstance(parsed, dict) else None


def _parse_finding(item: Any, index: int) -> tuple[Finding | None, str]:
    """Validate a single finding object from model output."""
    if not isinstance(item, dict):
        return None, f"findings[{index}] must be an object"

    severity = item.get("severity")
    if not isinstance(severity, str) or severity not in VALID_SEVERITIES:
        return None, f"findings[{index}].severity is invalid: {severity!r}"

    category = item.get("category")
    if not isinstance(category, str) or category not in VALID_CATEGORIES:
        return None, f"findings[{index}].category is invalid: {category!r}"

    file_path = item.get("file")
    if not isinstance(file_path, str) or not file_path.strip():
        return None, f"findings[{index}].file must be a non-empty string"
    cleaned_file = file_path.strip()
    if cleaned_file.startswith("/") or ".." in cleaned_file.split("/"):
        return None, f"findings[{index}].file contains unsafe path: {cleaned_file!r}"

    raw_line = item.get("line")
    if isinstance(raw_line, int) and not isinstance(raw_line, bool) and raw_line >= 1:
        line = raw_line
    else:
        return None, f"findings[{index}].line must be a positive integer (>= 1)"

    raw_side = item.get("side", "RIGHT")
    if not isinstance(raw_side, str) or raw_side.strip().upper() not in VALID_SIDES:
        return None, f"findings[{index}].side must be 'RIGHT' or 'LEFT'"
    side = raw_side.strip().upper()

    title = item.get("title")
    if not isinstance(title, str) or not title.strip() or len(title) > 300:
        return None, f"findings[{index}].title must be a non-empty string (<=300 chars)"

    evidence = item.get("evidence")
    if not isinstance(evidence, str) or not evidence.strip() or len(evidence) > 500:
        return None, f"findings[{index}].evidence must be a non-empty string (<=500 chars)"

    description = item.get("description")
    if not isinstance(description, str) or not description.strip() or len(description) > 2000:
        return None, f"findings[{index}].description must be a non-empty string (<=2000 chars)"

    recommendation = item.get("recommendation")
    if not isinstance(recommendation, str) or not recommendation.strip() or len(recommendation) > 2000:
        return None, f"findings[{index}].recommendation must be a non-empty string (<=2000 chars)"

    return (
        Finding(
            severity=severity,
            category=category,
            file=cleaned_file,
            line=line,
            side=side,
            title=title.strip(),
            evidence=evidence.strip(),
            description=description.strip(),
            recommendation=recommendation.strip(),
        ),
        "",
    )


def parse_and_validate_verdict(
    raw_text: str,
    *,
    expected_head_sha: str,
    expected_base_sha: str,
    repository: str,
    pr_number: int,
    provider: str,
    model: str,
    diff_bundle: DiffBundle | None = None,
) -> ReviewVerdict:
    """Parse provider output and enforce exact-head, schema, evidence, and dedup invariants."""
    common = dict(
        expected_head_sha=expected_head_sha,
        expected_base_sha=expected_base_sha,
        repository=repository,
        pr_number=pr_number,
        provider=provider,
        model=model,
    )

    if not is_valid_sha(expected_head_sha):
        return _fail_verdict(
            reason_code="INVALID_HEAD_SHA",
            reason_detail=f"Expected head SHA is invalid: {expected_head_sha!r}",
            **common,
        )

    if not is_valid_sha(expected_base_sha):
        return _fail_verdict(
            reason_code="INVALID_BASE_SHA",
            reason_detail=f"Expected base SHA is invalid: {expected_base_sha!r}",
            **common,
        )

    if expected_base_sha == expected_head_sha:
        return _fail_verdict(
            reason_code="EMPTY_DIFF",
            reason_detail="Expected base SHA equals expected head SHA",
            **common,
        )

    data = _extract_json_object(raw_text)
    if data is None:
        return _fail_verdict(
            reason_code="MALFORMED_VERDICT",
            reason_detail="Reviewer output was not a valid standalone JSON verdict object",
            **common,
        )

    if data.get("schema_version") != VERDICT_SCHEMA_VERSION:
        return _fail_verdict(
            reason_code="MALFORMED_VERDICT",
            reason_detail=f"Unexpected schema_version: {data.get('schema_version')!r}",
            **common,
        )

    if data.get("defensive_review_only") is not True:
        return _fail_verdict(
            reason_code="MALFORMED_VERDICT",
            reason_detail="Missing or false defensive_review_only attestation in verdict",
            **common,
        )

    reviewed_head_sha = data.get("reviewed_head_sha")
    if not is_valid_sha(reviewed_head_sha):
        return _fail_verdict(
            reason_code="HEAD_SHA_MISMATCH_VERDICT",
            reason_detail=f"Verdict reviewed_head_sha is missing or invalid: {reviewed_head_sha!r}",
            reviewed_head_sha=str(reviewed_head_sha or ""),
            **common,
        )

    if reviewed_head_sha != expected_head_sha:
        return _fail_verdict(
            reason_code="HEAD_SHA_MISMATCH_VERDICT",
            reason_detail=(
                f"Verdict reviewed_head_sha {reviewed_head_sha} does not match "
                f"expected head SHA {expected_head_sha}"
            ),
            reviewed_head_sha=reviewed_head_sha,
            **common,
        )

    if "reviewed_base_sha" in data:
        reviewed_base_sha = data.get("reviewed_base_sha")
        if not is_valid_sha(reviewed_base_sha) or reviewed_base_sha != expected_base_sha:
            return _fail_verdict(
                reason_code="BASE_SHA_MISMATCH_VERDICT",
                reason_detail=(
                    f"Verdict reviewed_base_sha {reviewed_base_sha!r} does not match "
                    f"expected base SHA {expected_base_sha}"
                ),
                reviewed_head_sha=reviewed_head_sha,
                **common,
            )

    raw_verdict = data.get("verdict")
    if not isinstance(raw_verdict, str) or raw_verdict not in VALID_VERDICTS:
        return _fail_verdict(
            reason_code="MALFORMED_VERDICT",
            reason_detail=f"Invalid verdict value {raw_verdict!r}; expected PASS or FAIL",
            reviewed_head_sha=reviewed_head_sha,
            **common,
        )

    summary = data.get("summary")
    if not isinstance(summary, str) or not summary.strip() or len(summary) > 4000:
        return _fail_verdict(
            reason_code="MALFORMED_VERDICT",
            reason_detail="Verdict summary must be a non-empty string (<=4000 chars)",
            reviewed_head_sha=reviewed_head_sha,
            **common,
        )

    raw_findings = data.get("findings")
    if not isinstance(raw_findings, list) or len(raw_findings) > 100:
        return _fail_verdict(
            reason_code="MALFORMED_VERDICT",
            reason_detail="Verdict findings must be a list of at most 100 items",
            reviewed_head_sha=reviewed_head_sha,
            **common,
        )

    parsed_findings: list[Finding] = []
    for idx, item in enumerate(raw_findings):
        finding, err = _parse_finding(item, idx)
        if finding is None:
            return _fail_verdict(
                reason_code="MALFORMED_VERDICT",
                reason_detail=err,
                reviewed_head_sha=reviewed_head_sha,
                **common,
            )
        parsed_findings.append(finding)

    verified_findings: list[Finding] = []
    evidence_errors: list[str] = []
    if diff_bundle is not None:
        for finding in parsed_findings:
            ok, err = validate_finding_against_diff(finding, diff_bundle)
            if ok:
                verified_findings.append(finding)
            else:
                evidence_errors.append(err)
    else:
        verified_findings = parsed_findings

    deduped_findings, dup_count = deduplicate_findings(verified_findings)

    if evidence_errors:
        return _fail_verdict(
            reason_code="INVALID_FINDING_EVIDENCE",
            reason_detail=(
                f"{len(evidence_errors)} finding(s) failed changed-line evidence verification: "
                f"{evidence_errors[0]}"
            ),
            reviewed_head_sha=reviewed_head_sha,
            summary=(
                f"Review failed closed because {len(evidence_errors)} finding(s) did not match "
                "changed lines in the immutable diff."
            ),
            findings=deduped_findings,
            exact_head_verified=True,
            deduplicated_count=dup_count,
            rejected_findings_count=len(evidence_errors),
            **common,
        )

    blocking = [f for f in deduped_findings if f.severity in BLOCKING_SEVERITIES]
    if blocking:
        return ReviewVerdict(
            verdict=VERDICT_FAIL,
            reason_code="BLOCKING_FINDINGS",
            reason_detail=f"{len(blocking)} blocking finding(s) detected (critical/high)",
            reviewed_head_sha=reviewed_head_sha,
            base_sha=expected_base_sha,
            repository=repository,
            pr_number=pr_number,
            summary=summary.strip(),
            findings=deduped_findings,
            provider=provider,
            model=model,
            exact_head_verified=True,
            deduplicated_count=dup_count,
            rejected_findings_count=0,
        )

    if raw_verdict == VERDICT_FAIL:
        return ReviewVerdict(
            verdict=VERDICT_FAIL,
            reason_code="CHANGES_REQUESTED",
            reason_detail="Reviewer returned FAIL verdict",
            reviewed_head_sha=reviewed_head_sha,
            base_sha=expected_base_sha,
            repository=repository,
            pr_number=pr_number,
            summary=summary.strip(),
            findings=deduped_findings,
            provider=provider,
            model=model,
            exact_head_verified=True,
            deduplicated_count=dup_count,
            rejected_findings_count=0,
        )

    return ReviewVerdict(
        verdict=VERDICT_PASS,
        reason_code="APPROVED",
        reason_detail=f"Defensive review passed for exact head {reviewed_head_sha}",
        reviewed_head_sha=reviewed_head_sha,
        base_sha=expected_base_sha,
        repository=repository,
        pr_number=pr_number,
        summary=summary.strip(),
        findings=deduped_findings,
        provider=provider,
        model=model,
        exact_head_verified=True,
        deduplicated_count=dup_count,
        rejected_findings_count=0,
    )

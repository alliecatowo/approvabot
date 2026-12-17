"""Output sanitization, finding deduplication, bounded comment payloads, and Markdown rendering."""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
from typing import Any, Collection, Sequence

from .models import (
    ALLOWED_MODES,
    BLOCKING_SEVERITIES,
    COMMENT_PAYLOAD_SCHEMA_VERSION,
    DISALLOWED_MODEL_ALIASES,
    ENFORCEMENT_CAPABLE_PROVIDERS,
    MODEL_ID_RE,
    REPO_RE,
    SEVERITY_RANK,
    SHA_RE,
    VALID_CATEGORIES,
    VALID_SEVERITIES,
    VALID_SIDES,
    VALID_VERDICTS,
    VERDICT_FAIL,
    VERDICT_PASS,
    CommentPayload,
    Finding,
    GateDecision,
    PreflightResult,
    ReviewVerdict,
)

MAX_COMMENT_PAYLOAD_B64_LEN = 32_768
MAX_COMMENT_PAYLOAD_JSON_BYTES = 24_000
MAX_RENDERED_FINDINGS = 25
MAX_COMMENT_BODY_CHARS = 16_000
MAX_ERROR_DETAIL_CHARS = 240

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_BIDI_CHARS_RE = re.compile(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_SECRET_PATTERNS = (
    re.compile(r"sk-ant-[A-Za-z0-9_-]{8,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{16,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"),
)
_URL_USERINFO_RE = re.compile(r"(?<=://)[^/\s?#]+(?=@)")
_API_KEY_HEADER_RE = re.compile(r"(?i)\bx-api-key\s*[:=]\s*['\"]?[^\s,;\"'\r\n]+['\"]?")
_MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\([^)]*\)")
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
_MENTION_RE = re.compile(r"(?<![A-Za-z0-9_`-])@([A-Za-z0-9](?:[A-Za-z0-9_/-]{0,62}[A-Za-z0-9])?)")
_WS_RE = re.compile(r"\s+")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key rejected: {key!r}")
        obj[key] = value
    return obj


def _is_sha(value: str) -> bool:
    return isinstance(value, str) and bool(SHA_RE.fullmatch(value))


def _is_explicit_model_id(value: str) -> bool:
    cleaned = (value or "").strip()
    if not cleaned:
        return False
    lowered = cleaned.lower()
    if lowered in DISALLOWED_MODEL_ALIASES or lowered.endswith("-latest"):
        return False
    return bool(MODEL_ID_RE.fullmatch(cleaned))


def _strip_unsafe_chars(text: str) -> str:
    cleaned = _CONTROL_CHARS_RE.sub("", text or "")
    cleaned = _BIDI_CHARS_RE.sub("", cleaned)
    return cleaned


def redact_secrets(text: str) -> str:
    """Redact common API keys and bearer tokens as a defense-in-depth safety net."""
    cleaned = text
    for pattern in _SECRET_PATTERNS:
        cleaned = pattern.sub("[REDACTED]", cleaned)
    return cleaned


def sanitize_error_detail(
    text: str,
    *,
    secrets: Sequence[str] = (),
    max_chars: int = MAX_ERROR_DETAIL_CHARS,
    fallback: str = "",
) -> str:
    """Sanitize, redact, collapse to a single line, and bound an error detail string."""
    candidates_set: set[str] = set()
    for raw in secrets:
        if not isinstance(raw, str) or not raw:
            continue
        stripped = raw.strip()
        if not stripped:
            continue
        candidates_set.add(raw)
        candidates_set.add(stripped)
        quoted = urllib.parse.quote(stripped, safe="")
        if quoted:
            candidates_set.add(quoted)
    secret_candidates = sorted(candidates_set, key=len, reverse=True)

    def _clean(value: str) -> str:
        cleaned = value
        for secret in secret_candidates:
            cleaned = cleaned.replace(secret, "[REDACTED]")
        cleaned = _strip_unsafe_chars(cleaned)
        for secret in secret_candidates:
            cleaned = cleaned.replace(secret, "[REDACTED]")
        cleaned = redact_secrets(cleaned)
        cleaned = _URL_USERINFO_RE.sub("[REDACTED]", cleaned)
        cleaned = _API_KEY_HEADER_RE.sub("x-api-key: [REDACTED]", cleaned)
        return _WS_RE.sub(" ", cleaned).strip()

    cleaned = _clean(text if isinstance(text, str) else "")
    if not cleaned and fallback:
        cleaned = _clean(fallback if isinstance(fallback, str) else "")

    effective_max = max(4, max_chars)
    if len(cleaned) > effective_max:
        cleaned = cleaned[: effective_max - 3].rstrip() + "..."
    return cleaned


def sanitize_markdown_text(text: str, *, max_chars: int = 2000, single_line: bool = False) -> str:
    """Sanitize untrusted/model text before embedding in GitHub Markdown summaries or comments."""
    cleaned = redact_secrets(_strip_unsafe_chars(text))
    # Neutralize HTML comment markers so untrusted content can never spoof dedup markers.
    cleaned = cleaned.replace("<!--", "[comment-open]").replace("-->", "[comment-close]")
    # Neutralize Markdown images and links to prevent tracking pixels or phishing/javascript URLs.
    cleaned = _MD_IMAGE_RE.sub(lambda m: f"[image: {m.group(1).strip() or 'removed'}]", cleaned)
    cleaned = _MD_LINK_RE.sub(lambda m: m.group(1), cleaned)
    # Escape raw HTML angle brackets.
    cleaned = cleaned.replace("<", "&lt;").replace(">", "&gt;")
    # Neutralize GitHub @mentions so comments never ping arbitrary users or teams.
    cleaned = _MENTION_RE.sub(r"[@]\1", cleaned)
    # Prevent fenced code block breakout.
    cleaned = cleaned.replace("```", "'''")

    if single_line:
        cleaned = _WS_RE.sub(" ", cleaned).strip()
    else:
        lines = [line.rstrip() for line in cleaned.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
        cleaned = "\n".join(lines).strip()

    if len(cleaned) > max_chars:
        cleaned = cleaned[: max_chars - 3].rstrip() + "..."
    return cleaned


def sanitize_table_cell(text: str, *, max_chars: int = 240) -> str:
    """Sanitize text for safe rendering inside a Markdown table cell."""
    cleaned = sanitize_markdown_text(text, max_chars=max_chars, single_line=True)
    cleaned = cleaned.replace("|", "\\|").replace("`", "'")
    return cleaned


def sanitize_inline_code(text: str, *, max_chars: int = 180) -> str:
    """Sanitize text intended to sit inside backtick inline code spans."""
    cleaned = sanitize_markdown_text(text, max_chars=max_chars, single_line=True)
    cleaned = cleaned.replace("`", "'").replace("|", "\\|")
    return cleaned


def _norm_dedup_token(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (value or "").lower()).strip()


def deduplicate_findings(findings: Sequence[Finding]) -> tuple[tuple[Finding, ...], int]:
    """Deduplicate findings deterministically while preserving the highest severity."""
    kept: list[Finding] = []
    by_title_key: dict[tuple[str, str, int, str, str], int] = {}
    by_evidence_key: dict[tuple[str, str, int, str, str], int] = {}
    duplicates = 0

    for finding in findings:
        title_key = (
            finding.file,
            finding.side,
            finding.line,
            finding.category,
            _norm_dedup_token(finding.title),
        )
        ev_token = _norm_dedup_token(finding.evidence)
        evidence_key = (
            finding.file,
            finding.side,
            finding.line,
            finding.category,
            ev_token,
        )

        existing_idx = by_title_key.get(title_key)
        if existing_idx is None and ev_token:
            existing_idx = by_evidence_key.get(evidence_key)

        if existing_idx is None:
            idx = len(kept)
            kept.append(finding)
            by_title_key[title_key] = idx
            if ev_token:
                by_evidence_key[evidence_key] = idx
        else:
            duplicates += 1
            current = kept[existing_idx]
            # Fail closed: always preserve the higher-severity finding on collision.
            if SEVERITY_RANK.get(finding.severity, 99) < SEVERITY_RANK.get(current.severity, 99):
                kept[existing_idx] = finding
            by_title_key[title_key] = existing_idx
            if ev_token:
                by_evidence_key[evidence_key] = existing_idx

    ordered = tuple(
        sorted(
            kept,
            key=lambda f: (
                SEVERITY_RANK.get(f.severity, 99),
                f.file,
                f.line,
                f.side,
                f.category,
                f.title.lower(),
            ),
        )
    )
    return ordered, duplicates


def build_comment_marker(repository: str, pr_number: int) -> str:
    """Return canonical hidden HTML dedup marker bound to repo and PR number."""
    repo = repository.strip()
    if not REPO_RE.fullmatch(repo):
        raise ValueError(f"Invalid repository for comment marker: {repository!r}")
    if not isinstance(pr_number, int) or isinstance(pr_number, bool) or pr_number <= 0:
        raise ValueError(f"Invalid PR number for comment marker: {pr_number!r}")
    return f"<!-- claude-review-gate:summary:v1 repo={repo} pr={pr_number} -->"


def is_valid_comment_marker_leading(body: Any, marker: str) -> bool:
    """Return True only when marker is the exact standalone first line at index 0."""
    if not isinstance(body, str) or not marker:
        return False
    first_line = body.replace("\r\n", "\n").split("\n", 1)[0]
    return first_line == marker


def validate_comment_payload(
    payload: CommentPayload,
    *,
    require_final: bool = True,
    enforcement_capable_providers: Collection[str] = ENFORCEMENT_CAPABLE_PROVIDERS,
) -> None:
    """Strictly validate CommentPayload consistency and completeness; raise ValueError on flaw."""
    if payload.schema_version != COMMENT_PAYLOAD_SCHEMA_VERSION:
        raise ValueError(f"Unsupported comment payload schema_version: {payload.schema_version!r}")
    if not REPO_RE.fullmatch(payload.repository):
        raise ValueError(f"Invalid repository in comment payload: {payload.repository!r}")
    if isinstance(payload.pr_number, bool) or not isinstance(payload.pr_number, int) or payload.pr_number <= 0:
        raise ValueError(f"Invalid pr_number in comment payload: {payload.pr_number!r}")

    if not _is_sha(payload.expected_head_sha):
        raise ValueError(f"Invalid expected_head_sha in comment payload: {payload.expected_head_sha!r}")
    if not _is_sha(payload.expected_base_sha):
        raise ValueError(f"Invalid expected_base_sha in comment payload: {payload.expected_base_sha!r}")
    if payload.expected_head_sha == payload.expected_base_sha:
        raise ValueError("expected_head_sha and expected_base_sha must differ in comment payload")

    if payload.reviewed_head_sha and not _is_sha(payload.reviewed_head_sha):
        raise ValueError(f"Invalid reviewed_head_sha in comment payload: {payload.reviewed_head_sha!r}")
    if payload.reviewed_base_sha and not _is_sha(payload.reviewed_base_sha):
        raise ValueError(f"Invalid reviewed_base_sha in comment payload: {payload.reviewed_base_sha!r}")
    if (
        payload.reviewed_head_sha
        and payload.reviewed_base_sha
        and payload.reviewed_head_sha == payload.reviewed_base_sha
    ):
        raise ValueError("reviewed_head_sha and reviewed_base_sha must differ in comment payload")

    if payload.verdict not in VALID_VERDICTS:
        raise ValueError(f"Invalid verdict in comment payload: {payload.verdict!r}")
    if not isinstance(payload.gate_passed, bool):
        raise ValueError("gate_passed in comment payload must be boolean")
    if payload.enforcement_mode not in ALLOWED_MODES:
        raise ValueError(f"Invalid enforcement_mode in comment payload: {payload.enforcement_mode!r}")
    if not payload.reason_code.strip():
        raise ValueError("reason_code must be non-empty in comment payload")
    if not payload.summary.strip():
        raise ValueError("summary must be non-empty in comment payload")

    provider = payload.provider.strip().lower()
    if not provider:
        raise ValueError("provider must be non-empty in comment payload")

    for field_name, val in (
        ("blocking_count", payload.blocking_count),
        ("total_findings", payload.total_findings),
        ("deduplicated_count", payload.deduplicated_count),
    ):
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ValueError(f"Invalid {field_name} in comment payload: {val!r}")

    if len(payload.findings) > MAX_RENDERED_FINDINGS:
        raise ValueError("Too many findings in comment payload")
    if payload.total_findings < len(payload.findings):
        raise ValueError("total_findings cannot be smaller than embedded findings count")
    if payload.blocking_count > payload.total_findings:
        raise ValueError("blocking_count cannot exceed total_findings")

    actual_blocking = 0
    for finding in payload.findings:
        if (
            finding.severity not in VALID_SEVERITIES
            or finding.category not in VALID_CATEGORIES
            or finding.side not in VALID_SIDES
        ):
            raise ValueError("Invalid finding severity/category/side in comment payload")
        if isinstance(finding.line, bool) or not isinstance(finding.line, int) or finding.line < 1:
            raise ValueError("Invalid finding line in comment payload")
        if (
            not finding.file.strip()
            or not finding.title.strip()
            or not finding.evidence.strip()
            or not finding.description.strip()
            or not finding.recommendation.strip()
        ):
            raise ValueError("Incomplete finding fields in comment payload")
        if finding.severity in BLOCKING_SEVERITIES:
            actual_blocking += 1

    if payload.blocking_count < actual_blocking:
        raise ValueError("blocking_count is smaller than blocking findings present in payload")

    if not require_final:
        return

    expected_gate_passed = payload.verdict == VERDICT_PASS
    if payload.gate_passed is not expected_gate_passed:
        raise ValueError(
            f"Contradictory verdict={payload.verdict!r} and gate_passed={payload.gate_passed!r}"
        )

    if payload.verdict == VERDICT_PASS:
        if payload.reason_code != "APPROVED":
            raise ValueError(
                f"PASS comment payload requires reason_code='APPROVED', got {payload.reason_code!r}"
            )
        if payload.reviewed_head_sha != payload.expected_head_sha:
            raise ValueError(
                "PASS comment payload reviewed_head_sha must match expected_head_sha"
            )
        if payload.reviewed_base_sha != payload.expected_base_sha:
            raise ValueError(
                "PASS comment payload reviewed_base_sha must match expected_base_sha"
            )
        if payload.blocking_count != 0 or actual_blocking != 0:
            raise ValueError("PASS comment payload cannot carry blocking findings")
        if provider not in {p.lower() for p in enforcement_capable_providers}:
            raise ValueError(
                f"PASS comment payload requires an enforcement-capable provider, got {provider!r}"
            )
        if provider == "anthropic" and not _is_explicit_model_id(payload.model):
            raise ValueError("PASS comment payload for anthropic requires an explicit pinned model")
    elif payload.verdict == VERDICT_FAIL and payload.reason_code == "APPROVED":
        raise ValueError("Contradictory FAIL comment payload with reason_code='APPROVED'")


def encode_comment_payload(payload: CommentPayload) -> str:
    """Serialize CommentPayload into a compact, bounded single-line base64 string."""
    deduped, extra_dups = deduplicate_findings(payload.findings)
    findings_list = [
        {
            "severity": f.severity,
            "category": f.category,
            "file": sanitize_inline_code(f.file, max_chars=240),
            "line": f.line,
            "side": f.side,
            "title": sanitize_markdown_text(f.title, max_chars=200, single_line=True),
            "evidence": sanitize_inline_code(f.evidence, max_chars=180),
            "description": sanitize_markdown_text(f.description, max_chars=400, single_line=True),
            "recommendation": sanitize_markdown_text(
                f.recommendation, max_chars=400, single_line=True
            ),
        }
        for f in deduped[:MAX_RENDERED_FINDINGS]
    ]

    data: dict[str, Any] = {
        "schema_version": COMMENT_PAYLOAD_SCHEMA_VERSION,
        "repository": payload.repository,
        "pr_number": payload.pr_number,
        "expected_head_sha": payload.expected_head_sha,
        "reviewed_head_sha": payload.reviewed_head_sha,
        "expected_base_sha": payload.expected_base_sha,
        "reviewed_base_sha": payload.reviewed_base_sha,
        "verdict": payload.verdict,
        "reason_code": payload.reason_code,
        "enforcement_mode": payload.enforcement_mode,
        "gate_passed": payload.gate_passed,
        "provider": payload.provider,
        "model": payload.model,
        "blocking_count": payload.blocking_count,
        "total_findings": payload.total_findings,
        "deduplicated_count": payload.deduplicated_count + extra_dups,
        "summary": sanitize_markdown_text(payload.summary, max_chars=1200, single_line=True),
        "findings": findings_list,
    }

    raw_bytes = json.dumps(data, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    # If large finding list exceeds budget, trim findings deterministically rather than failing.
    while len(raw_bytes) > MAX_COMMENT_PAYLOAD_JSON_BYTES and findings_list:
        findings_list.pop()
        data["findings"] = findings_list
        raw_bytes = json.dumps(data, separators=(",", ":"), ensure_ascii=True).encode("utf-8")

    if len(raw_bytes) > MAX_COMMENT_PAYLOAD_JSON_BYTES:
        data["summary"] = sanitize_markdown_text(payload.summary, max_chars=300, single_line=True)
        raw_bytes = json.dumps(data, separators=(",", ":"), ensure_ascii=True).encode("utf-8")

    encoded = base64.b64encode(raw_bytes).decode("ascii")
    if len(encoded) > MAX_COMMENT_PAYLOAD_B64_LEN:
        raise ValueError("Comment payload exceeded maximum encoded size")
    return encoded


def decode_comment_payload(encoded: str, *, require_final: bool = True) -> CommentPayload:
    """Decode and strictly validate a base64-encoded CommentPayload."""
    cleaned = (encoded or "").strip()
    if not cleaned:
        raise ValueError("Comment payload is empty")
    if len(cleaned) > MAX_COMMENT_PAYLOAD_B64_LEN:
        raise ValueError("Comment payload exceeds maximum allowed size")
    if "\n" in cleaned or "\r" in cleaned:
        raise ValueError("Comment payload must be single-line base64")

    try:
        raw_bytes = base64.b64decode(cleaned.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError("Comment payload is not valid base64") from exc

    if len(raw_bytes) > MAX_COMMENT_PAYLOAD_JSON_BYTES:
        raise ValueError("Decoded comment payload exceeds maximum JSON size")

    try:
        data = json.loads(
            raw_bytes.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"Comment payload is not valid UTF-8 JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("Comment payload must be a JSON object")
    if data.get("schema_version") != COMMENT_PAYLOAD_SCHEMA_VERSION:
        raise ValueError(f"Unsupported comment payload schema_version: {data.get('schema_version')!r}")

    repository = str(data.get("repository") or "").strip()
    pr_number = data.get("pr_number")
    verdict = str(data.get("verdict") or "").strip()
    gate_passed = data.get("gate_passed")
    blocking_count = data.get("blocking_count")
    total_findings = data.get("total_findings")
    deduplicated_count = data.get("deduplicated_count", 0)

    raw_findings = data.get("findings")
    if not isinstance(raw_findings, list) or len(raw_findings) > MAX_RENDERED_FINDINGS:
        raise ValueError("Invalid findings list in comment payload")

    parsed_findings: list[Finding] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            raise ValueError("Malformed finding entry in comment payload")
        sev = str(item.get("severity") or "")
        cat = str(item.get("category") or "")
        side = str(item.get("side") or "RIGHT")
        line = item.get("line")
        if sev not in VALID_SEVERITIES or cat not in VALID_CATEGORIES or side not in VALID_SIDES:
            raise ValueError("Invalid finding severity/category/side in comment payload")
        if isinstance(line, bool) or not isinstance(line, int) or line < 1:
            raise ValueError("Invalid finding line in comment payload")
        parsed_findings.append(
            Finding(
                severity=sev,
                category=cat,
                file=sanitize_inline_code(str(item.get("file") or ""), max_chars=240),
                line=line,
                side=side,
                title=sanitize_markdown_text(str(item.get("title") or ""), max_chars=200, single_line=True),
                evidence=sanitize_inline_code(str(item.get("evidence") or ""), max_chars=180),
                description=sanitize_markdown_text(
                    str(item.get("description") or ""), max_chars=400, single_line=True
                ),
                recommendation=sanitize_markdown_text(
                    str(item.get("recommendation") or ""), max_chars=400, single_line=True
                ),
            )
        )

    payload = CommentPayload(
        schema_version=COMMENT_PAYLOAD_SCHEMA_VERSION,
        repository=repository,
        pr_number=pr_number,
        expected_head_sha=str(data.get("expected_head_sha") or "").strip(),
        reviewed_head_sha=str(data.get("reviewed_head_sha") or "").strip(),
        expected_base_sha=str(data.get("expected_base_sha") or "").strip(),
        reviewed_base_sha=str(data.get("reviewed_base_sha") or "").strip(),
        verdict=verdict,
        reason_code=sanitize_inline_code(str(data.get("reason_code") or ""), max_chars=80),
        enforcement_mode=sanitize_inline_code(str(data.get("enforcement_mode") or ""), max_chars=40),
        gate_passed=gate_passed,
        provider=sanitize_inline_code(str(data.get("provider") or ""), max_chars=40),
        model=sanitize_inline_code(str(data.get("model") or ""), max_chars=128),
        blocking_count=blocking_count,
        total_findings=total_findings,
        deduplicated_count=deduplicated_count,
        summary=sanitize_markdown_text(str(data.get("summary") or ""), max_chars=1200, single_line=True),
        findings=tuple(parsed_findings),
    )
    validate_comment_payload(payload, require_final=require_final)
    return payload


def format_preflight_summary(result: PreflightResult) -> str:
    """Render sanitized Markdown summary for preflight."""
    safe_detail = sanitize_markdown_text(result.reason_detail, max_chars=500, single_line=True)
    return "\n".join(
        [
            "### Claude Review Gate — Preflight",
            f"- **Eligible:** `{str(result.eligible).lower()}`",
            f"- **Reason:** `{sanitize_inline_code(result.reason_code)}` — {safe_detail}",
            f"- **Mode:** `{sanitize_inline_code(result.mode)}`",
            f"- **PR:** `{sanitize_inline_code(result.repository)}#{result.pr_number}`",
            f"- **Head SHA:** `{sanitize_inline_code(result.head_sha or 'n/a')}`",
            f"- **Base SHA:** `{sanitize_inline_code(result.base_sha or 'n/a')}`",
        ]
    )


def _render_findings_table(findings: Sequence[Finding]) -> list[str]:
    if not findings:
        return []
    lines = [
        "",
        "| Severity | Category | Location | Title | Evidence | Recommendation |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for finding in findings[:MAX_RENDERED_FINDINGS]:
        loc = f"`{sanitize_inline_code(finding.file, max_chars=160)}:{finding.line}` ({finding.side})"
        title = sanitize_table_cell(finding.title, max_chars=140)
        evidence = f"`{sanitize_inline_code(finding.evidence, max_chars=120)}`" if finding.evidence else "n/a"
        rec = sanitize_table_cell(finding.recommendation, max_chars=180)
        lines.append(
            f"| `{finding.severity}` | `{finding.category}` | {loc} | {title} | {evidence} | {rec} |"
        )
    if len(findings) > MAX_RENDERED_FINDINGS:
        omitted = len(findings) - MAX_RENDERED_FINDINGS
        lines.append("")
        lines.append(f"_({omitted} additional verified finding(s) omitted for brevity.)_")
    return lines


def format_review_summary(verdict: ReviewVerdict) -> str:
    """Render deduplicated, sanitized Markdown summary for the read-only review step."""
    deduped, extra_dups = deduplicate_findings(verdict.findings)
    total_dups = verdict.deduplicated_count + extra_dups
    safe_summary = sanitize_markdown_text(verdict.summary, max_chars=1500, single_line=True)
    lines = [
        "### Claude Review Gate — Read-Only Defensive Review",
        f"- **Verdict:** `{verdict.verdict}` (`{sanitize_inline_code(verdict.reason_code)}`)",
        f"- **Exact Head Verified:** `{str(verdict.exact_head_verified).lower()}`",
        f"- **Reviewed Head SHA:** `{sanitize_inline_code(verdict.reviewed_head_sha or 'n/a')}`",
        f"- **Reviewed Base SHA:** `{sanitize_inline_code(verdict.base_sha if verdict.exact_head_verified else 'n/a')}`",
        f"- **Provider / Model:** `{sanitize_inline_code(verdict.provider or 'n/a')}` / `{sanitize_inline_code(verdict.model or 'n/a')}`",
        (
            f"- **Blocking Findings:** `{verdict.blocking_count}` "
            f"(verified `{len(deduped)}`, deduplicated `{total_dups}`, "
            f"unverified rejected `{verdict.rejected_findings_count}`)"
        ),
        "",
        f"**Summary:** {safe_summary}",
    ]
    lines.extend(_render_findings_table(deduped))
    return "\n".join(lines)


def format_gate_summary(decision: GateDecision) -> str:
    """Render sanitized Markdown summary for the final gate decision."""
    safe_detail = sanitize_markdown_text(decision.reason_detail, max_chars=500, single_line=True)
    return "\n".join(
        [
            "### Claude Review Gate — Final Decision",
            f"- **Verdict:** `{decision.verdict}` (`{sanitize_inline_code(decision.reason_code)}`)",
            f"- **Enforcement Mode:** `{sanitize_inline_code(decision.enforcement_mode)}`",
            f"- **Gate Passed:** `{str(decision.gate_passed).lower()}`",
            f"- **Provider / Model:** `{sanitize_inline_code(decision.provider or 'n/a')}` / `{sanitize_inline_code(decision.model or 'n/a')}`",
            f"- **Expected Head SHA:** `{sanitize_inline_code(decision.expected_head_sha or 'n/a')}`",
            f"- **Reviewed Head SHA:** `{sanitize_inline_code(decision.reviewed_head_sha or 'n/a')}`",
            f"- **Expected Base SHA:** `{sanitize_inline_code(decision.expected_base_sha or 'n/a')}`",
            f"- **Reviewed Base SHA:** `{sanitize_inline_code(decision.reviewed_base_sha or 'n/a')}`",
            f"- **Detail:** {safe_detail}",
        ]
    )


def render_pr_comment_markdown(payload: CommentPayload) -> str:
    """Render the single deduplicated, sanitized PR summary comment."""
    marker = build_comment_marker(payload.repository, payload.pr_number)
    deduped, extra_dups = deduplicate_findings(payload.findings)
    total_dups = payload.deduplicated_count + extra_dups
    safe_summary = sanitize_markdown_text(payload.summary, max_chars=1200, single_line=True)

    lines = [
        marker,
        "### Claude Review Gate — Automated Defensive Review Summary",
        "",
        f"- **Verdict:** `{payload.verdict}` (`{sanitize_inline_code(payload.reason_code)}`)",
        f"- **Enforcement Mode:** `{sanitize_inline_code(payload.enforcement_mode)}`",
        f"- **Gate Passed:** `{str(payload.gate_passed).lower()}`",
        f"- **Exact Head SHA:** `{sanitize_inline_code(payload.expected_head_sha or 'n/a')}`",
        f"- **Reviewed Head SHA:** `{sanitize_inline_code(payload.reviewed_head_sha or 'n/a')}`",
        f"- **Exact Base SHA:** `{sanitize_inline_code(payload.expected_base_sha or 'n/a')}`",
        f"- **Reviewed Base SHA:** `{sanitize_inline_code(payload.reviewed_base_sha or 'n/a')}`",
        f"- **Provider / Model:** `{sanitize_inline_code(payload.provider or 'n/a')}` / `{sanitize_inline_code(payload.model or 'n/a')}`",
        (
            f"- **Blocking Findings:** `{payload.blocking_count}` "
            f"(total verified `{payload.total_findings}`, deduplicated `{total_dups}`)"
        ),
        "",
        f"**Summary:** {safe_summary}",
    ]
    lines.extend(_render_findings_table(deduped))
    lines.extend(
        [
            "",
            "_Read-only defensive review summary. This gate never approves or merges pull requests; "
            "human reviews and branch protection / rulesets remain independently enforced._",
        ]
    )
    rendered = "\n".join(lines).strip()
    if len(rendered) > MAX_COMMENT_BODY_CHARS:
        rendered = rendered[: MAX_COMMENT_BODY_CHARS - 24].rstrip() + "\n\n_(summary truncated)_"
    return rendered

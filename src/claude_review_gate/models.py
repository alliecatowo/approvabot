"""Data models and security policy constants for claude-review-gate."""

from __future__ import annotations

import re
from dataclasses import dataclass

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

ALLOWED_EVENTS = frozenset({"pull_request"})
ALLOWED_PR_ACTIONS = frozenset(
    {"opened", "synchronize", "reopened", "labeled", "ready_for_review"}
)
ALLOWED_MODES = frozenset({"report-only", "enforce"})
ALLOWED_OPT_IN_MODES = frozenset({"label", "always-same-repo"})
ALLOWED_PROVIDERS = frozenset({"none", "mock", "anthropic"})

# Only repository maintainers/collaborators may trigger automated reviews.
MAX_TRUSTED_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})

VERDICT_PASS = "PASS"
VERDICT_FAIL = "FAIL"
VALID_VERDICTS = frozenset({VERDICT_PASS, VERDICT_FAIL})

VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
BLOCKING_SEVERITIES = frozenset({"critical", "high"})
VALID_CATEGORIES = frozenset(
    {"security", "correctness", "reliability", "maintainability", "policy"}
)

VERDICT_SCHEMA_VERSION = "1.0"


@dataclass(frozen=True)
class GateConfig:
    """Validated runtime configuration for the reviewer gate."""

    mode: str = "report-only"
    opt_in_mode: str = "label"
    opt_in_label: str = "claude-review"
    provider: str = "none"
    model: str = "claude-sonnet-4-20250514"
    max_diff_bytes: int = 120_000
    max_files: int = 40
    allowed_associations: tuple[str, ...] = ("OWNER", "MEMBER", "COLLABORATOR")
    allow_draft: bool = False


@dataclass(frozen=True)
class PullRequestContext:
    """Normalized pull request metadata used for trust and SHA checks."""

    event_name: str
    action: str
    repository: str
    pr_number: int
    state: str
    draft: bool
    head_sha: str
    base_sha: str
    head_repo_full_name: str
    head_repo_id: int | None
    head_repo_fork: bool
    base_repo_full_name: str
    base_repo_id: int | None
    is_cross_repository: bool
    author_login: str
    author_association: str
    labels: tuple[str, ...]
    title: str
    body: str


@dataclass(frozen=True)
class DiffFile:
    """Single changed file patch fetched from GitHub compare API."""

    filename: str
    status: str
    additions: int
    deletions: int
    changes: int
    patch: str


@dataclass(frozen=True)
class DiffBundle:
    """Bounded immutable diff bundle between base_sha and head_sha."""

    repository: str
    base_sha: str
    head_sha: str
    files: tuple[DiffFile, ...]
    total_bytes: int


@dataclass(frozen=True)
class PreflightResult:
    """Result of preflight trust, opt-in, and configuration evaluation."""

    eligible: bool
    reason_code: str
    reason_detail: str
    mode: str
    head_sha: str
    base_sha: str
    pr_number: int
    repository: str
    config_valid: bool = True


@dataclass(frozen=True)
class Finding:
    """Single defensive code review finding."""

    severity: str
    category: str
    file: str
    line: int
    title: str
    description: str
    recommendation: str


@dataclass(frozen=True)
class ReviewVerdict:
    """Strict, head-bound review outcome."""

    verdict: str
    reason_code: str
    reason_detail: str
    reviewed_head_sha: str
    base_sha: str
    repository: str
    pr_number: int
    summary: str
    findings: tuple[Finding, ...]
    provider: str
    model: str
    exact_head_verified: bool

    @property
    def blocking_count(self) -> int:
        """Count findings with blocking severity."""
        return sum(1 for f in self.findings if f.severity in BLOCKING_SEVERITIES)


@dataclass(frozen=True)
class GateDecision:
    """Final enforcement decision emitted by the gate job."""

    verdict: str
    reason_code: str
    reason_detail: str
    enforcement_mode: str
    exit_code: int
    gate_passed: bool
    reviewed_head_sha: str
    expected_head_sha: str

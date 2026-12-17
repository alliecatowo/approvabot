"""Clean-room, fail-closed, read-only GitHub Claude code reviewer gate."""

from .models import (
    ALLOWED_EVENTS,
    ALLOWED_MODES,
    ALLOWED_OPT_IN_MODES,
    ALLOWED_PR_ACTIONS,
    ALLOWED_PROVIDERS,
    BLOCKING_SEVERITIES,
    MAX_TRUSTED_ASSOCIATIONS,
    VERDICT_FAIL,
    VERDICT_PASS,
    VERDICT_SCHEMA_VERSION,
    DiffBundle,
    DiffFile,
    Finding,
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
    parse_allowed_associations,
    validate_config,
)
from .verdict import parse_and_validate_verdict

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "ALLOWED_EVENTS",
    "ALLOWED_MODES",
    "ALLOWED_OPT_IN_MODES",
    "ALLOWED_PR_ACTIONS",
    "ALLOWED_PROVIDERS",
    "BLOCKING_SEVERITIES",
    "MAX_TRUSTED_ASSOCIATIONS",
    "VERDICT_FAIL",
    "VERDICT_PASS",
    "VERDICT_SCHEMA_VERSION",
    "DiffBundle",
    "DiffFile",
    "Finding",
    "GateConfig",
    "GateDecision",
    "PreflightResult",
    "PullRequestContext",
    "ReviewVerdict",
    "context_from_github_event",
    "context_from_live_pr",
    "evaluate_gate",
    "evaluate_preflight",
    "is_valid_sha",
    "parse_allowed_associations",
    "parse_and_validate_verdict",
    "validate_config",
]

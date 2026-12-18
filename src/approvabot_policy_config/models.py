"""Typed models, schema bounds, and immutable security floor for ApprovaBot base policy."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from claude_review_gate.models import (
    BLOCKING_SEVERITIES as CORE_MANDATORY_BLOCKING_SEVERITIES,
    MAX_TRUSTED_ASSOCIATIONS,
    GateConfig,
)

BASE_CONFIG_SCHEMA_VERSION = "1.0"

CANONICAL_REVIEWERS_MD_PATH = "REVIEWERS.md"
CANONICAL_BASE_CONFIG_PATH = ".github/approvabot.json"
CANONICAL_POLICY_PATHS: tuple[str, ...] = (
    CANONICAL_BASE_CONFIG_PATH,
    CANONICAL_REVIEWERS_MD_PATH,
)

# Byte and item ceilings (immutable upper bounds)
MAX_BASE_CONFIG_BYTES = 16_384
MAX_REVIEWERS_MD_BYTES_CEILING = 32_768
MIN_REVIEWERS_MD_BYTES = 512
DEFAULT_MAX_REVIEWERS_MD_BYTES = 16_384

MAX_DOCS_POINTERS = 10
MAX_EXCLUDE_GUIDANCE_PATHS = 20
MAX_REQUIRED_CRITERIA = 20
MAX_CRITERION_CHARS = 240
MAX_PATH_CHARS = 240

# Immutable diff, file, and turn bounds
MIN_DIFF_BYTES = 1024
MAX_DIFF_BYTES_CEILING = 500_000
DEFAULT_MAX_DIFF_BYTES = 120_000

MIN_FILES = 1
MAX_FILES_CEILING = 200
DEFAULT_MAX_FILES = 40

MIN_TURNS = 1
MAX_TURNS_CEILING = 1

# Review option enumerations
ALLOWED_DEPTHS = frozenset({"standard", "focused"})
DEFAULT_DEPTH = "standard"

ALLOWED_STRICTNESS = frozenset({"standard", "strict"})
STRICTNESS_RANK: dict[str, int] = {
    "standard": 0,
    "strict": 1,
}
DEFAULT_STRICTNESS = "standard"

MANDATORY_BLOCKING_SEVERITIES = CORE_MANDATORY_BLOCKING_SEVERITIES
ALLOWED_BLOCKING_SEVERITIES = frozenset({"critical", "high", "medium"})
DEFAULT_BLOCKING_SEVERITIES: tuple[str, ...] = ("critical", "high")

ALLOWED_COMMAND_POLICY_MODES = frozenset({"disabled"})
DEFAULT_COMMAND_POLICY_MODE = "disabled"

VALID_CONFIG_SOURCES = frozenset({"none", "base_config"})

# Standard agent / harness file patterns excluded unless explicitly opted in
DEFAULT_HARNESS_FILENAMES = frozenset({"AGENTS.md", "CLAUDE.md"})
DEFAULT_HARNESS_DIR_PREFIXES: tuple[str, ...] = (".claude/", ".agents/")

# Fail-closed reason codes
REASON_OK = "OK"
REASON_BASE_SHA_MISMATCH = "CONFIG_BASE_SHA_MISMATCH"
REASON_STALE_BASE = "CONFIG_STALE_BASE"
REASON_HEAD_SHA_MISMATCH = "CONFIG_HEAD_SHA_MISMATCH"
REASON_INVALID_BASE_SHA = "CONFIG_INVALID_BASE_SHA"
REASON_INVALID_HEAD_SHA = "CONFIG_INVALID_HEAD_SHA"
REASON_INVALID_CALLER_POLICY = "CONFIG_INVALID_CALLER_POLICY"
REASON_SCHEMA_ERROR = "CONFIG_SCHEMA_ERROR"
REASON_CAPABILITY_ESCALATION_REJECTED = "CONFIG_CAPABILITY_ESCALATION_REJECTED"
REASON_TOO_LARGE = "CONFIG_TOO_LARGE"
REASON_UNSAFE_FILE = "CONFIG_UNSAFE_FILE"
REASON_READ_ERROR = "CONFIG_READ_ERROR"


class BasePolicyError(ValueError):
    """Fail-closed policy loading or schema validation error."""

    def __init__(self, reason_code: str, reason_detail: str) -> None:
        super().__init__(f"{reason_code}: {reason_detail}")
        self.reason_code = reason_code
        self.reason_detail = reason_detail


@dataclass(frozen=True)
class ImmutableSecurityFloor:
    """Non-negotiable invariants that neither base config nor REVIEWERS.md can weaken."""

    allow_fork_prs: bool = False
    require_exact_head_base: bool = True
    require_changed_line_evidence: bool = True
    allow_auto_approve: bool = False
    bypass_required_acceptance: bool = False
    min_diff_bytes: int = MIN_DIFF_BYTES
    max_diff_bytes_ceiling: int = MAX_DIFF_BYTES_CEILING
    min_files: int = MIN_FILES
    max_files_ceiling: int = MAX_FILES_CEILING
    max_turns_ceiling: int = MAX_TURNS_CEILING
    max_trusted_associations: frozenset[str] = MAX_TRUSTED_ASSOCIATIONS
    mandatory_blocking_severities: frozenset[str] = MANDATORY_BLOCKING_SEVERITIES

    def __post_init__(self) -> None:
        if self.allow_fork_prs is not False:
            raise ValueError("Immutable floor violation: allow_fork_prs must remain False")
        if self.require_exact_head_base is not True:
            raise ValueError("Immutable floor violation: require_exact_head_base must remain True")
        if self.require_changed_line_evidence is not True:
            raise ValueError(
                "Immutable floor violation: require_changed_line_evidence must remain True"
            )
        if self.allow_auto_approve is not False:
            raise ValueError("Immutable floor violation: allow_auto_approve must remain False")
        if self.bypass_required_acceptance is not False:
            raise ValueError(
                "Immutable floor violation: bypass_required_acceptance must remain False"
            )
        if (
            type(self.min_diff_bytes) is not int
            or type(self.max_diff_bytes_ceiling) is not int
            or self.min_diff_bytes < MIN_DIFF_BYTES
            or self.max_diff_bytes_ceiling > MAX_DIFF_BYTES_CEILING
            or self.min_diff_bytes > self.max_diff_bytes_ceiling
        ):
            raise ValueError("Immutable floor violation: diff byte bounds out of safe range")
        if (
            type(self.min_files) is not int
            or type(self.max_files_ceiling) is not int
            or self.min_files < MIN_FILES
            or self.max_files_ceiling > MAX_FILES_CEILING
            or self.min_files > self.max_files_ceiling
        ):
            raise ValueError("Immutable floor violation: file bounds out of safe range")
        if type(self.max_turns_ceiling) is not int or self.max_turns_ceiling != MAX_TURNS_CEILING:
            raise ValueError("Immutable floor violation: max_turns_ceiling must remain 1")
        if not self.max_trusted_associations or not self.max_trusted_associations.issubset(
            MAX_TRUSTED_ASSOCIATIONS
        ):
            raise ValueError("Immutable floor violation: trusted associations exceeded ceiling")
        if not MANDATORY_BLOCKING_SEVERITIES.issubset(self.mandatory_blocking_severities):
            raise ValueError(
                "Immutable floor violation: mandatory blocking severities must include critical and high"
            )


IMMUTABLE_SECURITY_FLOOR = ImmutableSecurityFloor()


@dataclass(frozen=True)
class BaseFileEntry:
    """Single file snapshot fetched from an explicit commit SHA."""

    path: str
    fetched_ref_sha: str
    exists: bool
    content: bytes | str | None = None
    is_symlink: bool = False
    size_bytes: int | None = None


class BaseRefFetcher(Protocol):
    """Read-only interface fetching files strictly from a pinned base commit SHA."""

    def fetch_file(self, *, base_sha: str, relative_path: str) -> BaseFileEntry:
        """Fetch a single repo-relative file from the requested base_sha."""
        ...


@dataclass(frozen=True)
class BaseGuidanceConfig:
    """Validated `guidance` section from `.github/approvabot.json`."""

    use_reviewers_md: bool = True
    use_reviewers_md_explicit: bool = False
    max_reviewers_md_bytes: int = DEFAULT_MAX_REVIEWERS_MD_BYTES
    max_reviewers_md_bytes_explicit: bool = False
    docs_pointers: tuple[str, ...] = ()
    include_agents_files: bool = False
    include_agents_files_explicit: bool = False
    exclude_guidance_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class BaseReviewConfig:
    """Validated `review` section from `.github/approvabot.json`."""

    preferred_model: str = ""
    depth: str = DEFAULT_DEPTH
    depth_explicit: bool = False
    max_turns: int = MAX_TURNS_CEILING
    strictness: str = DEFAULT_STRICTNESS
    strictness_explicit: bool = False
    blocking_severities: tuple[str, ...] = DEFAULT_BLOCKING_SEVERITIES
    blocking_severities_explicit: bool = False
    max_diff_bytes: int | None = None
    max_files: int | None = None


@dataclass(frozen=True)
class BaseAcceptanceConfig:
    """Validated `acceptance` section from `.github/approvabot.json`."""

    required_criteria: tuple[str, ...] = ()


@dataclass(frozen=True)
class BaseCommandPolicyConfig:
    """Validated `command_policy` section from `.github/approvabot.json`."""

    mode: str = DEFAULT_COMMAND_POLICY_MODE


@dataclass(frozen=True)
class BaseRepoConfig:
    """Validated, immutable representation of base-owned `.github/approvabot.json`."""

    schema_version: str = BASE_CONFIG_SCHEMA_VERSION
    guidance: BaseGuidanceConfig = BaseGuidanceConfig()
    review: BaseReviewConfig = BaseReviewConfig()
    acceptance: BaseAcceptanceConfig = BaseAcceptanceConfig()
    command_policy: BaseCommandPolicyConfig = BaseCommandPolicyConfig()


@dataclass(frozen=True)
class CallerPolicy:
    """Trusted workflow/caller policy inputs (precedence strictly above base config)."""

    provider: str = "none"
    model: str = ""
    depth: str | None = None
    max_turns: int = MAX_TURNS_CEILING
    strictness: str = DEFAULT_STRICTNESS
    blocking_severities: tuple[str, ...] = DEFAULT_BLOCKING_SEVERITIES
    max_diff_bytes: int = DEFAULT_MAX_DIFF_BYTES
    max_files: int = DEFAULT_MAX_FILES
    allowed_associations: tuple[str, ...] = ("OWNER", "MEMBER", "COLLABORATOR")
    required_criteria: tuple[str, ...] = ()
    use_reviewers_md: bool = True
    max_reviewers_md_bytes: int = DEFAULT_MAX_REVIEWERS_MD_BYTES
    include_agents_files: bool | None = None
    exclude_guidance_paths: tuple[str, ...] = ()
    command_policy_mode: str = DEFAULT_COMMAND_POLICY_MODE

    @classmethod
    def from_gate_config(
        cls,
        gate_config: GateConfig,
        **overrides: Any,
    ) -> CallerPolicy:
        """Build a CallerPolicy anchored to an existing core GateConfig."""
        kwargs: dict[str, Any] = {
            "provider": gate_config.provider,
            "model": gate_config.model,
            "max_diff_bytes": gate_config.max_diff_bytes,
            "max_files": gate_config.max_files,
            "allowed_associations": gate_config.allowed_associations,
        }
        kwargs.update(overrides)
        return cls(**kwargs)


@dataclass(frozen=True)
class EffectivePolicy:
    """Frozen, auditable effective policy receipt resolved from base_sha."""

    valid: bool
    reason_code: str
    reason_detail: str
    base_sha: str
    head_sha: str = ""
    config_source: str = "none"
    config_sha256: str = ""
    reviewers_md_loaded: bool = False
    reviewers_md_sha256: str = ""
    reviewers_md_text: str = ""
    reviewers_md_truncated: bool = False
    pr_modifies_policy_files: tuple[str, ...] = ()
    policy_change_detected: bool = False
    provider: str = "none"
    model: str = ""
    depth: str = DEFAULT_DEPTH
    max_turns: int = MAX_TURNS_CEILING
    strictness: str = DEFAULT_STRICTNESS
    blocking_severities: tuple[str, ...] = DEFAULT_BLOCKING_SEVERITIES
    max_diff_bytes: int = DEFAULT_MAX_DIFF_BYTES
    max_files: int = DEFAULT_MAX_FILES
    allowed_associations: tuple[str, ...] = ("OWNER", "MEMBER", "COLLABORATOR")
    use_reviewers_md: bool = True
    max_reviewers_md_bytes: int = DEFAULT_MAX_REVIEWERS_MD_BYTES
    docs_pointers: tuple[str, ...] = ()
    include_agents_files: bool = False
    exclude_guidance_paths: tuple[str, ...] = ()
    required_criteria: tuple[str, ...] = ()
    command_policy_mode: str = DEFAULT_COMMAND_POLICY_MODE
    immutable_floor: ImmutableSecurityFloor = IMMUTABLE_SECURITY_FLOOR
    precedence_trace: tuple[str, ...] = ()

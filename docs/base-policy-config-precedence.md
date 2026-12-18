# ApprovaBot Base-Owned `REVIEWERS.md` & Small-Config Precedence

This document specifies the isolated base-owned policy loader and deterministic precedence resolver for **ApprovaBot** (Roadmap Issue `#5`). It defines how optional repository guidance (`REVIEWERS.md`) and small repository configuration (`.github/approvabot.json`) are discovered from the trusted base commit without weakening any immutable security boundary or letting pull requests escalate their own review.

## Trust Boundary & Base-Only Discovery

All repository policy discovery is bound strictly to the exact 40-character lowercase hex `base_sha` (`base_sha != head_sha`) through an explicit read-only `BaseRefFetcher` (such as `InMemoryBaseSnapshot` or `LocalBaseCheckoutFetcher`):

| Canonical Path | Optional | Hard Size Ceiling | Validation & Hygiene |
| --- | --- | --- | --- |
| `.github/approvabot.json` | Yes | `16,384` bytes | Strict UTF-8 JSON; duplicate keys, `NaN`/`Infinity`, NUL bytes, symlinks, and unknown keys fail closed. |
| `REVIEWERS.md` | Yes | `32,768` bytes | Strict UTF-8; rejects NUL bytes, C0/C1 control chars, symlinks, and traversal; sanitized, bounded, and wrapped as untrusted data. |

### Stale & Tampered Head-Change Protection

1. **Ref Binding (`CONFIG_BASE_SHA_MISMATCH`):** Every fetched `BaseFileEntry` must report `fetched_ref_sha == expected_base_sha` and `entry.path == relative_path`, even when a file is absent at that ref.
2. **Live Base Drift (`CONFIG_STALE_BASE`):** If `live_base_sha` or `PullRequestContext.base_sha` drifts from `expected_base_sha`, resolution fails closed immediately.
3. **PR Policy-Edit Detection:** `detect_pr_policy_modifications(changed_files, docs_pointers=...)` flags any PR modifying `REVIEWERS.md`, `.github/approvabot.json`, or a configured `docs_pointers` target. The loader still reads **only** the `base_sha` snapshot and records `pr_modifies_policy_files` and `policy_change_detected=True` on the returned `EffectivePolicy` receipt.
4. **Unchanged Fork Protection:** Cross-repository and forked PRs remain rejected with `UNTRUSTED_FORK_PR` via `claude_review_gate.policy.evaluate_preflight` regardless of base config or `REVIEWERS.md`.

## Deterministic Precedence Model

Settings resolve strictly from highest to lowest authority:

> **1. Immutable Security Floor > 2. Caller Policy > 3. Trusted Base Config > 4. Built-In Defaults**

| Setting | Immutable Floor / Ceiling | Precedence Rule |
| --- | --- | --- |
| Fork PRs, exact head/base, changed-line evidence, auto-approve, bypass acceptance | `allow_fork_prs=False`, `require_exact_head_base=True`, `require_changed_line_evidence=True`, `allow_auto_approve=False`, `bypass_required_acceptance=False` | Non-negotiable; structurally enforced by `ImmutableSecurityFloor`. |
| `provider` & `allowed_associations` | `allowed_associations <= {"OWNER", "MEMBER", "COLLABORATOR"}` | Caller-owned only; base config cannot switch providers, enable `provider="none"`, or expand associations. |
| `review.preferred_model` | Explicit pinned ID via `is_valid_model_id` (no `latest`/`auto`) | Caller pinned `model` always wins. Adopted only when caller left `model=""` and configured an active non-`"none"` provider. |
| `review.depth` | `"standard" \| "focused"` | Caller explicit `depth` wins; otherwise base config, else `"standard"`. |
| `review.max_turns` | `1` only (tool-free mode ceiling) | Hard ceiling `1`; values `!= 1` fail closed with `CONFIG_SCHEMA_ERROR`. |
| `review.strictness` | `"standard" \| "strict"` | Monotonic tightening only (`standard -> strict`); base config can never weaken caller `"strict"`. |
| `review.blocking_severities` | Subset of `{"critical", "high", "medium"}`; always includes `{"critical", "high"}` | Monotonic tightening only; removing `"critical"` or `"high"` fails closed with `CONFIG_SCHEMA_ERROR`. |
| `review.max_diff_bytes` / `review.max_files` | `[1024, 500000]` / `[1, 200]` | Narrowing only: `min(caller, base)`. |
| `guidance.use_reviewers_md` | Boolean (default `True`) | Disabling omits `REVIEWERS.md` without disabling `required_criteria` or mandatory blocking severities. |
| `guidance.max_reviewers_md_bytes` | `[512, 32768]` (default `16384`) | Narrowing only: `min(caller, base, 32768)`. Truncation is UTF-8 safe and recorded in `reviewers_md_truncated`. |
| `guidance.include_agents_files` / `exclude_guidance_paths` | Opt-in default `False`; max 20 non-glob repo-relative paths | Caller explicit setting wins; caller and base exclusions merge monotonically. |
| `acceptance.required_criteria` | Max 20 sanitized non-empty strings (`<= 240` chars each) | Caller criteria are always preserved; base config may only append. |
| `command_policy.mode` | `"disabled"` only in this phase | Any non-`"disabled"` mode or command list fails closed with `CONFIG_CAPABILITY_ESCALATION_REJECTED`. |

## `.github/approvabot.json` Schema (`schema_version: "1.0"`)

All objects strictly forbid unknown keys (`additionalProperties: false`).

```json
{
  "schema_version": "1.0",
  "guidance": {
    "use_reviewers_md": true,
    "max_reviewers_md_bytes": 16384,
    "docs_pointers": ["docs/architecture.md", "docs/security.md"],
    "include_agents_files": false,
    "exclude_guidance_paths": ["AGENTS.md", ".claude/"]
  },
  "review": {
    "preferred_model": "claude-sonnet-4-5-20250929",
    "depth": "standard",
    "max_turns": 1,
    "strictness": "strict",
    "blocking_severities": ["critical", "high", "medium"],
    "max_diff_bytes": 80000,
    "max_files": 25
  },
  "acceptance": {
    "required_criteria": [
      "Verify authorization checks on all state-changing endpoints."
    ]
  },
  "command_policy": {
    "mode": "disabled"
  }
}
```

### Path Validation & Prompt-Injection Hygiene

- `docs_pointers` (max 10 concrete repo-relative file paths) and `exclude_guidance_paths` (max 20 paths/prefixes) reject leading `/`, `..`, backslashes, URI schemes (`://`), `.git/` segments, control/bidi characters, and wildcard globs (`*`, `?`, `[`, `]`).
- `REVIEWERS.md` is sanitized via `sanitize_markdown_text` (stripping bidi overrides, neutralizing HTML comments, raw tags, tracking images/links, `@mentions`, and code fences) and framed with `format_untrusted_guidance_block(...)` as non-authoritative data. Prose inside `REVIEWERS.md` can never alter any field on `EffectivePolicy`.

## Resolved Policy Receipt (`EffectivePolicy`)

`resolve_effective_policy(...)` always returns a frozen `EffectivePolicy` receipt—never raising unhandled exceptions on malformed or hostile base content:

- **Trust & provenance:** `valid`, `reason_code`, `reason_detail`, `base_sha`, `head_sha`, `config_source` (`"none"` or `"base_config"`), `config_sha256`.
- **Guidance receipt:** `reviewers_md_loaded`, `reviewers_md_sha256`, `reviewers_md_text` (sanitized and UTF-8 bounded), `reviewers_md_truncated`, `docs_pointers`, `include_agents_files`, `exclude_guidance_paths`.
- **PR policy-edit audit:** `pr_modifies_policy_files` and `policy_change_detected`, alerting human reviewers whenever a PR edits `REVIEWERS.md`, `.github/approvabot.json`, or a referenced docs pointer while still enforcing the trusted `base_sha` snapshot.
- **Deterministic audit trail:** `precedence_trace` records every resolved default, narrowing, caller override, exclusion, and fail-closed decision.

### Minimal Integration Example

```python
from approvabot_policy_config import (
    CallerPolicy,
    LocalBaseCheckoutFetcher,
    evaluate_preflight_with_policy,
    format_untrusted_guidance_block,
    resolve_effective_policy,
)
from claude_review_gate.models import GateConfig

fetcher = LocalBaseCheckoutFetcher("/path/to/base-checkout", checkout_sha=pr_ctx.base_sha)
gate_cfg = GateConfig(provider="anthropic", model="", max_diff_bytes=120_000, max_files=40)

policy = resolve_effective_policy(
    expected_base_sha=pr_ctx.base_sha,
    expected_head_sha=pr_ctx.head_sha,
    live_base_sha=live_pr_ctx.base_sha,
    fetcher=fetcher,
    caller_policy=CallerPolicy.from_gate_config(
        gate_cfg,
        required_criteria=("Preserve authorization and tenant isolation.",),
    ),
    changed_files=pr_changed_paths,
    pr_context=pr_ctx,
    gate_config=gate_cfg,
)

preflight = evaluate_preflight_with_policy(pr_ctx, gate_cfg, policy)
guidance_block = format_untrusted_guidance_block(policy)
```

## Anti-Escalation & Fail-Closed Reason Codes

| Reason Code | Trigger |
| --- | --- |
| `CONFIG_BASE_SHA_MISMATCH` | Fetched file `fetched_ref_sha != expected_base_sha` (including absent files). |
| `CONFIG_STALE_BASE` | Live PR `base_sha` or `PullRequestContext.base_sha` drifted from `expected_base_sha`. |
| `CONFIG_SCHEMA_ERROR` | Malformed JSON, duplicate keys, `NaN`/`Infinity`, wrong version, unknown keys (e.g., `allow_fork_prs`, `allow_disable_required_acceptance`, `bypass_human_review`), invalid paths/models/types/bounds, `max_turns != 1`, or missing mandatory severities. |
| `CONFIG_CAPABILITY_ESCALATION_REJECTED` | Non-`"disabled"` `command_policy.mode` or any command list / extra key under `command_policy`. |
| `CONFIG_TOO_LARGE` | `.github/approvabot.json` `> 16,384` bytes or `REVIEWERS.md` `> 32,768` bytes. |
| `CONFIG_UNSAFE_FILE` | Symlink, path escape/spoof, NUL byte, non-UTF-8 `REVIEWERS.md`, or disallowed control character. |
| `UNTRUSTED_FORK_PR` | Cross-repository or forked PR rejected unchanged via core `evaluate_preflight`. |

## Implementation, Tests & Verification

- Models & immutable floor: [`src/approvabot_policy_config/models.py`](../src/approvabot_policy_config/models.py)
- Base-only loader, validator & precedence resolver: [`src/approvabot_policy_config/loader.py`](../src/approvabot_policy_config/loader.py)
- Package exports: [`src/approvabot_policy_config/__init__.py`](../src/approvabot_policy_config/__init__.py)
- Deterministic offline test suite: [`tests/test_base_policy_config.py`](../tests/test_base_policy_config.py)

Run offline verification with Python stdlib only:

```bash
PYTHONPATH=src python3 -B -W error -m unittest tests.test_base_policy_config -v
PYTHONPATH=src python3 -B -W error -m unittest discover -s tests
```

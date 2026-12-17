# Claude Review Gate

A clean-room, fail-closed, read-only GitHub Actions reusable reviewer gate (`workflow_call`) designed to pair safely with protected native GitHub auto-merge.

## Security Guarantees

- **Read-only review:** Zero write permissions in every workflow job (`contents: read` and `pull-requests: read` at most; `gate` runs with `permissions: {}`). The GitHub client implements HTTP `GET` only, and the Anthropic provider sends zero `tools` or `tool_choice`.
- **No untrusted PR code execution:** Triggers only on `pull_request` (never `pull_request_target`) and checks out **only** the immutable SHA of the trusted gate repository (`persist-credentials: false`, `submodules: false`). Pull request diffs are fetched via GitHub's immutable compare API (`/repos/{owner}/{repo}/compare/{base_sha}...{head_sha}`).
- **Trusted same-repo opt-in:** Rejects forks, cross-repository PRs, repo ID mismatches, draft PRs (by default), non-open PRs, untrusted `author_association` values (only a subset of `OWNER`, `MEMBER`, `COLLABORATOR` is allowed), and PRs missing the opt-in label when `opt_in_mode: label` (default).
- **Strict exact-head verdict & TOCTOU protection:** Binds the review to the exact 40-character lowercase hex `head_sha`, re-fetches live PR metadata before **and** after the provider call, rejects any SHA mismatch (`HEAD_SHA_MISMATCH_PRE`, `HEAD_SHA_MISMATCH_POST`, `HEAD_SHA_MISMATCH_VERDICT`), and forces `FAIL` whenever any `critical` or `high` finding is present.
- **Fail closed:** Missing configuration, invalid SHAs, oversized/truncated diffs, disabled/unconfigured providers, malformed JSON, or skipped/failed upstream jobs always produce `verdict: FAIL` and `gate_passed: false`.
- **Default report-only:** Defaults to `mode: report-only` and `provider: none` so callers can validate behavior offline/shadow-first before enforcing merges or wiring live API secrets.
- **Defensive code review only:** System prompts, boundary-tag neutralization, and schema checks (`defensive_review_only: true`) restrict reviews strictly to defensive bug, security, and policy detection.
- **Protected native auto-merge kept separate:** This gate never merges PRs, never approves PRs via GitHub Reviews API, and never enables auto-merge. Native GitHub auto-merge is gated independently via Repository Rulesets / Branch Protection.

---

## Architecture & Minimal Permissions

```text
pull_request (same-repo, trusted author, opted-in)
  │
  ├──► [1. preflight]  permissions: { contents: read, pull-requests: read }, secrets: NONE
  │        └─ checks out trusted gate repo @ immutable SHA; validates event, same-repo, opt-in
  │
  ├──► [2. review]     needs: preflight, if: needs.preflight.outputs.eligible == 'true'
  │        │           permissions: { contents: read, pull-requests: read }
  │        │           secret ANTHROPIC_API_KEY exposed ONLY when inputs.provider == 'anthropic'
  │        └─ live PR head check -> immutable compare diff -> read-only provider -> strict verdict -> post-review TOCTOU check
  │
  └──► [3. gate]       needs: [preflight, review], if: always()
                       permissions: {} (zero permissions, zero secrets, zero checkout)
           └─ enforces exact-head match & blocking count; exits 0 in report-only, 1 on FAIL in enforce
```

| Job | `permissions` | Secrets Exposed | Checkout Target | Purpose |
| --- | --- | --- | --- | --- |
| `preflight` | `contents: read`, `pull-requests: read` | None | Trusted gate repo `@SHA` | Validate config, event, same-repo trust, and opt-in |
| `review` | `contents: read`, `pull-requests: read` | `ANTHROPIC_API_KEY` (only if `provider == 'anthropic'`) | Trusted gate repo `@SHA` | Fetch bounded compare diff, run read-only review, verify exact head |
| `gate` | `{}` (empty) | None | None | Compute final fail-closed verdict and exit code |

---

## Reusable Workflow Reference

Workflow path: [`.github/workflows/claude-review-gate.yml`](.github/workflows/claude-review-gate.yml)

### Inputs

| Input | Type | Default | Description |
| --- | --- | --- | --- |
| `mode` | `string` | `'report-only'` | `'report-only'` (always exits `0` while still emitting `verdict`/`gate_passed`) or `'enforce'` (exits `1` on `FAIL`) |
| `opt_in_mode` | `string` | `'label'` | `'label'` (requires `opt_in_label`) or `'always-same-repo'` |
| `opt_in_label` | `string` | `'claude-review'` | Label required when `opt_in_mode == 'label'` |
| `provider` | `string` | `'none'` | `'none'` (no network call, fails closed), `'mock'` (offline test fixture), or `'anthropic'` |
| `model` | `string` | `'claude-sonnet-4-20250514'` | Anthropic model identifier when `provider == 'anthropic'` |
| `max_diff_bytes` | `number` | `120000` | Maximum cumulative diff size (`1024..500000`); fails closed if exceeded or truncated |
| `max_files` | `number` | `40` | Maximum changed files (`1..200`); fails closed if exceeded |
| `allowed_associations` | `string` | `'OWNER,MEMBER,COLLABORATOR'` | Comma-separated subset of `OWNER,MEMBER,COLLABORATOR` |
| `allow_draft` | `boolean` | `false` | Whether draft PRs are eligible |
| `gate_ref_override` | `string` | `''` | Optional 40-char lowercase hex SHA override for the trusted gate engine checkout |

### Outputs

- `verdict`: `'PASS'` or `'FAIL'`
- `reason_code`: e.g., `APPROVED`, `ELIGIBLE`, `OPT_IN_MISSING`, `UNTRUSTED_FORK_PR`, `UNTRUSTED_EVENT`, `UNTRUSTED_AUTHOR_ASSOCIATION`, `PROVIDER_DISABLED`, `PROVIDER_NOT_CONFIGURED`, `DIFF_TOO_LARGE`, `TOO_MANY_FILES`, `HEAD_SHA_MISMATCH_PRE`, `HEAD_SHA_MISMATCH_POST`, `HEAD_SHA_MISMATCH_VERDICT`, `BLOCKING_FINDINGS`, `MALFORMED_VERDICT`, `INVALID_CONFIG`
- `reviewed_head_sha`: Exact 40-char SHA verified by the review
- `enforcement_mode`: `'report-only'` or `'enforce'`
- `gate_passed`: `'true'` or `'false'`

---

## Caller Examples

Pin callers to an **immutable 40-character commit SHA** of this repository (never `@main` or a mutable tag), and never use `secrets: inherit`.

1. **Report-only label opt-in (recommended initial rollout):** [examples/caller-report-only.yml](examples/caller-report-only.yml)
   - Triggers on `pull_request`, requires the `claude-review` label, keeps `mode: 'report-only'`, and defaults to `provider: 'none'`.
2. **Enforced gate with separate CI check:** [examples/caller-enforced-gate.yml](examples/caller-enforced-gate.yml)
   - Runs a separate `ci` job alongside `claude-review` (`mode: 'enforce'`, `opt_in_mode: 'always-same-repo'`).

---

## Protected Native Auto-Merge (Separate from Review)

Keep automated code review **strictly decoupled** from merge execution:

1. Never grant `contents: write` or `pull-requests: write` to the review workflow, and never run `gh pr merge` or GraphQL `enablePullRequestAutoMerge` from CI.
2. Configure GitHub **Repository Rulesets** (or Branch Protection) on your default branch using [examples/ruleset-auto-merge-reference.json](examples/ruleset-auto-merge-reference.json) as a reference template:
   - Require status checks to pass before merging (`strict_required_status_checks_policy: true`):
     - `ci`
     - `claude-review / gate`
   - Require pull request human approval (`required_approving_review_count >= 1`), `dismiss_stale_reviews_on_push: true`, `require_code_owner_review: true`, `require_last_push_approval: true`, and `required_review_thread_resolution: true`.
3. Only after those independent rules are active on the protected branch should maintainers click GitHub's native **Enable auto-merge** button on an individual PR. Because the gate binds strictly to the exact head SHA and rulesets dismiss stale checks on push, any new commit invalidates prior checks and prevents premature merge.

---

## Offline Verification & Safe Rollout Checklist

Run the full offline test and workflow security audit locally (zero network calls, zero live secrets):

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

### Rollout Checklist (Do Not Skip)

1. **Offline verification:** Confirm all unit, policy, TOCTOU, verdict, and workflow static-security tests pass locally (`unittest`).
2. **Pin immutable SHA:** Record the verified commit SHA of `claude-review-gate` and replace `<PINNED_40_CHAR_COMMIT_SHA>` in caller workflows.
3. **Report-only dry run:** Deploy [examples/caller-report-only.yml](examples/caller-report-only.yml) with `provider: 'none'` first and verify `preflight`, `review`, and `gate` behavior on a test PR.
4. **Shadow mode with live provider (optional, only after verification):** Provision `ANTHROPIC_API_KEY` scoped strictly to the target repo/environment, switch `provider: 'anthropic'` while keeping `mode: 'report-only'`, and audit step summaries.
5. **Enforce + Rulesets:** Switch to `mode: 'enforce'` and apply branch protection / ruleset checks ([examples/ruleset-auto-merge-reference.json](examples/ruleset-auto-merge-reference.json)) separately.

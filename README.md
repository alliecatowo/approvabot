# Claude Review Gate

A clean-room, fail-closed, read-only GitHub Actions reusable reviewer gate (`workflow_call`) designed to run safely in external consumer repositories and pair cleanly with required human reviews and protected native GitHub auto-merge.

## Security Guarantees

- **Pinned trusted engine trust root (never caller or PR code):** The reusable workflows **never** use `github.workflow_ref`, `github.workflow_sha`, arbitrary `gate_ref_override` inputs, or `actions/checkout` of caller code. Every step executes the pinned composite engine action `alliecatowo/claude-review-gate/.github/actions/engine@<IMMUTABLE_40_CHAR_SHA>`, verifies repository/ref/workspace isolation and the exact SHA-256 manifest digest of `src/claude_review_gate/` before import, and runs Python in isolated mode (`python3 -I`). Private consumers need permission to use the reusable workflow and its pinned action. Test both in the target repository before rollout.
- **Read-only core review & gate:** Zero write permissions in `.github/workflows/claude-review-gate.yml` (`preflight` and `gate` run with `permissions: { contents: read }`; `review` runs with `contents: read` and `pull-requests: read` only). `GitHubReadOnlyClient` implements HTTP `GET` only, and `AnthropicProvider` sends zero `tools` or `tool_choice`.
- **No untrusted PR code privileges:** Triggers strictly on `pull_request` (never `pull_request_target`). Rejects forks, cross-repository PRs, missing or mismatched repo IDs, draft PRs (by default), non-open PRs, untrusted `author_association` values (only a subset of `OWNER`, `MEMBER`, `COLLABORATOR`), and PRs missing the opt-in label when `opt_in_mode: label`.
- **Mock and disabled providers can NEVER greenlight enforcement:** `provider: none` (default) and `provider: mock` are non-enforcing (`enforcement_capable = False`) and are rejected across config validation, preflight, review, and the final gate job. Neither can ever produce `verdict: PASS`, `gate_passed: true`, or exit `0` in `enforce` mode.
- **Provider-neutral interface, Claude first (explicit model required):** Providers plug into `ProviderRegistry` via `ReviewProvider` / `ReviewRequest` / `ProviderCapabilities`. `AnthropicProvider` (`provider: anthropic`) is built in and **requires an explicit pinned `model`** (no implicit default model; empty values and generic aliases such as `auto`, `default`, or `latest` fail closed with `MODEL_REQUIRED` / `INVALID_MODEL`).
- **Strict fail-closed exact head & re-review on change:** Binds every review to exact 40-char `head_sha` and `base_sha`, verifies live PR metadata before **and** after the provider call (`HEAD_SHA_MISMATCH_PRE`, `BASE_SHA_MISMATCH_PRE`, `HEAD_SHA_MISMATCH_POST`, `BASE_SHA_MISMATCH_POST`, `HEAD_SHA_MISMATCH_VERDICT`), and pairs with per-PR `concurrency` (`cancel-in-progress: true`) and `synchronize` triggers to re-review every new push.
- **Full coverage of immutable diff with truncation detection:** Fetches immutable `/repos/{owner}/{repo}/compare/{base_sha}...{head_sha}`, cross-checks PR `changed_files` / `additions` / `deletions`, rejects GitHub's 300-file compare cap and `truncated: true`, parses every unified diff hunk to verify exact line counts (failing closed on omitted, binary, or mid-hunk truncated patches), and **never** truncates verified patches when building prompts.
- **Actionable evidence validated against changed lines & deduplicated sanitized summary:** Every finding must cite an exact changed file, exact 1-based changed line (`RIGHT` added or `LEFT` deleted), and verbatim `evidence` matching the diff at that location. Ungrounded findings fail closed (`INVALID_FINDING_EVIDENCE`). Verified findings are deterministically deduplicated (preserving the highest severity) and rendered through strict sanitization (neutralizing raw HTML, comment markers, external links/images, `@mentions`, bidi overrides, control characters, and secret patterns).
- **Separate minimal optional deduped comment publisher:** Summary comment publishing lives in a completely separate opt-in reusable workflow (`.github/workflows/claude-review-comment.yml`, `publish_comment: false` by default) with **zero provider secrets** and only `contents: read` and `pull-requests: write`. Its HTTP client physically allowlists only PR metadata reads and issue comment create/update endpoints—it never approves PRs, never merges PRs, never enables auto-merge, updates one marker-deduplicated bot comment in place on re-review, and skips stale heads or untrusted PRs.

---

## Architecture & Minimal Permissions

```text
pull_request (same-repo, trusted author, opted-in; concurrency cancels stale runs on synchronize)
  │
  ├──► [claude-review-gate.yml] (STRICTLY READ-ONLY CORE)
  │      ├── 1. preflight  permissions: { contents: read }, secrets: NONE
  │      │      └─ pinned verified engine action; validates config, explicit model, trust, opt-in
  │      ├── 2. review     needs: preflight, if: eligible == 'true'
  │      │      │          permissions: { contents: read, pull-requests: read }
  │      │      │          ANTHROPIC_API_KEY exposed ONLY when provider == 'anthropic'
  │      │      └─ live PR pre-check -> full-coverage immutable diff -> read-only provider
  │      │         -> changed-line evidence & dedup validation -> live PR post-check (TOCTOU)
  │      └── 3. gate       needs: [preflight, review], if: always()
  │             permissions: { contents: read }, secrets: NONE
  │             └─ enforces exact head, provider capability, blocking count; emits bounded payload
  │
  └──► [claude-review-comment.yml] (SEPARATE OPTIONAL COMMENT PUBLISHER — DEFAULT OFF)
         └── publish-comment  if: inputs.publish_comment (opt-in)
                              permissions: { contents: read, pull-requests: write }, secrets: NONE
             └─ re-verifies live PR trust & exact head -> creates/updates single deduped bot comment
```

| Workflow / Job | `permissions` | Secrets Exposed | Checkout | Purpose |
| --- | --- | --- | --- | --- |
| `claude-review-gate.yml` / `preflight` | `contents: read` | None | None (pinned action) | Validate config, explicit model, event, same-repo trust, and opt-in |
| `claude-review-gate.yml` / `review` | `contents: read`, `pull-requests: read` | `ANTHROPIC_API_KEY` (only if `provider == 'anthropic'`) | None (pinned action) | Verify full immutable diff, run read-only review, validate evidence & TOCTOU |
| `claude-review-gate.yml` / `gate` | `contents: read` | None | None (pinned action) | Enforce provider capability, exact-head match, blocking count, and exit code |
| `claude-review-comment.yml` / `publish-comment` | `contents: read`, `pull-requests: write` | None | None (pinned action) | Optional, isolated, marker-deduped summary comment (no approvals or merges) |

---

## Reusable Workflow Reference

### 1. Core Review Gate: [`.github/workflows/claude-review-gate.yml`](.github/workflows/claude-review-gate.yml)

#### Inputs

| Input | Type | Default | Description |
| --- | --- | --- | --- |
| `mode` | `string` | `'report-only'` | `'report-only'` (always exits `0` while emitting `verdict`/`gate_passed`) or `'enforce'` (exits `1` on `FAIL`) |
| `opt_in_mode` | `string` | `'label'` | `'label'` (requires `opt_in_label`) or `'always-same-repo'` |
| `opt_in_label` | `string` | `'claude-review'` | Label required when `opt_in_mode == 'label'` |
| `provider` | `string` | `'none'` | `'none'` (default fail-closed dry run) or `'anthropic'` (`'mock'` and `'none'` can never greenlight enforcement) |
| `model` | `string` | `''` | Explicit pinned model ID (required when `provider == 'anthropic'`, e.g. `'claude-sonnet-4-5-20250929'`; no implicit default) |
| `max_diff_bytes` | `number` | `120000` | Maximum cumulative diff size (`1024..500000`); fails closed if exceeded |
| `max_files` | `number` | `40` | Maximum changed files (`1..200`, strictly below GitHub's 300-file compare cap) |
| `allowed_associations` | `string` | `'OWNER,MEMBER,COLLABORATOR'` | Comma-separated subset of `OWNER,MEMBER,COLLABORATOR` |
| `allow_draft` | `boolean` | `false` | Whether draft PRs are eligible |

#### Outputs

- `verdict`: `'PASS'` or `'FAIL'`
- `reason_code`: e.g., `APPROVED`, `OPT_IN_MISSING`, `UNTRUSTED_FORK_PR`, `UNTRUSTED_EVENT`, `UNTRUSTED_AUTHOR_ASSOCIATION`, `MODEL_REQUIRED`, `INVALID_MODEL`, `PROVIDER_DISABLED`, `MOCK_PROVIDER_FORBIDDEN_IN_ENFORCE`, `PROVIDER_NOT_CONFIGURED`, `MODEL_MISMATCH`, `PROVIDER_OUTPUT_TRUNCATED`, `DIFF_TRUNCATED`, `DIFF_TOO_LARGE`, `TOO_MANY_FILES`, `INVALID_FINDING_EVIDENCE`, `HEAD_SHA_MISMATCH_PRE`, `BASE_SHA_MISMATCH_PRE`, `HEAD_SHA_MISMATCH_POST`, `BASE_SHA_MISMATCH_POST`, `HEAD_SHA_MISMATCH_VERDICT`, `BLOCKING_FINDINGS`, `MALFORMED_VERDICT`, `INVALID_CONFIG`
- `reviewed_head_sha`: Exact 40-char SHA verified by the review
- `expected_head_sha`: Exact 40-char PR head SHA evaluated by preflight
- `enforcement_mode`: `'report-only'` or `'enforce'`
- `gate_passed`: `'true'` or `'false'`
- `comment_payload_b64`: Bounded, sanitized base64 summary payload (empty for untrusted/ineligible PRs)

### 2. Optional Comment Publisher: [`.github/workflows/claude-review-comment.yml`](.github/workflows/claude-review-comment.yml)

| Input | Type | Default | Description |
| --- | --- | --- | --- |
| `publish_comment` | `boolean` | `false` | Must be explicitly `true` to create/update the deduplicated PR summary comment |
| `comment_payload_b64` | `string` | *(required)* | Output `needs.claude-review.outputs.comment_payload_b64` from `claude-review-gate.yml` |
| `opt_in_mode` | `string` | `'label'` | Same opt-in policy checked before any write |
| `opt_in_label` | `string` | `'claude-review'` | Same opt-in label checked before any write |
| `allowed_associations` | `string` | `'OWNER,MEMBER,COLLABORATOR'` | Same trusted author associations checked before any write |
| `allow_draft` | `boolean` | `false` | Same draft PR policy checked before any write |

Outputs: `comment_action` (`created`, `updated`, `unchanged`, `skipped`), `comment_id`, `reason_code`.

---

## Caller Examples

Pin callers strictly to an **immutable 40-character commit SHA** of `alliecatowo/claude-review-gate` (never `@main` or a mutable tag), and never use `secrets: inherit`.

1. **Report-only label opt-in (recommended initial rollout):** [examples/caller-report-only.yml](examples/caller-report-only.yml)
   - Strictly read-only, requires the `claude-review` label, keeps `mode: 'report-only'`, `provider: 'none'`, `model: ''`.
2. **Enforced gate with separate CI check:** [examples/caller-enforced-gate.yml](examples/caller-enforced-gate.yml)
   - Keep your repository’s own CI workflow. This caller adds only the read-only `claude-review` job (`mode: 'enforce'`, `opt_in_mode: 'always-same-repo'`).
3. **Optional deduplicated summary comment (privilege-separated):** [examples/caller-with-optional-comment.yml](examples/caller-with-optional-comment.yml)
   - Keeps `claude-review` strictly read-only and calls `claude-review-comment.yml` in a separate downstream job with zero provider secrets, `contents: read` for resolution and `pull-requests: write` for comments.

---

### Verify one consumer before enforcement

1. Confirm that the examples pin the same reviewed workflow commit as the consumer smoke test. The engine SHA inside that workflow is a separate pin. Protect the caller, its pin, and repository workflow policy with independent review. In a private installation, confirm that the target repository can resolve both resources with its existing Actions access.
2. Start with the report-only caller and a synthetic same-repository PR. Apply the label and check for a successful `claude-review-advisory / report` with `verdict=FAIL`, `reason_code=PROVIDER_DISABLED` and `gate_passed=false`. Push a new commit and verify that the reported SHA follows it. This checks the caller and metadata path only.
3. For a separately authorized Claude trial, set `provider: anthropic`, specify the exact response model ID and pass only `ANTHROPIC_API_KEY` as shown in the caller. The adapter accepts a completed assistant message with `end_turn`, matching model and text blocks only. Test clean, blocking and stale reviews against synthetic changes. If using comments, verify a second run updates the same bot comment without duplicates.
4. In a controlled pilot, verify that the enforced check fails with a disabled provider, missing credentials, a blocking review or incomplete evidence. Confirm a clean review can pass only with explicit eligibility, approval, zero blocking findings and the configured model. Check that a failing repository test still blocks merge.

## Protected Native Auto-Merge & Required Human Reviews

Keep automated code review **strictly decoupled** from approvals and merge execution:

1. Never grant `contents: write` to the review workflow, never call the GitHub Reviews API (`APPROVE`), and never run `gh pr merge` or GraphQL `enablePullRequestAutoMerge` from CI.
2. Configure GitHub **Repository Rulesets** (or Branch Protection) on your default branch using [examples/ruleset-auto-merge-reference.json](examples/ruleset-auto-merge-reference.json):
   - Require status checks to pass before merging (`strict_required_status_checks_policy: true`):
     - Replace `ci` with every real required test context from the consumer.
     - Verify `claude-review / gate` from the enforced caller on the PR. The reusable workflow names its decision `report` in report-only mode. Never require a report as proof of approval.
   - Verify the check source, bind the expected integration where available, and protect the workflow definitions independently. A check name alone cannot identify a trusted workflow.
   - Preserve independent human approval (`required_approving_review_count >= 1`), `dismiss_stale_reviews_on_push: true`, `require_code_owner_review: true`, `require_last_push_approval: true`, and `required_review_thread_resolution: true`.
3. Only after those independent rules are active should maintainers enable GitHub's native **auto-merge** on an individual PR. Because the gate binds strictly to the exact head SHA and rulesets dismiss stale checks/approvals on push, any new commit triggers re-review and invalidates prior approvals.

---

## Offline Verification & Release-Pin Maintenance

Run the full offline unit, diff-truncation, evidence, comment-publisher, workflow-path, and static-security test suite locally (zero live provider calls, zero secrets):

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
jactionlint --strict-exit
zizmor --offline --pedantic .github/workflows/ .github/actions/
```

### Maintaining the Immutable Engine Pin

Because `.github/workflows/claude-review-gate.yml` and `.github/workflows/claude-review-comment.yml` pin the trusted composite action `alliecatowo/claude-review-gate/.github/actions/engine@<ENGINE_SHA>` and its cryptographic SHA-256 package digest (`expected_engine_digest`):

1. Commit changes to `src/claude_review_gate/` and `.github/actions/engine/` first (preserving that commit in repository history — avoid squashing away the pinned engine commit).
2. Compute the new SHA and digest:
   ```bash
   git rev-parse HEAD
   PYTHONPATH=src python3 -m claude_review_gate.cli engine-digest
   ```
3. Update the pinned `@<ENGINE_SHA>`, `expected_engine_sha`, and `expected_engine_digest` in `.github/workflows/claude-review-gate.yml` and `.github/workflows/claude-review-comment.yml`. Commit both workflows together.
4. Pin the caller examples and `.github/workflows/consumer-smoke.yml` to that workflow commit. Keep both the engine commit and workflow commit reachable on merge. Run `PYTHONPATH=src python3 -m unittest discover -s tests -v` in a full checkout to verify both pins and the package digest. The same-repository smoke uses the fully qualified workflow reference. A separate consumer trial is still necessary to verify cross-repository access.

Preflight, gate and optional publishing use `contents: read` to resolve the pinned private engine. None checks out caller code or receives provider credentials.

## Choosing a provider

See the [reviewer comparison and authentication matrix](docs/research.md) for CI setup, supported credentials, coverage limits and rollout tests.

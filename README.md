# Claude Review Gate

A clean-room, fail-closed, read-only GitHub Actions reusable reviewer gate (`workflow_call`) designed to run safely in external consumer repositories and pair cleanly with required human reviews and protected native GitHub auto-merge.

## Reviews in this repository

The [local ApprovaBot workflow](.github/workflows/approvabot-pr.yml) runs after the offline policy tests pass on an owner-authored, non-draft pull request from this repository. The owner must also have triggered the test run. Forks and external contributions are excluded.

For eligible changes, ApprovaBot makes one bounded Anthropic call using workload identity federation. It sends the public diff and, when they fit, nearby unchanged lines from the merge base. A separate job posts one review tied to the exact head and base commits. This publisher cannot approve or merge, even if GitHub Actions approvals are enabled later.

New actionable findings appear on the affected lines. Findings that cannot be attached stay in a short review body. Clean runs, informational notes and repeated findings produce no public comment. The review run retains revision checks internally. See [examples](docs/review-examples.md) and the [evaluation cases](evaluation/cases.py).

To offer related evidence, the PR owner can put `ApprovaBot context: #11, #22` on the first line of the PR body. ApprovaBot resolves up to three public issues or PRs in this repository. References that fit the request budget send only their public number, kind, and title to Anthropic. Titles are treated as untrusted text. It can link a verified reference when a new actionable finding cites its exact title. With no opt-in line, the reviewer makes no related-reference lookups.

Run the local checks with Python 3.9 or later:

```bash
python3 -m unittest discover -s .github/approvabot
python3 -m unittest discover -s evaluation
```

Calling the reusable gate from another repository does not enable this local workflow or change the consumer’s approval settings.

## Security Guarantees for the Reusable Gate

- **Pinned trusted engine trust root (never caller or PR code):** The reusable workflows **never** use `github.workflow_ref`, `github.workflow_sha`, arbitrary `gate_ref_override` inputs, or `actions/checkout` of caller code. Every step executes the pinned composite engine action `alliecatowo/claude-review-gate-action/.github/actions/engine@<IMMUTABLE_40_CHAR_SHA>`, verifies repository/ref/workspace isolation and the exact SHA-256 manifest digest of `src/claude_review_gate/` before import, and runs Python in isolated mode (`python3 -I`).
- **Read-only core review & gate:** Zero write permissions in `.github/workflows/claude-review-gate.yml` (`preflight` and `gate` run with `permissions: { contents: read }`; `review` runs with `contents: read` and `pull-requests: read` only). `GitHubReadOnlyClient` implements HTTP `GET` only, and `AnthropicProvider` sends zero `tools` or `tool_choice`.
- **No untrusted PR code privileges:** Triggers strictly on `pull_request` (never `pull_request_target`). Rejects forks, cross-repository PRs, missing or mismatched repo IDs, draft PRs (by default), non-open PRs, untrusted `author_association` values (only a subset of `OWNER`, `MEMBER`, `COLLABORATOR`), and PRs missing the opt-in label when `opt_in_mode: label`.
- **Mock and disabled providers can NEVER greenlight enforcement:** `provider: none` (default) and `provider: mock` are non-enforcing (`enforcement_capable = False`) and are rejected across config validation, preflight, review, and the final gate job. Neither can ever produce `verdict: PASS`, `gate_passed: true`, or exit `0` in `enforce` mode.
- **Strict fail-closed exact head & base binding, re-review on change:** Binds every review, final gate decision, and optional comment payload to exact 40-char `head_sha` **and** `base_sha`, verifies live PR metadata before **and** after the provider call (`HEAD_SHA_MISMATCH_PRE`, `BASE_SHA_MISMATCH_PRE`, `HEAD_SHA_MISMATCH_POST`, `BASE_SHA_MISMATCH_POST`, `HEAD_SHA_MISMATCH_VERDICT`, `BASE_SHA_MISMATCH_VERDICT`), rejects duplicate JSON keys and contradictory/incomplete verdicts, and pairs with per-PR `concurrency` (`cancel-in-progress: true`) and `synchronize` triggers to re-review every new push.
- **Full coverage of immutable diff with truncation detection:** Fetches immutable `/repos/{owner}/{repo}/compare/{base_sha}...{head_sha}`, cross-checks PR `changed_files` / `additions` / `deletions`, rejects GitHub's 300-file compare cap and `truncated: true`, parses every unified diff hunk to verify exact line counts (failing closed on omitted, binary, or mid-hunk truncated patches), and **never** truncates verified patches when building prompts.
- **Actionable evidence validated against changed lines & deduplicated sanitized summary:** Every finding must cite an exact changed file, exact 1-based changed line (`RIGHT` added or `LEFT` deleted), and verbatim `evidence` matching the diff at that location. Ungrounded findings fail closed (`INVALID_FINDING_EVIDENCE`). Verified findings are deterministically deduplicated (preserving the highest severity) and rendered through strict sanitization (neutralizing raw HTML, comment markers, external links/images, `@mentions`, bidi overrides, control characters, and secret patterns).
- **Separate minimal optional deduped comment publisher:** Summary comment publishing lives in a completely separate opt-in reusable workflow (`.github/workflows/claude-review-comment.yml`, `publish_comment: false` by default) with **zero provider secrets** and only `contents: read` (pinned engine resolution) and `pull-requests: write`. Its HTTP client physically allowlists only PR metadata reads and issue comment create/update endpoints—it never approves PRs, never merges PRs, never enables auto-merge, validates payload consistency plus live PR head **and** base SHAs (`STALE_HEAD_SKIPPED`, `STALE_BASE_SKIPPED`, `INVALID_COMMENT_PAYLOAD`), and only patches comments authored by `github-actions[bot]` whose exact standalone first line matches the repo/PR marker (never targeting unrelated bots or quoted markers).

---

## Multi-Provider Scope & Current Limitations

- **Supported built-in live provider (`anthropic` only):** Today, `provider: anthropic` (direct Anthropic Messages API via `ANTHROPIC_API_KEY` and an explicit pinned `model` ID; no `-latest` aliases or implicit defaults) is the **only** built-in live enforcement-capable provider in this reusable workflow.
- **Disabled / offline providers:** `provider: none` (default) makes zero network calls and fails closed (`PROVIDER_DISABLED`). `provider: mock` is for offline testing only and can never greenlight enforcement or emit `gate_passed: true`.
- **Other providers not yet wired into this workflow:** OpenAI/Codex, Google Gemini/Vertex, and consumer subscription/OAuth tokens are **not** built into this reusable workflow. The Python `ProviderRegistry` (`ReviewProvider` / `ReviewRequest` / `ProviderCapabilities`) provides a provider-neutral extension seam for future verified adapters; adding another provider requires a reviewed adapter, explicit credential wiring, and a fresh engine + workflow pin. Never pass Claude, ChatGPT, or Gemini consumer subscription tokens to HTTP API adapters.
- **Diff-only, bounded, same-repo scope:** Reviews inspect the immutable compare diff only (no caller checkout or repository tools), fail closed on forks, binary files, omitted/truncated patches, `max_files > 200`, or `max_diff_bytes > 500000`, and trigger on `pull_request` only (no `merge_group` support).
- See [docs/research.md](docs/research.md) for the broader reviewer comparison, credential boundaries, and rollout tests.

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
  │      │      └─ live PR pre-check (head+base) -> full-coverage immutable diff -> read-only provider
  │      │         -> changed-line evidence & dedup validation -> live PR post-check (head+base TOCTOU)
  │      └── 3. gate       display name: 'gate' (enforce) or 'report' (report-only)
  │             needs: [preflight, review], if: always()
  │             permissions: { contents: read }, secrets: NONE
  │             └─ enforces exact head+base, provider/model match, blocking count; emits bounded payload
  │
  └──► [claude-review-comment.yml] (SEPARATE OPTIONAL COMMENT PUBLISHER — DEFAULT OFF)
         └── publish-comment  if: inputs.publish_comment (opt-in)
                              permissions: { contents: read, pull-requests: write }, secrets: NONE
             └─ validates final payload + live PR head/base -> creates/updates github-actions[bot]'s
                exact leading-marker comment only (ignores other bots and quoted markers)
```

| Workflow / Job | `permissions` | Secrets Exposed | Checkout | Purpose |
| --- | --- | --- | --- | --- |
| `claude-review-gate.yml` / `preflight` | `contents: read` | None | None (pinned action) | Validate config, explicit model, event, same-repo trust, and opt-in |
| `claude-review-gate.yml` / `review` | `contents: read`, `pull-requests: read` | `ANTHROPIC_API_KEY` (only if `provider == 'anthropic'`) | None (pinned action) | Verify full immutable diff, run read-only review, validate evidence & head/base TOCTOU |
| `claude-review-gate.yml` / `gate` (`gate` or `report`) | `contents: read` | None | None (pinned action) | Enforce provider/model capability, exact head+base match, blocking count, and exit code |
| `claude-review-comment.yml` / `publish-comment` | `contents: read`, `pull-requests: write` | None | None (pinned action) | Optional, isolated, leading-marker deduped summary comment (no approvals or merges) |

---

## Reusable Workflow Reference

### 1. Core Review Gate: [`.github/workflows/claude-review-gate.yml`](.github/workflows/claude-review-gate.yml)

#### Inputs

| Input | Type | Default | Description |
| --- | --- | --- | --- |
| `mode` | `string` | `'report-only'` | `'report-only'` (decision job `report` exits `0` while emitting `verdict`/`gate_passed`; note that invalid configuration such as a missing `model` still exits `1` in `preflight`, failing the overall reusable workflow run) or `'enforce'` (decision job `gate` exits `1` on `FAIL`) |
| `opt_in_mode` | `string` | `'label'` | `'label'` (requires `opt_in_label`) or `'always-same-repo'` |
| `opt_in_label` | `string` | `'claude-review'` | Label required when `opt_in_mode == 'label'` |
| `provider` | `string` | `'none'` | `'none'` (default fail-closed dry run) or `'anthropic'` (`'mock'` and `'none'` can never greenlight enforcement) |
| `model` | `string` | `''` | Explicit pinned model ID (required when `provider == 'anthropic'`, e.g. `'claude-sonnet-4-5-20250929'`; no implicit default or `-latest` aliases) |
| `max_diff_bytes` | `number` | `120000` | Maximum cumulative diff size (`1024..500000`); fails closed if exceeded |
| `max_files` | `number` | `40` | Maximum changed files (`1..200`, strictly below GitHub's 300-file compare cap) |
| `allowed_associations` | `string` | `'OWNER,MEMBER,COLLABORATOR'` | Comma-separated subset of `OWNER,MEMBER,COLLABORATOR` |
| `allow_draft` | `boolean` | `false` | Whether draft PRs are eligible |

#### Outputs

- `verdict`: `'PASS'` or `'FAIL'`
- `reason_code`: e.g., `APPROVED`, `OPT_IN_MISSING`, `UNTRUSTED_FORK_PR`, `UNTRUSTED_EVENT`, `UNTRUSTED_AUTHOR_ASSOCIATION`, `MODEL_REQUIRED`, `INVALID_MODEL`, `PROVIDER_DISABLED`, `MOCK_PROVIDER_FORBIDDEN_IN_ENFORCE`, `PROVIDER_NOT_CONFIGURED`, `MODEL_MISMATCH`, `PROVIDER_OUTPUT_TRUNCATED`, `DIFF_TRUNCATED`, `DIFF_TOO_LARGE`, `TOO_MANY_FILES`, `INVALID_FINDING_EVIDENCE`, `HEAD_SHA_MISMATCH_PRE`, `BASE_SHA_MISMATCH_PRE`, `HEAD_SHA_MISMATCH_POST`, `BASE_SHA_MISMATCH_POST`, `HEAD_SHA_MISMATCH_VERDICT`, `BASE_SHA_MISMATCH_VERDICT`, `BLOCKING_FINDINGS`, `MALFORMED_VERDICT`, `INVALID_CONFIG`
- `reviewed_head_sha`: Exact 40-char head SHA verified by the reviewer
- `expected_head_sha`: Exact 40-char PR head SHA evaluated by preflight
- `reviewed_base_sha`: Exact 40-char base SHA verified by the reviewer
- `expected_base_sha`: Exact 40-char PR base SHA evaluated by preflight
- `enforcement_mode`: `'report-only'` or `'enforce'`
- `gate_passed`: `'true'` or `'false'`
- `comment_payload_b64`: Bounded, sanitized, head+base-bound base64 summary payload (empty for untrusted/ineligible PRs)

### 2. Optional Comment Publisher: [`.github/workflows/claude-review-comment.yml`](.github/workflows/claude-review-comment.yml)

| Input | Type | Default | Description |
| --- | --- | --- | --- |
| `publish_comment` | `boolean` | `false` | Must be explicitly `true` to create/update the deduplicated PR summary comment |
| `comment_payload_b64` | `string` | *(required)* | Output `needs.claude-review.outputs.comment_payload_b64` from `claude-review-gate.yml` |
| `opt_in_mode` | `string` | `'label'` | Same opt-in policy checked before any write |
| `opt_in_label` | `string` | `'claude-review'` | Same opt-in label checked before any write |
| `allowed_associations` | `string` | `'OWNER,MEMBER,COLLABORATOR'` | Same trusted author associations checked before any write |
| `allow_draft` | `boolean` | `false` | Same draft PR policy checked before any write |

Outputs: `comment_action` (`created`, `updated`, `unchanged`, `skipped`), `comment_id`, `reason_code` (including `STALE_HEAD_SKIPPED`, `STALE_BASE_SKIPPED`, `INVALID_COMMENT_PAYLOAD`, `COMMENT_CONTEXT_MISMATCH`).

---

## Installation, Private Hosting & Caller Examples

### Private Repository Access Requirements

When hosting `alliecatowo/claude-review-gate-action` in a **private** repository:

- GitHub private Actions sharing only permits eligible private consumer repositories under the allowed owner/organization policy. Confirm target repository visibility, ownership, and existing repository Actions settings before proposing installation.
- Enabling repository-wide or org-wide private sharing can grant access to multiple repositories and can expose workflow run logs to outside collaborators of permitted consumer repositories.
- The in-repo [`.github/workflows/consumer-smoke.yml`](.github/workflows/consumer-smoke.yml) verifies the pinned reusable workflow interface inside this repository only; it does **not** prove cross-repository private resolution. Verify resolution of **both** the pinned workflow SHA and its pinned engine SHA in a real pilot consumer before rollout.

### Caller Examples

Pin callers strictly to an **immutable 40-character commit SHA** of `alliecatowo/claude-review-gate-action` (never `@main` or a mutable tag), and never use `secrets: inherit`.

1. **Report-only label opt-in (recommended initial rollout):** [examples/caller-report-only.yml](examples/caller-report-only.yml)
   - Strictly read-only, names its caller job `claude-review-advisory` (emitting `claude-review-advisory / report`, never `claude-review / gate`), requires the `claude-review` label, and keeps `mode: 'report-only'`, `provider: 'none'`, `model: ''`.
2. **Enforced gate (keeps consumer's real CI separate):** [examples/caller-enforced-gate.yml](examples/caller-enforced-gate.yml)
   - Keep your repository's own CI workflow and require its checks separately. This caller adds only the unconditional read-only `claude-review` job (`mode: 'enforce'`, `opt_in_mode: 'always-same-repo'`).
3. **Optional deduplicated summary comment (privilege-separated):** [examples/caller-with-optional-comment.yml](examples/caller-with-optional-comment.yml)
   - Keeps `claude-review` strictly read-only (`claude-review-comment-preview / report`) and calls `claude-review-comment.yml` in a separate downstream job with zero provider secrets, `contents: read` for pinned engine resolution, and `pull-requests: write` for comments.
   - If publishing fails with HTTP 401, 403 or 404, the error detail now says to grant the publishing job `pull-requests: write` (or `issues: write`). The step still exits 0, so check its log.

### Verify One Consumer Before Enforcement

1. Confirm that the examples pin the same reviewed workflow commit as [`.github/workflows/consumer-smoke.yml`](.github/workflows/consumer-smoke.yml). The engine SHA inside those workflows is a separate ancestor pin. Protect the caller file, its pinned SHA, and repository workflow policy with independent review.
2. Start with the report-only caller and a synthetic same-repository PR. Apply the opt-in label and verify `claude-review-advisory / report` exits `0` with `verdict=FAIL`, `reason_code=PROVIDER_DISABLED`, `gate_passed=false`, and exact `expected_head_sha` + `expected_base_sha`. Push a new commit and verify the reported head SHA updates. Also note that invalid config (e.g., `provider: anthropic` with `model: ""`) exits `1` in `preflight` (failing the overall reusable workflow run) even though `report` exits `0` with `MODEL_REQUIRED`.
3. For a separately authorized Claude trial, set `provider: anthropic`, specify an exact pinned Claude model ID (never `-latest`), and pass only `ANTHROPIC_API_KEY`. The adapter accepts only a completed assistant message with `stop_reason: end_turn`, matching response `model`, and non-empty text blocks. Test clean, blocking, stale-head/base, and missing-credential cases against synthetic changes. If authorized to test comments, verify reruns update the same `github-actions[bot]` leading-marker comment without duplicates and never touch other bots or quoted markers.
4. Before enabling enforcement, verify that `claude-review / gate` fails closed on disabled provider, missing credentials, blocking findings, or incomplete evidence, that a clean review passes only with explicit eligibility, approval, zero blockers, matching head+base SHAs, and configured model, and that a failing repository CI check or missing fresh human approval still blocks merge.

---

## Protected Native Auto-Merge & Required Human Reviews

Keep automated code review **strictly decoupled** from approvals and merge execution:

1. Never grant `contents: write` to the review workflow, never call the GitHub Reviews API (`APPROVE`), and never run `gh pr merge` or GraphQL `enablePullRequestAutoMerge` from CI.
2. Configure GitHub **Repository Rulesets** (or Branch Protection) on your default branch using [examples/ruleset-auto-merge-reference.json](examples/ruleset-auto-merge-reference.json):
   - Require status checks to pass before merging (`strict_required_status_checks_policy: true`):
     - Replace `ci` with every real required test context from the consumer.
     - Require `claude-review / gate` from the **unconditional** enforced caller on `pull_request`. Never add a job-level `if:` condition to the enforced caller job—GitHub treats `skipped` and `neutral` conclusions for required status checks as passing.
     - The reusable workflow names its decision `report` in report-only mode; never require a `report` check as proof of approval.
     - **Merge Queue limitation:** This release enforces on `pull_request` only and does **not** listen to `merge_group`. Keep `claude-review / gate` out of GitHub Merge Queue rules with this candidate.
   - Verify the check source / expected integration where available **and** protect caller workflow files (`.github/workflows/*`) and pins via CODEOWNERS / branch protection / rulesets—a check name plus GitHub Actions app source alone cannot prevent an unreviewed caller edit from changing `uses:` or `mode:`.
   - Preserve independent human approval (`required_approving_review_count >= 1`), `dismiss_stale_reviews_on_push: true`, `require_code_owner_review: true`, `require_last_push_approval: true`, and `required_review_thread_resolution: true`.
3. Only after those independent rules are active should maintainers enable GitHub's native **auto-merge** on an individual PR. Because the gate binds strictly to exact head and base SHAs and rulesets dismiss stale checks/approvals on push, any new commit triggers re-review and invalidates prior approvals.

---

## Offline Verification & Release-Pin Maintenance

Run the full offline unit, diff-truncation, evidence, comment-publisher, workflow-path, and static-security test suite locally (zero live provider calls, zero secrets):

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
actionlint .github/workflows/*.yml examples/*.yml
jactionlint --strict-exit
jactionlint --profile correctness --strict-exit
zizmor --offline --pedantic .github/workflows/ .github/actions/
```

### Maintaining the Immutable Engine & Workflow Pins

Because `.github/workflows/claude-review-gate.yml` and `.github/workflows/claude-review-comment.yml` pin the trusted composite action `alliecatowo/claude-review-gate-action/.github/actions/engine@<ENGINE_SHA>` and its cryptographic SHA-256 package digest (`expected_engine_digest`), and callers pin the resulting workflow commit `<WORKFLOW_SHA>`:

1. Commit changes to `src/claude_review_gate/` and `.github/actions/engine/` in a dedicated engine commit first. Preserve commit ancestry on merge (merge commit or fast-forward—never squash or rewrite away reachable ancestor pins).
2. Compute the new engine SHA and digest:
   ```bash
   git rev-parse HEAD
   PYTHONPATH=src python3 -m claude_review_gate.cli engine-digest
   ```
3. Update `@<ENGINE_SHA>`, `expected_engine_sha`, and `expected_engine_digest` in `.github/workflows/claude-review-gate.yml` and `.github/workflows/claude-review-comment.yml`, and commit both workflows together.
4. Pin [`.github/workflows/consumer-smoke.yml`](.github/workflows/consumer-smoke.yml) and `examples/caller-*.yml` to that workflow commit SHA, commit, and run `PYTHONPATH=src python3 -m unittest discover -s tests -v` in a full (non-shallow) checkout to verify both pins, ancestor reachability, and the package digest.

Preflight, gate, and optional publishing request `contents: read` solely to resolve the pinned private engine action; none checks out caller code or receives provider credentials.

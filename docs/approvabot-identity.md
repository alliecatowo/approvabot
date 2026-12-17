# ApprovaBot GitHub App Identity & Trust Separation

> **Registration Status (Non-Registered Design Specification):**
> **NO live GitHub App has been registered, installed, or granted privileges yet.** Zero App IDs, zero private signing keys, zero OAuth/installation tokens, zero client secrets, and zero ruleset or marketplace privilege changes exist. Every manifest, scope schema, and vector icon referenced below is an offline, versioned, placeholder-only specification.

## 1. Distribution Separation & Versioned Artifacts

**ApprovaBot** is the public product name for the dedicated GitHub App bot identity (`approvabot-sandbox[bot]` in private sandbox; future `approvabot[bot]` only after all graduation gates pass). The existing public reusable action and versioned report-only pilots remain the initial distribution path and are **not** modified by this identity specification:

| Anchor | Reference |
| --- | --- |
| Existing public action (`v0.1.0`) | `alliecatowo/claude-review-gate-action` @ `cdd3ad0c77daaccedebdb80bbeb66bf4d2e53cd8` |
| Public workflow commit pin | `5aadac657a127a41cc94c33ef5ff40f4465d9868` |
| Public engine commit pin | `d280bad81a0fa60154e3cde9f8689a9b49fc830e` |
| Private staging repository | `alliecatowo/claude-review-gate` |

Versioned identity artifacts in this repository:

- [`examples/approvabot-identity/approvabot-checks-manifest.v1.json`](../examples/approvabot-identity/approvabot-checks-manifest.v1.json) — Minimal optional checks publisher manifest (`approvabot-sandbox`, `checks: write` + `metadata: read` only, `public: false`, webhooks disabled).
- [`examples/approvabot-identity/approvabot-comment-manifest.v1.json`](../examples/approvabot-identity/approvabot-comment-manifest.v1.json) — Strictly separate, disabled-by-default manifest for optional deduplicated PR summary comments (`approvabot-sandbox-comment`, `metadata: read` + `pull_requests: write` only, `public: false`, webhooks disabled).
- [`examples/approvabot-identity/approvabot-install-scope.v1.json`](../examples/approvabot-identity/approvabot-install-scope.v1.json) — Versioned (`schema_version: "1.0"`) installation-scope policy, token lifecycle policy, rate-limit budget, distribution pins, and audit receipt schema.
- [`examples/approvabot-identity/approvabot-icon.svg`](../examples/approvabot-identity/approvabot-icon.svg) — Deterministic, accessible, high-contrast vector icon (`128x128`, zero scripts, zero external URLs).

---

## 2. Two-Zone Separation of Trust

ApprovaBot strictly separates read-only AI review execution from GitHub write publication so that neither an untrusted PR diff, a prompt-injection payload, nor a compromised provider channel can touch GitHub App credentials, and no publisher component can ever invoke an AI model or read provider credentials:

| Boundary | Zone 1: Read-Only Review Runtime | Zone 2: Optional Narrowly Scoped Publisher |
| --- | --- | --- |
| **Role** | Fetches PR metadata/diff, verifies exact `(repository, pr_number, base_sha, head_sha)` and changed-line evidence, evaluates policy, emits structured verdict payload. | Re-validates final Zone 1 payload and live PR head/base state, mints one single-repo installation token, performs one bounded write, and unconditionally revokes the token. |
| **Workflow / App Permissions** | `contents: read`, `pull-requests: read` only (no write permissions). | Checks publisher: `checks: write`, `metadata: read` only (`default_events: []`, webhooks inactive). |
| **GitHub App Signing Keys** | **Forbidden** (`0` App keys, `0` write installation tokens). | Isolated to Zone 2 sandbox secret (and strictly KMS/HSM OIDC broker prior to any `public: true` graduation). |
| **AI Provider Credentials** | Scoped strictly to Zone 1 when explicitly enabled (`provider != "none"`). | **Forbidden** (`0` `ANTHROPIC_API_KEY`, `0` `CLAUDE_CODE_OAUTH_TOKEN`, `0` Codex/Gemini keys, `0` model inference). |
| **PR Code Execution** | **Forbidden** (zero checkout or execution of PR-controlled code; untrusted diff/guidance treated as data). | **Forbidden** (zero checkout, zero shell evaluation of PR strings). |
| **Live PR Re-Validation** | Binds verdict strictly to exact `base_sha` and `head_sha`. | Confirms live `GET /pulls/{pr}` matches exact `base_sha`/`head_sha` (using Actions read-only `GITHUB_TOKEN` in sandbox, or read-only `pull_requests: read` inside a future standalone OIDC broker — never expanding App write scope). |

Short-lived installation tokens are never exposed to provider prompts or to any job that checks out or executes PR-controlled code.

---

## 3. Exact Permission Boundaries

### Why `checks: write` + `metadata: read` Cannot Approve or Merge PRs

The default optional publisher manifest (`examples/approvabot-identity/approvabot-checks-manifest.v1.json`) requests **only** `checks: write` and `metadata: read` with `public: false`, `request_oauth_on_install: false`, `setup_on_update: false`, `hook_attributes.active: false`, and `default_events: []`:

1. **Platform-enforced non-approval invariant:** GitHub's REST and GraphQL APIs enforce at the authorization layer that a token with only `checks: write` and `metadata: read` receives `403 Forbidden` on `/pulls/{pr}/reviews` (`APPROVE`), `/pulls/{pr}/merge`, GraphQL `enablePullRequestAutoMerge`, `/issues/{pr}/comments`, issue creation, and git pushes—even in the worst case of full token compromise.
2. **Ruleset anti-spoofing (`integration_id`):** Using a dedicated GitHub App identity allows repository rulesets to pin `required_status_checks[].integration_id` to ApprovaBot's exact App ID. A rogue workflow or external check cannot spoof the `approvabot / gate` check name, while independent consumer CI and fresh human approving reviews (`required_approving_review_count >= 1`, `dismiss_stale_reviews_on_push: true`, `require_last_push_approval: true`) remain mandatory and untouched.

### Why Optional Summary Comments Are a Strictly Separate Manifest

Optional deduplicated PR summary comment publishing (`examples/approvabot-identity/approvabot-comment-manifest.v1.json`) is **disabled by default** (`allow_summary_comment: false`) and isolated into its own separate App manifest (`approvabot-sandbox-comment`, `metadata: read` + `pull_requests: write` only):

- Keeping `pull_requests: write` completely absent from the checks manifest guarantees the primary checks publisher can never post comments or touch PR endpoints.
- Using `pull_requests: write` (rather than `issues: write`) avoids granting arbitrary repository issue creation/editing while supporting PR conversation comments via the strict endpoint allowlist (`GET /pulls/{pr}`, `GET`/`POST /issues/{pr}/comments`, `PATCH /issues/comments/{id}`).
- Before mutating any existing PR comment, the publisher must enforce `performed_via_github_app` provenance verification (`slug` and `id` must match the configured App identity; it must never adopt or edit `github-actions[bot]` or human comments) and still physically allowlist endpoints so review/approval and merge routes remain unreachable.

### Explicitly Forbidden Permissions & Roles

The following permissions and privileges are **strictly forbidden** on ApprovaBot manifests and installation tokens unless a future, separately approved architecture explicitly specifies and audits them:

- **Repository & Org Administration:** `administration`, `organization_administration`, `members`, `organization_hooks`, `organization_projects`, `organization_secrets`, `organization_self_hosted_runners`, `repository_hooks`.
- **Code, Workflow & Deployment Mutation:** `contents: write`, `workflows: write`, `actions: write`, `deployments`, `environments`, `packages`, `pages`, `secrets`, `security_events`, `statuses`.
- **Unscoped Writes & Bypass Roles:** `issues: write` (optional issue filing stays `false` by default), `pull_requests: write` on the checks publisher, `write-all`, and any GitHub branch protection or ruleset **bypass role** (`allow_bypass_roles: false`).

---

## 4. Selected-Repository Installation Policy & Install Availability

Installation availability and rollout scope are governed by `examples/approvabot-identity/approvabot-install-scope.v1.json`:

- **Private sandbox first (`public: false`):** Initial installation is restricted strictly to `repository_selection: "selected"` with a single disposable sandbox repository (`<owner>/<disposable-sandbox-repo>`). "All repositories" installation is prohibited.
- **Lumen & Ticketmaster preserved on report-only defaults:** `alliecatowo/lumen` and `alliecatowo/ticket-master` keep their existing report-only defaults (`preserve_report_only_defaults_for`). Neither repository receives App installation or enforcing rulesets without explicit opt-in and independent evidence review.
- **Repository-specific opt-in & repo-by-repo graduation:** Optional issue filing remains disabled (`allow_issue_filing: false`), optional summary comments remain disabled (`allow_summary_comment: false`), and expansion proceeds strictly one repository at a time after an independent evidence review.
- **Required disposable-repo verification before any expansion:**
  1. Single attributed check report bound to exact `(base_sha, head_sha)` without bypassing existing required CI checks, human approvals, or branch protections (`PASS` and blocking `FAIL` cases, plus `synchronize` updates).
  2. Fail-closed / benign handling proved for: stale head/base drift, unavailable/mock/missing provider (`conclusion: "failure"`, never `neutral`/`skipped`), empty diff, oversized diff (`DIFF_TRUNCATED` / limit failure), cross-repo/fork PR rejection (zero token mint), and uninstalled/revoked App handling.
  3. Ruleset `required_status_checks[].integration_id` anti-spoofing verified.
  4. Token `permissions` intersection and unconditional `DELETE /installation/token` (`204 No Content`, followed by `401 Unauthorized` on attempted reuse) verified.
  5. Separate actual operational receipts recorded for backend deployment, granted privileges, and provider setup.

---

## 5. Uninstall & Rollback Runbook

ApprovaBot is designed for **zero repository lock-in**. Any repository owner can roll back or uninstall completely in minutes without modifying repository history:

1. **Unpin any required status check first (prevent merge deadlock):**
   - If a branch ruleset or branch protection rule lists `approvabot / gate` (with or without `integration_id`), remove that check entry from `required_status_checks` while keeping existing consumer CI checks and human approval requirements intact.
2. **Disable or revert the caller workflow:**
   - Remove the Zone 2 publisher step/workflow from the repository, or switch back to the pinned read-only `v0.1.0` action (`alliecatowo/claude-review-gate-action/.github/workflows/claude-review-gate.yml@5aadac657a127a41cc94c33ef5ff40f4465d9868`) in `mode: "report-only"`.
3. **Revoke the App installation for the repository:**
   - Navigate to **Repository Settings -> GitHub Apps** (or **Account Settings -> Applications -> Installed GitHub Apps -> ApprovaBot -> Configure**) and remove the repository from **Only select repositories** (or click **Uninstall**).
   - GitHub immediately rejects future installation token requests (`404`/`403`) and invalidates active installation tokens for that repository.
4. **Emergency global halt (operator-side):**
   - In GitHub App settings, click **Suspend** (reversible) or **Delete** the App registration, or disable the Zone 2 publisher / OIDC broker endpoint.
5. **Confirm clean post-uninstall state:**
   - Confirm no branch ruleset references ApprovaBot, no bypass actors exist, no webhooks are registered (`hook_attributes.active: false`), and no persistent OAuth grants exist (`request_oauth_on_install: false`).

---

## 6. Signing-Key & Token Rotation Runbook

### Short-Lived Token Lifecycle

Every Zone 2 publish operation enforces strict single-use token hygiene:

1. **App JWT:** Signed with `RS256`, maximum lifetime `jwt_max_ttl_seconds: 300` (5 minutes; `exp - iat <= 300`), used solely to exchange for one scoped installation access token.
2. **Single-Repository Scoping:** `POST /app/installations/{installation_id}/access_tokens` **must** pass `repository_ids: [<single_repo_id>]` and explicit minimal `permissions: {"checks": "write"}`.
3. **Pre-Use Permission Intersection Verification:** Before calling the GitHub Checks API, Zone 2 inspects the returned token's `permissions` map and fails closed (revoking immediately without publishing) if any unexpected or broadened permission is present.
4. **Unconditional Revocation:** Immediately after the single check-run write (and in `finally` on any error path), Zone 2 calls `DELETE /installation/token`, asserts `204 No Content`, and logs `token_revoked_at` in the audit receipt.

### Routine Signing-Key Rotation (Planned Overlap Window)

Rotate App private signing keys every 90 days (or upon operator/host turnover):

1. Generate a new private key in GitHub App settings (GitHub allows multiple active keys concurrently so rotation has zero downtime).
2. Store the new private key in the dedicated secret store / KMS, bind the publisher to the new key version, and keep the overlap window bounded to **at most 24 hours**.
3. Run one verification publish on the disposable sandbox repository and confirm clean JWT issuance, check-run attribution, and `204` token revocation.
4. Delete the superseded private key in GitHub App settings and record the key fingerprint, overlap start/end timestamps, and operator receipt.

### Emergency Compromise Revocation (Zero Overlap)

If signing-key exposure or unauthorized token use is suspected:

1. **Delete the compromised private key immediately** in GitHub App settings (do not wait for an overlap window); this instantaneously blocks all new App JWTs signed by that key.
2. Suspend the App installation if any active unauthorized traffic is observed, and revoke any known in-flight installation tokens via `DELETE /installation/token`.
3. Audit GitHub App audit logs and target repository check runs across the exposure window; verify zero unauthorized ruleset or PR state changes.
4. Generate a fresh key in a clean store, re-verify SHA-pinned engine/workflow digests, and capture an independent incident receipt before unsuspending.

### Mandatory KMS/HSM OIDC Broker Prerequisite Before `public: true`

Consumer repositories must **never** hold the private signing key of a public (`public: true`) GitHub App. Before any future transition from private sandbox (`public: false`) to public distribution or GitHub Marketplace:

- Move the App private key exclusively into a **KMS/HSM-backed, stateless OIDC-verifying publisher service** (`require_oidc_broker_before_public_marketplace: true`).
- The broker verifies GitHub Actions OIDC JWT claims (`repository`, `repository_id`, `sha`, `ref`, `job_workflow_ref`, `workflow_ref`) against pinned trusted workflow/engine SHAs before minting a single-repository installation token on the caller's behalf.
- Publish dedicated HTTPS homepage, privacy policy, terms of service, public security contact, and HMAC webhook verification (only if webhooks are ever intentionally enabled).

---

## 7. Rate Limits & Operational Guardrails

- **GitHub API Quotas:** GitHub App installations receive 5,000 core REST API requests/hour per installation (scaling with org size) plus secondary rate limits for rapid concurrent mutations.
- **ApprovaBot Request Budget (`examples/approvabot-identity/approvabot-install-scope.v1.json`):**
  - `max_token_mints_per_pr_event: 1`
  - `max_check_run_writes_per_pr_head: 1`
  - Workflow-level `concurrency` grouped per PR with `cancel-in-progress: true` so rapid pushes supersede in-flight runs rather than piling up API calls.
  - Honor `Retry-After` / `X-RateLimit-Reset` headers with strict bounded retries on idempotent reads only; never spin on write failures.
  - On HTTP `401`/`403`/`404` (uninstalled, suspended, or revoked App) or exhausted `429` budget, fail closed with an explicit audit receipt (`fail_closed_revoked_or_uninstalled`) without retrying token mint loops.

---

## 8. Audit Receipt Format

Every Zone 2 publish or fail-closed decision emits an immutable JSON audit receipt matching `audit_receipt_schema` in `examples/approvabot-identity/approvabot-install-scope.v1.json`. Separate actual receipts are maintained for backend deployment, granted GitHub App privileges, and AI provider setup.

### Required Receipt Fields

| Field | Description |
| --- | --- |
| `installation_id` | Numeric GitHub App installation ID (`0` in offline design placeholders). |
| `repository` | Exact `owner/repo` targeted by the single-repository token scope. |
| `pr_number` | Pull request number verified against live GitHub API state. |
| `base_sha` | Exact 40-character lowercase hex base commit SHA. |
| `head_sha` | Exact 40-character lowercase hex head commit SHA. |
| `workflow_ref` | Immutable commit-SHA-pinned workflow reference that produced the Zone 1 verdict. |
| `engine_digest` | 64-character lowercase hex SHA-256 digest of the pinned review engine. |
| `token_minted_at` | UTC ISO-8601 timestamp when the single-repo installation token was minted. |
| `token_revoked_at` | UTC ISO-8601 timestamp when `DELETE /installation/token` returned `204 No Content`. |
| `action` | Bounded publisher outcome (e.g., `create_check_run`, `update_check_run`, `skip_stale_head`, `skip_untrusted_fork`, `fail_closed_provider_unavailable`, `fail_closed_revoked_or_uninstalled`). |
| `non_approval_attestation` | Explicit machine-checked attestation confirming no PR review approval, merge, or bypass action was requested or permitted. |

### Placeholder Audit Receipt Example

```json
{
  "installation_id": 0,
  "repository": "example-org/disposable-sandbox",
  "pr_number": 1,
  "base_sha": "0000000000000000000000000000000000000000",
  "head_sha": "1111111111111111111111111111111111111111",
  "workflow_ref": "alliecatowo/claude-review-gate-action/.github/workflows/claude-review-gate.yml@5aadac657a127a41cc94c33ef5ff40f4465d9868",
  "engine_digest": "0000000000000000000000000000000000000000000000000000000000000000",
  "token_minted_at": "2026-01-01T00:00:00Z",
  "token_revoked_at": "2026-01-01T00:00:04Z",
  "action": "create_check_run",
  "non_approval_attestation": "check_run_only_no_pr_review_approval_or_merge"
}
```

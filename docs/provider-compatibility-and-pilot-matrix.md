# Provider Compatibility and Pilot Readiness Matrix

- **Primary-source docs retrieved:** `2026-12-16`
- **Evaluated codebase commit:** `26e32d68` (adds stdlib Anthropic transport hardening in [`src/claude_review_gate/provider.py`](../src/claude_review_gate/provider.py): strict `https://api.anthropic.com/v1/messages` URL validation, HTTP 3xx redirect rejection, 1 MiB response cap, and sanitized bounded errors)
- **Related repository files:** [`README.md`](../README.md), [`docs/research.md`](research.md), [`.github/workflows/claude-review-gate.yml`](../.github/workflows/claude-review-gate.yml), [`.github/workflows/claude-review-comment.yml`](../.github/workflows/claude-review-comment.yml)

---

## 1. Scope Guardrails

- **Catalog figures only:** Published pricing, rate limits, caching rules, and model tiers reflect vendor documentation retrieved `2026-12-16`. **Actual per-PR token cost (including thinking/reasoning tokens), cache hit rate, latency, false-positive/miss rates, and review quality remain Planned / Unverified until an approved benchmark runs.**
- **Explicit status labels:** Planned, unimplemented, or undocumented capabilities (including uninspected transitive SDK dependency pins and undocumented third-party gating guarantees) are explicitly marked **Planned** or **Unverified**.
- **No mock-based consumer auth claims:** `provider: none` (default) and `provider: mock` are non-enforcing (`enforcement_capable = False`) and make zero live authentication or consumer-plan compatibility claims.
- **Pilot safety controls intact:** Default `mode: report-only`, required fresh human approvals, required CI checks, and the **external distribution hold** remain in place.

---

## 2. Provider Auth, Maintained SDKs & Headless CI Compatibility

| Provider | Maintained Python SDK & Official CI Paths | Supported Headless CI Auth (Matching Access Mode) | Consumer Subscription / OAuth Boundary | `claude-review-gate` Status |
| --- | --- | --- | --- | --- |
| **Anthropic** | [`anthropic`][anth-sdk] v2.0.0 (Apache 2.0); [Messages API][anth-msg]; [`claude-code-action`][anth-cca-repo] | Workspace `x-api-key`, org key + `anthropic-workspace-id`, GitHub OIDC -> Anthropic WIF, AWS Bedrock IAM/OIDC, GCP Vertex AI IAM/WIF | `claude setup-token` (`CLAUDE_CODE_OAUTH_TOKEN`) supported **only** in official `claude-code-action` / unmodified Claude Code; prohibited on direct Messages API / SDK | Direct `x-api-key` + `2023-06-01` **wired** (`26e32d68`; live trial pending); workspace header, `2026-10-21`, WIF **Planned / Unimplemented** |
| **OpenAI** | [`openai`][oai-sdk]; [Responses / Chat APIs][oai-resp]; [`codex-action`][oai-codex-repo] | Project/service-account `OPENAI_API_KEY`, OpenAI GitHub OIDC WIF, Azure OpenAI + Entra ID OIDC | Interactive ChatGPT login is human-only; copying `~/.codex/auth.json` into CI is **Unsupported / Unverified**; Enterprise Codex tokens do not authorize arbitrary Platform API calls | **Planned / Unimplemented** (`ProviderRegistry` extension seam only) |
| **Google** | [`google-genai`][g-sdk]; [Gemini API][g-apikey]; [Vertex AI][g-vertex-auth]; [`run-gemini-cli`][g-cli-auth]; Antigravity SDK/CLI | Vertex AI via GitHub OIDC -> GCP WIF + ADC (`roles/aiplatform.user`), `GEMINI_API_KEY`, or Vertex Express key | Consumer Google OAuth and per-seat Gemini Code Assist user OAuth are **Unsupported** in shared CI; headless CI OIDC/WIF for `agy -p` is **Unverified / Planned** | **Planned / Unimplemented** (`ProviderRegistry` extension seam only) |

### Anthropic (Direct Messages API, `anthropic` SDK & Cloud Backends)

- **Endpoint & versioning:** `POST https://api.anthropic.com/v1/messages` ([Messages Create][anth-msg]). `anthropic-version: 2023-06-01` vs. breaking `2026-10-21`, which removes `temperature`, `top_p`, and `top_k` ([Versioning][anth-ver], [2026-10-21 Migration][anth-mig]).
- **Maintained SDK:** `anthropic` v2.0.0 ([`anthropics/anthropic-sdk-python`][anth-sdk], Apache 2.0) defaults to `2026-10-21`, supports workspace IDs and WIF natively, and includes Bedrock/Vertex clients. Exact v2.0.0 transitive pin list beyond `httpx`/`pydantic` is **Unverified** until wheel inspection.
- **Headless CI auth:** Workspace-scoped Developer API key (`x-api-key`) or org-scoped key requiring `anthropic-workspace-id` ([API Keys][anth-keys]); GitHub Actions OIDC -> Anthropic WIF at `POST https://api.anthropic.com/v1/oauth/token` (`id-token: write`; [GitHub Actions WIF][anth-wif-gha], [WIF Reference][anth-wif-ref]); AWS Bedrock IAM/OIDC ([Bedrock][anth-bedrock]); GCP Vertex AI IAM/WIF ([Vertex AI][anth-vertex]).
- **Subscription/OAuth boundary:** `claude setup-token` (`CLAUDE_CODE_OAUTH_TOKEN`) is expressly supported **only** in official [`anthropics/claude-code-action`][anth-cca-repo] / unmodified Claude Code ([Claude Code GitHub Actions][anth-cca-docs]). Routing subscription OAuth tokens to direct Messages API / `anthropic-sdk-python` / custom HTTP adapters violates terms ([Legal & Compliance][anth-legal]) and fails with `authentication_error`.
- **Repo status:** Direct `x-api-key` + `2023-06-01` + `temperature: 0` + strict text-only content envelope is **wired** in [`src/claude_review_gate/provider.py`](../src/claude_review_gate/provider.py) (transport-hardened in `26e32d68`; live trial still pending). `anthropic-workspace-id`, sampling-free `2026-10-21` + opaque `thinking`/`redacted_thinking` discard, and isolated opt-in WIF are **Planned / Unimplemented**.

### OpenAI (Direct Platform API, `openai` SDK, Codex & Azure OpenAI)

- **APIs & official tooling:** Responses API (`/v1/responses`) and Chat Completions (`/v1/chat/completions`) ([Responses vs. Chat Completions][oai-resp]); maintained Python SDK `openai` ([`openai/openai-python`][oai-sdk]); Codex CLI and [`openai/codex-action`][oai-codex-repo] ([Codex GitHub Action][oai-codex-docs]).
- **Headless CI auth:** Project/service-account `OPENAI_API_KEY` ([Authentication][oai-auth]); direct OpenAI GitHub Actions OIDC WIF at `POST https://auth.openai.com/oauth/token` ([OpenAI GitHub Actions WIF][oai-wif-gha], [OpenAI WIF Guide][oai-wif]); Azure OpenAI + Microsoft Entra ID OIDC ([Connect GitHub to Azure][az-oidc], [Azure OpenAI RBAC][az-rbac]).
- **Subscription/OAuth boundary:** Interactive ChatGPT login is for human clients only ([Codex Auth][oai-codex-auth]); consumer terms prohibit non-API automated extraction ([Terms of Use][oai-terms]); copying `~/.codex/auth.json` into CI is **Unsupported / Unverified**. Enterprise Codex access tokens are scoped to approved Codex workspace automation and do not authorize arbitrary Platform API calls ([`docs/research.md`](research.md)).
- **Repo status:** **Planned / Unimplemented** (extension seam only via `ProviderRegistry` in [`src/claude_review_gate/provider.py`](../src/claude_review_gate/provider.py)).

### Google (Gemini Developer API, Vertex AI, `google-genai` SDK, Gemini CLI & Antigravity)

- **APIs & official tooling:** [Gemini Developer API][g-apikey], [Vertex AI][g-vertex-auth], maintained unified Python SDK `google-genai` ([`googleapis/python-genai`][g-sdk]; legacy `google-generativeai` EOL `2025-11-30` per [Migration Guide][g-migrate]), [`google-github-actions/run-gemini-cli`][g-cli-auth], and Antigravity SDK `google-antigravity` / CLI `agy` ([SDK Auth][agy-sdk-auth], [CLI Headless][agy-cli-headless]).
- **Headless CI auth:** Vertex AI via GitHub Actions OIDC -> GCP WIF ([GCP WIF][gcp-wif], [`google-github-actions/auth`][gcp-gha-auth]) + ADC (`roles/aiplatform.user`), or `GEMINI_API_KEY` / Vertex Express API key.
- **Subscription/OAuth boundary:** Consumer "Login with Google" OAuth and per-seat Gemini Code Assist user OAuth are **Unsupported** for shared headless CI. Antigravity CLI `agy -p` relies on local OS keyring cache (native headless CI OIDC/WIF for `agy -p` is **Unverified / Planned** — use `google-genai` or `google-antigravity` with GCP WIF/ADC or API keys instead).
- **Repo status:** **Planned / Unimplemented** (extension seam only via `ProviderRegistry` in [`src/claude_review_gate/provider.py`](../src/claude_review_gate/provider.py)).

---

## 3. Rate Limits, Caching & Candidate Models (Catalog Only — Real Cost/Quality Planned)

> **Catalog caveat (`2026-12-16`):** Actual per-PR token cost (including thinking/reasoning tokens), prompt cache hit rate, latency, and defect-detection quality are **Planned / Unverified until an approved benchmark runs**.

| Provider | Rate Limits & Quotas (Catalog) | Prompt / Context Caching (Catalog) | Lower-Cost vs. Balanced Catalog Models |
| --- | --- | --- | --- |
| **Anthropic** | Org-level token-bucket RPM / ITPM / OTPM (`cache_read_input_tokens` excluded from default ITPM), HTTP `429` + `retry-after`; exact per-tier numeric tables **Unverified** ([Rate Limits][anth-rl]) | Up to 4 breakpoints; 512-token min on 5.5 models; 5m (`1.25x` write) / 1h (`2.0x` write) TTL; `0.1x` read (`claude-haiku-5-5`) / `0.05x` read (`claude-sonnet-5-5`, `claude-opus-5-5`); workspace-isolated on direct API ([Caching][anth-cache], [Pricing][anth-price]) | **Lower-cost:** `claude-haiku-5-5` ($0.10/$0.50 per MTok ≤100K). **Balanced:** `claude-sonnet-5-5` ($2.00/$10.00). **Higher-tier:** `claude-opus-5-5` ($4.00/$20.00) — all reject `temperature` and emit adaptive `thinking`/`redacted_thinking` blocks. **Legacy compatible today:** `claude-sonnet-4-6` ($3.00/$15.00) accepts `temperature` (only current catalog candidate compatible with `26e32d68`'s `2023-06-01` + `temperature: 0` adapter before the planned `2026-10-21` update; [Models][anth-models]) |
| **OpenAI** | RPM / TPM / RPD / TPD across usage tiers 1–5; HTTP `429` / `503` ([Rate Limits][oai-rl]) | Automatic exact-prefix caching ≥1,024 tokens in 128-token steps; up to 50%–95% read discount ([Caching][oai-cache]) | **Lower-cost:** `gpt-6-luna`, `gpt-5.4-mini`/`nano`, `gpt-4.1-mini`/`nano`. **Balanced / deeper:** `gpt-6-sol`, `gpt-6.1-sol`, `gpt-5.4`, `gpt-5-codex` ([Models][oai-models], [Pricing][oai-price]) |
| **Google** | Developer API: per-project RPM / TPM (cached tokens count 1:1 toward TPM) / RPD / 10-min spend caps (`429 RESOURCE_EXHAUSTED`, [Rate Limits][g-rl]). Vertex AI: Dynamic Shared Quota / Provisioned Throughput ([Quotas][g-quotas]) | Implicit caching (4,096-token floor on Gemini 3/4, 2,048 on 2.5; 90%–95% read discount); explicit `client.caches.create` on Gemini 2.5/3 only, not Gemini 4 ([Gemini Caching][g-cache], [Vertex Cache][g-vcache]) | **Lower-cost:** `gemini-4-hydrogen`, `gemini-3.8-flash`, `gemini-3.5-flash-lite`, `gemini-2.5-flash`. **Balanced / deeper:** `gemini-4-neon`, `gemini-4-carbon`, `gemini-3.1-pro-preview`, `gemini-2.5-pro` ([Models][g-models], [Pricing][g-price]) |

---

## 4. Maintained PR Review Actions & Products vs. `claude-review-gate` (`26e32d68`)

| Tool & Primary Source (`2026-12-16`) | Auth Mode | Default Read-Only, Permissions & Checkout | Exact Head/Base & Changed-Line Evidence Verification | Published Cost Model | Failure, Timeout, Truncation & Fork Handling |
| --- | --- | --- | --- | --- | --- |
| **`claude-review-gate`** (`26e32d68`; [`.github/workflows/claude-review-gate.yml`](../.github/workflows/claude-review-gate.yml), [`README.md`](../README.md)) | `provider: none` default; direct `ANTHROPIC_API_KEY` exposed only to `review` job when `provider: anthropic` | Strictly read-only core (`contents: read`; `pull-requests: read` in `review` only); zero caller checkout; pinned verified engine; zero model tools; optional comments isolated in [`.github/workflows/claude-review-comment.yml`](../.github/workflows/claude-review-comment.yml) (`publish_comment: false`) | **Implemented:** Pre- & post-inference live PR `head_sha` + `base_sha` TOCTOU checks + verbatim changed-line evidence verification (`INVALID_FINDING_EVIDENCE`) | Direct Anthropic API billing (catalog only; actual PR cost **Planned / Unverified**) + Actions minutes | Fail-closed on forks (`UNTRUSTED_FORK_PR`), untrusted authors, drafts (default), binary/omitted/truncated patches, >200 files / >500,000 B, HTTP 3xx/errors, >1 MiB response, `max_tokens`, 45s timeout; `report-only` exits `0` on `FAIL` |
| **[`anthropics/claude-code-action`][anth-cca-repo]** ([Docs][anth-cca-docs]) | `ANTHROPIC_API_KEY`, official `CLAUDE_CODE_OAUTH_TOKEN`, Bedrock, Vertex, or WIF | Workflow-configured agent over repo checkout; requires explicit tool and write-permission boundaries | **Unverified** (docs do not specify strict pre/post TOCTOU + verbatim changed-line gating) | API / cloud billing or eligible Claude plan limits + Actions minutes (actual PR cost **Unverified**) | Workflow/agent-managed; successful turn can still contain blocking feedback ([`docs/research.md`](research.md)); caller enforces fork, tool, and timeout controls |
| **[`openai/codex-action`][oai-codex-repo]** ([Docs][oai-codex-docs]) | `OPENAI_API_KEY` (or documented enterprise/cloud auth; no copied login cache) | Runs official CLI over checkout with sandbox & actor controls; separate publication step | **Unverified** (docs do not specify strict pre/post TOCTOU + verbatim changed-line gating) | OpenAI API billing + Actions minutes (actual PR cost **Unverified**) | Empty output, proxy error, or missing credentials are inconclusive ([`docs/research.md`](research.md)); caller guards forks, sandbox, and timeouts |
| **[`google-github-actions/run-gemini-cli`][g-cli-auth]** | GCP WIF + Vertex AI, `GEMINI_API_KEY`, or Vertex Express key | Workflow-configured CLI over checkout with optional tools and caller-scoped GitHub permissions | **Unverified** (docs do not specify strict pre/post TOCTOU + verbatim changed-line gating) | Gemini API / Vertex AI billing + Actions minutes (actual PR cost **Unverified**) | Quotas and WIF can fail independently of model access; caller bounds tools, retries, runtime, and forks ([`docs/research.md`](research.md)) |
| **[GitHub Copilot Code Review][gh-copilot]** | GitHub-managed Copilot seat / org policy (no workflow API key) | Hosted PR review integration with repo context; posts comments/suggestions (no caller checkout) | **Unverified** (docs do not specify strict pre/post TOCTOU + verbatim changed-line gating) | Copilot seat / AI credits & org policy (actual PR cost **Unverified**) | Policy-managed; missing repo context can alter coverage; verify required human approvals separately ([`docs/research.md`](research.md)) |
| **[CodeRabbit][cr-docs]** ([Pricing][cr-price]) | Managed GitHub App installation (no workflow API key) | SaaS GitHub App posting incremental PR comments & summaries (app-scoped permissions, no checkout) | **Unverified** (docs do not specify strict pre/post TOCTOU + verbatim changed-line gating) | Subscription plan tiers & usage limits (actual PR cost **Unverified**) | Plan/usage limits apply; incremental feedback can leave full latest-diff coverage uncertain ([`docs/research.md`](research.md)) |

---

## 5. Missing Real Pilot & Readiness Proof

Default `mode: report-only`, required fresh human approvals, required CI checks, and the **external distribution hold** stay intact until all six items below are proven:

1. **External distribution, licensing, provenance & cross-repo pin resolution (hold intact):** Resolve distribution policy, license, provenance, and cross-repository resolution of **both** the pinned reusable workflow SHA and its pinned engine action SHA before external adoption.
2. **Hosted `report-only` dry-run baseline (`provider: none`):** Run hosted workflows across unlabeled, draft, labeled, `synchronize` rerun, stale-target, and fork PR scenarios, verifying zero repository mutations and deterministic fail-closed reason codes.
3. **Authorized 3-commit repin & single-repo private live trial:** Complete the authorized 3-commit repin of the hardened transport (`26e32d68`) and reconcile model-example documentation (such as [`README.md`](../README.md)), then run a single-repo private `report-only` live trial with a workspace-scoped Anthropic API key covering `APPROVED`, `BLOCKING_FINDINGS`, `PRE`/`POST` stale SHA detection, and missing/invalid key handling.
4. **Approved human-compared benchmark:** Run an approved benchmark comparing candidate models against independent human reviews on known defects and clean diffs to measure real per-PR token cost (including thinking/reasoning tokens), cache hit rate, latency, false positives, and misses.
5. **Separate future adapter PRs behind `ProviderRegistry`:**
   - Sampling-free `anthropic-version: 2026-10-21` request mode plus opaque `thinking`/`redacted_thinking` block discard (required for Claude 5.5 models).
   - Explicit `anthropic-workspace-id` configuration for org-scoped Anthropic API keys.
   - An isolated opt-in OIDC/WIF workflow keeping `id-token: write` strictly separated from unrelated jobs.
   - Verified OpenAI (`openai`) and Google (`google-genai`) SDK adapters with pinned transitive dependencies and bounded retries.
6. **Optional comment dedup trial & gated ruleset enforcement:** Run an isolated live trial of [`.github/workflows/claude-review-comment.yml`](../.github/workflows/claude-review-comment.yml) deduplication (`created`/`updated`/`unchanged`/`STALE_*_SKIPPED`); only **after** maintainer benchmark sign-off, evaluate live consumer ruleset enforcement strictly alongside required CI checks and fresh human approvals.

[anth-msg]: https://platform.claude.com/docs/en/api/messages/create
[anth-ver]: https://platform.claude.com/docs/en/api/versioning
[anth-mig]: https://platform.claude.com/docs/en/api/migration-2026-10-21
[anth-sdk]: https://github.com/anthropics/anthropic-sdk-python
[anth-keys]: https://platform.claude.com/docs/en/manage-claude/api-keys
[anth-wif-gha]: https://platform.claude.com/docs/en/manage-claude/wif-providers/github-actions
[anth-wif-ref]: https://platform.claude.com/docs/en/manage-claude/wif-reference
[anth-bedrock]: https://platform.claude.com/docs/en/build-with-claude/claude-on-amazon-bedrock
[anth-vertex]: https://platform.claude.com/docs/en/build-with-claude/claude-on-vertex-ai
[anth-cca-docs]: https://code.claude.com/docs/en/github-actions
[anth-cca-repo]: https://github.com/anthropics/claude-code-action
[anth-legal]: https://code.claude.com/docs/en/legal-and-compliance
[anth-rl]: https://platform.claude.com/docs/en/api/rate-limits
[anth-cache]: https://platform.claude.com/docs/en/build-with-claude/prompt-caching
[anth-price]: https://platform.claude.com/docs/en/about-claude/pricing
[anth-models]: https://platform.claude.com/docs/en/about-claude/models/overview

[oai-resp]: https://platform.openai.com/docs/guides/responses-vs-chat-completions
[oai-sdk]: https://github.com/openai/openai-python
[oai-codex-docs]: https://developers.openai.com/codex/github-action/
[oai-codex-repo]: https://github.com/openai/codex-action
[oai-auth]: https://platform.openai.com/docs/api-reference/authentication
[oai-wif-gha]: https://developers.openai.com/api/docs/guides/workload-identity-federation/github-actions
[oai-wif]: https://developers.openai.com/api/docs/guides/workload-identity-federation
[az-oidc]: https://learn.microsoft.com/azure/developer/github/connect-from-azure
[az-rbac]: https://learn.microsoft.com/azure/ai-services/openai/how-to/role-based-access-control
[oai-codex-auth]: https://developers.openai.com/codex/auth/
[oai-terms]: https://openai.com/policies/terms-of-use/
[oai-rl]: https://platform.openai.com/docs/guides/rate-limits
[oai-cache]: https://platform.openai.com/docs/guides/prompt-caching
[oai-models]: https://platform.openai.com/docs/models
[oai-price]: https://platform.openai.com/docs/pricing

[g-apikey]: https://ai.google.dev/gemini-api/docs/api-key
[g-vertex-auth]: https://cloud.google.com/vertex-ai/generative-ai/docs/start/authentication
[g-sdk]: https://github.com/googleapis/python-genai
[g-migrate]: https://ai.google.dev/gemini-api/docs/migrate
[g-cli-auth]: https://github.com/google-github-actions/run-gemini-cli/blob/main/docs/authentication.md
[agy-sdk-auth]: https://antigravity.google/docs/sdk/authentication
[agy-cli-headless]: https://antigravity.google/docs/cli/headless
[gcp-wif]: https://cloud.google.com/iam/docs/workload-identity-federation
[gcp-gha-auth]: https://github.com/google-github-actions/auth
[g-rl]: https://ai.google.dev/gemini-api/docs/rate-limits
[g-quotas]: https://cloud.google.com/vertex-ai/generative-ai/docs/quotas
[g-cache]: https://ai.google.dev/gemini-api/docs/caching
[g-vcache]: https://cloud.google.com/vertex-ai/generative-ai/docs/context-cache/overview
[g-models]: https://ai.google.dev/gemini-api/docs/models
[g-price]: https://ai.google.dev/gemini-api/docs/pricing

[gh-copilot]: https://docs.github.com/en/copilot/concepts/agents/code-review
[cr-docs]: https://docs.coderabbit.ai/overview/pull-request-review
[cr-price]: https://www.coderabbit.ai/pricing

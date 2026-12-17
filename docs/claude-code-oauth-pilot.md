# Claude Code OAuth CLI Advisory Pilot

This document specifies the isolated, disabled-by-default personal advisory pilot for running the unmodified official Claude Code CLI with subscription OAuth (`claude setup-token` -> `CLAUDE_CODE_OAUTH_TOKEN`) inside a single personal repository on a single disposable synthetic pull request.

- Workflow template: [`examples/pilot-oauth-cli-advisory.yml`](../examples/pilot-oauth-cli-advisory.yml)
- Isolated provider adapter: [`src/claude_review_gate_oauth_pilot/provider.py`](../src/claude_review_gate_oauth_pilot/provider.py)
- Isolated advisory CLI: [`src/claude_review_gate_oauth_pilot/cli.py`](../src/claude_review_gate_oauth_pilot/cli.py)
- Offline verification suite: [`tests/test_oauth_cli_pilot.py`](../tests/test_oauth_cli_pilot.py)
- Core reusable gate documentation: [`README.md`](../README.md)

---

## 1. Scope, Isolation & Non-Enforcement Invariants

- **Personal single-PR advisory scope:** Designed strictly for owner-operated evaluation on one personal repository and one disposable synthetic PR using Anthropic's official native `claude` CLI OAuth flow. It is never a multi-repo rollout, never a shared organization workflow, and never an API-key substitute for HTTP adapters.
- **Complete separation from core engine:** All pilot code resides outside `src/claude_review_gate/` under `src/claude_review_gate_oauth_pilot/`. The direct Messages API feature (`AnthropicProvider`), global `DEFAULT_REGISTRY`, the verified `src/claude_review_gate/` SHA-256 manifest digest (`7919e1eaf14550b882fb024497e48ba2b9aa722238e56d755a27e4b715d7eac8`), `.github/workflows/`, and the `v0.1.0` advisory rollout remain 100% untouched.
- **Hard-coded non-enforcement (`enforcement_capable=False`):** `ClaudeCodeOAuthCLIProvider.capabilities` sets `enforcement_capable=False`, `requires_model=True`, `requires_secret=True`, and `read_only_enforced=True`.
  - In `report-only` mode, even when the `review` job produces a clean `PASS` (`APPROVED`), the `report` (`gate`) job emits `verdict=FAIL`, `reason_code=PROVIDER_NOT_ENFORCEMENT_CAPABLE`, and `gate_passed=false` (exiting `0` as a non-blocking advisory report).
  - In `enforce` mode, both `preflight` and `gate` hard-fail closed with exit code `1` (`PROVIDER_NOT_ENFORCEMENT_CAPABLE`), even if upstream job outputs were spoofed.
- **Zero write authority or check collision:** All three pilot jobs (`claude-oauth-pilot-preflight`, `claude-oauth-pilot-review`, `claude-oauth-pilot-report`) are strictly read-only. The pilot CLI intentionally omits `publish-comment`, never creates GitHub reviews or PR comments, never enables or executes auto-merge, and never collides with ordinary CI, `claude-review-advisory / report`, `claude-review / gate`, or required human approvals.

### Pilot Job Architecture & Permissions

| Job (`name`) | `permissions` | Secrets Exposed | Checkout Scope | Role |
| --- | --- | --- | --- | --- |
| `preflight` (`claude-oauth-pilot-preflight`) | `contents: read` | None | Sparse-checkout of pinned `alliecatowo/claude-review-gate` (`src/` only) into `_trusted_pilot` | Validate config, explicit pinned model, same-repo trust, `OWNER` association, and opt-in label |
| `review` (`claude-oauth-pilot-review`) | `contents: read`, `pull-requests: read` | `CLAUDE_CODE_OAUTH_PILOT_TOKEN` (mapped to `CLAUDE_CODE_OAUTH_TOKEN` only when uncommented) | Same pinned `_trusted_pilot` sparse-checkout (never caller/PR code) | Verify non-workspace `claude` binary, fetch immutable compare diff, run isolated CLI, verify evidence & head/base TOCTOU |
| `report` (`claude-oauth-pilot-report`) | `contents: read` | None | Same pinned `_trusted_pilot` sparse-checkout | Run `claude_review_gate_oauth_pilot.cli gate`; emit exact head/base advisory report (`gate_passed=false`) |

All three jobs invoke `python3 -I` (isolated mode, ignoring ambient `PYTHONPATH`, user site-packages, and `cwd`) and explicitly prepend `_trusted_pilot/src` to `sys.path` before running [`claude_review_gate_oauth_pilot.cli`](../src/claude_review_gate_oauth_pilot/cli.py).

---

## 2. Independent Audit of `anthropics/claude-code-action` (`v1.0.298`)

An independent primary-source audit of `anthropics/claude-code-action@bbf0250c9672175517039bce8e01e0ec1dfc7b23` (`v1.0.298`) confirmed that neither its top-level action nor its nested `base-action` satisfies our read-only, zero-tool, fail-closed contract:

### Top-Level Action (`action.yml` + `src/`)

- **OIDC / write-oriented token flow:** Requires `id-token: write` and GitHub App OIDC token exchange whenever `github_token` is omitted (`src/github/token.ts:58,120,158-185`).
- **Repository checkout assumption:** Expects a checked-out workspace repository (`src/entrypoints/run.ts:400-449,486-488`).
- **GitHub token exposure to model subprocess:** Passes `GITHUB_TOKEN` and `GH_TOKEN` into the Claude subprocess environment (`src/entrypoints/run.ts:281-282`).
- **Permissive agent defaults & MCP setup:** Prepends `--permission-mode auto` (`src/modes/agent/index.ts:147`) and invokes `prepareMcpConfig` (`src/modes/agent/index.ts:133-154`).
- **Comment buffering:** Buffers inline PR comments requiring `pull-requests: write` unless explicitly disabled (`src/entrypoints/run.ts:588-596`).

### Sub-Action (`base-action/action.yml` + `base-action/src/`)

Although `base-action` decouples execution from GitHub write tokens, it fails five isolation invariants:

1. **Silent `--tools ""` drop:** An empty `--tools ""` flag is silently discarded instead of disabling tools (`base-action/src/parse-sdk-options.ts:161,181-183`).
2. **Silent `--setting-sources ""` revert:** An empty `--setting-sources ""` silently reverts to `["user", "project", "local"]`, re-enabling ambient settings (`base-action/src/parse-sdk-options.ts:161,359-367`).
3. **Unconditional project MCP enablement:** `base-action/src/setup-claude-code-settings.ts:62-64` unconditionally writes `enableAllProjectMcpServers = true` into `~/.claude/settings.json`.
4. **Unredacted raw trace leakage:** Setting `ACTIONS_STEP_DEBUG=true` overrides `show_full_output: "false"` and prints raw `SDKMessage` traces (`base-action/src/parse-sdk-options.ts:211-212`, `base-action/src/run-claude-sdk.ts:137-139`), while `base-action/src/execution-file.ts:25` unconditionally writes unredacted raw execution traces to `${RUNNER_TEMP}/claude-execution-output.json`.
5. **Unscrubbed environment & unpinned runtime install:** Copies `{ ...process.env }` into the child environment (`base-action/src/parse-sdk-options.ts:298-314`) while running an unpinned `curl | bash` installer plus `bun install --production` without `--frozen-lockfile` (`base-action/action.yml:138-159`).

### Smallest Compliant Upstream Alternative

Invoke the **unmodified official `claude` CLI directly** from a user-owned workflow through [`ClaudeCodeOAuthCLIProvider`](../src/claude_review_gate_oauth_pilot/provider.py). This removes all five `base-action` parser, settings, trace-leakage, environment, and installer defects while remaining strictly within Anthropic's documented native Claude Code CLI OAuth boundary.

---

## 3. Comparison Against Legacy Portfolio Workflow (Zero Reuse)

This pilot reuses **zero** code, triggers, permissions, prompts, or secrets from the legacy portfolio review workflow:

| Control Area | Legacy Portfolio Pattern (Rejected) | Isolated OAuth CLI Pilot (This Design) |
| --- | --- | --- |
| Action & source pinning | Mutable `@v1` / `@v7` tags | Immutable 40-char commit SHA pins only (`actions/checkout@11bd7190...`, pinned pilot commit SHA) |
| Trigger & code checkout | `workflow_dispatch` + `gh pr checkout` | Strict `pull_request` only; zero caller/PR checkout; immutable GitHub compare API diff |
| Permissions & OIDC | `id-token: write` and write scopes | Top-level `permissions: {}`; `contents: read` (preflight/report) and `contents: read` + `pull-requests: read` (review) |
| Tool access & commenting | Wildcard `Bash(gh pr comment:*)` | Zero tools (`--tools ""`, `--safe-mode`, `--restricted`); zero comment publishing or PR writes |
| Prompt trust boundary | Untrusted repository `CLAUDE.md` prompt | Empty ephemeral `cwd`/`HOME`/`CLAUDE_CONFIG_DIR`, `--setting-sources ""`, locked `--settings`, diff on `stdin` only |
| Secret isolation | Shared legacy `CLAUDE_CODE_OAUTH_TOKEN` wiring | Dedicated `CLAUDE_CODE_OAUTH_PILOT_TOKEN` scoped to one repo, exposed only to `review`, disabled by default |
| Target binding & validation | Zero exact-head/base verification | Pre/post live PR `head_sha` + `base_sha` TOCTOU checks, strict JSON schema, changed-line evidence checks, per-PR `concurrency` |

---

## 4. Explicit `--bare`-Free Headless CLI Isolation Design

### Why `--bare` and `--max-turns` Are Intentionally Omitted

- **No `--bare`:** Verified against unmodified `claude` v2.1.346 `--help`, `--bare` disables OAuth and Keychain authentication, which would break `CLAUDE_CODE_OAUTH_TOKEN`. Isolation is instead achieved with explicit orthogonal lockdown flags plus an empty temporary filesystem sandbox.
- **No `--max-turns` on `argv`:** `--max-turns` is absent from unmodified `claude` v2.1.346 `--help`. Single-turn execution is enforced structurally via zero tools (`--tools ""`) and post-hoc envelope validation requiring exact `num_turns == 1`, zero `permission_denials`, no `tool_use` stop reason, and no `tool_use`/`tool_calls` fields.

### Defense-in-Depth Isolation Layers

1. **Pre-spawn fail-closed gates:** Requires `CLAUDE_OAUTH_PILOT_ENABLED=true`, printable ASCII non-whitespace `CLAUDE_CODE_OAUTH_TOKEN`, explicit pinned `model` ID (no aliases/`-latest`), bounded UTF-8 prompt (`<= 1 MiB`), and an executable binary whose lexical parent and resolved real path lie strictly outside `GITHUB_WORKSPACE` (rejecting relative `PATH` entries and workspace symlinks).
2. **Exact locked CLI flags (`shell=False`, no token or diff in `argv`):**
   - `-p`, `--safe-mode`, `--restricted`, `--tools ""`, `--strict-mcp-config`, `--mcp-config <empty_mcp.json>` (`{"mcpServers":{}}`)
   - `--setting-sources ""`, `--settings <locked_settings.json>` (`{"disableAllHooks":true,"enableAllProjectMcpServers":false}`)
   - `--disable-slash-commands`, `--no-session-persistence`, `--no-chrome`, `--prompt-suggestions false`
   - `--permission-mode dontAsk`, `--permission-prompts none`
   - `--input-format text`, `--output-format json`, `--json-schema <DEFAULT_VERDICT_JSON_SCHEMA>`, `--model <pinned_model>`, `--system-prompt <system_prompt>`
3. **Ephemeral filesystem sandbox (`0o700` dirs, `0o600` config files):** Runs with an empty temporary `cwd` (no `.git`, no `CLAUDE.md`; config JSON files reside in the parent temp dir outside `cwd`) and empty temporary `HOME`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_DATA_HOME`, `CLAUDE_CONFIG_DIR`, and `TMPDIR`, unconditionally deleted on exit.
4. **Scrubbed allowlist environment:** Passes only safe system `PATH` directories + resolved CLI parent, the temp directories above, `LANG=C.UTF-8`, `LC_ALL=C.UTF-8`, `NO_COLOR=1`, `CLAUDE_CODE_OAUTH_TOKEN` (environment only, never `argv`), `CLAUDE_CODE_SAFE_MODE=1`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `DISABLE_AUTOUPDATER=1`, `DISABLE_TELEMETRY=1`, `DISABLE_ERROR_REPORTING=1`, and validated non-workspace `SSL_CERT_FILE`/`SSL_CERT_DIR`. Strips `GITHUB_TOKEN`, `GH_TOKEN`, `ANTHROPIC_API_KEY`, `ANTHROPIC_BASE_URL`, `CLAUDE_CODE_SIMPLE`, `GITHUB_WORKSPACE`, cloud/OIDC credentials, and loader hooks (`NODE_OPTIONS`, `PYTHONPATH`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`).
5. **Bounded I/O, process-group kill & secret redaction:** Uses non-blocking `selectors` I/O capped at `1 MiB` stdout and `64 KiB` stderr, a `120s` monotonic deadline, and `start_new_session=True` + `os.killpg(..., SIGKILL)` on timeout or overflow. Raw child stdout/stderr are never echoed into error details, and tokens are scrubbed by `sanitize_error_detail`.
6. **Authoritative `claude_review_gate` verification:** Reuses the core engine's pre/post live PR `head_sha` + `base_sha` TOCTOU checks, immutable compare diff full-coverage parser, strict JSON duplicate-key/NaN rejection, exact `modelUsage` single-model match, and verbatim changed-line evidence validation.

### Pilot Configuration & Expected Reason Codes

| Variable | Default in Template | Live Pilot Setting | Notes |
| --- | --- | --- | --- |
| `CLAUDE_OAUTH_PILOT_ENABLED` | `"false"` | `"true"` | Explicit kill switch; defaults fail closed (`PROVIDER_DISABLED`) |
| `CLAUDE_GATE_MODE` | `"report-only"` | `"report-only"` | `"enforce"` hard-exits `1` at `preflight` and `report` (`PROVIDER_NOT_ENFORCEMENT_CAPABLE`) |
| `CLAUDE_GATE_PROVIDER` | `"none"` | `"claude-oauth-cli"` | Isolated to pilot registry; never added to `DEFAULT_REGISTRY` |
| `CLAUDE_GATE_MODEL` | `""` | Explicit pinned ID (e.g., `claude-sonnet-4-5-20250929`) | No implicit default or `-latest` aliases (`MODEL_REQUIRED`) |
| `CLAUDE_GATE_OPT_IN_MODE` / `CLAUDE_GATE_OPT_IN_LABEL` | `"label"` / `"claude-review-oauth-pilot"` | Same | Prevents unintended runs on unrelated PRs |
| `CLAUDE_GATE_ALLOW_DRAFT` / `CLAUDE_GATE_ALLOWED_ASSOCIATIONS` | `"false"` / `"OWNER"` | Same | Restricts pilot strictly to non-draft owner PRs |
| `CLAUDE_OAUTH_CLI_PATH` | `"/usr/local/bin/claude"` | Explicit non-workspace binary path | Must resolve strictly outside `GITHUB_WORKSPACE` (`review` job only) |
| `CLAUDE_CODE_OAUTH_TOKEN` | Commented out | `${{ secrets.CLAUDE_CODE_OAUTH_PILOT_TOKEN }}` | Exposed only to `review` step env; never passed on CLI `argv` |

Key machine-readable reason codes emitted by `claude-oauth-pilot-report`: `PROVIDER_DISABLED` (default off or pilot flag unset), `PROVIDER_NOT_ENFORCEMENT_CAPABLE` (clean review completed in `report-only`, or attempted `enforce`), `BLOCKING_FINDINGS` (verified defect finding on changed line), `MODEL_REQUIRED` / `MODEL_MISMATCH`, `PROVIDER_OUTPUT_TRUNCATED`, `INVALID_FINDING_EVIDENCE`, and `HEAD_SHA_MISMATCH_*` / `BASE_SHA_MISMATCH_*`.

---

## 5. Unverified Live Wire & Included-Usage Qualification Checks

The offline suite in [`tests/test_oauth_cli_pilot.py`](../tests/test_oauth_cli_pilot.py) forbids all network I/O and proves local isolation and fail-closed parsing only. The following five behaviors **cannot** be inferred offline and must be explicitly confirmed on the first live synthetic PR:

1. **Subscription included-usage eligibility & rate limits:** Confirm directly against your personal Claude subscription terms, usage/billing view, and rate limits whether headless OAuth CLI runs draw from included subscription usage (never assume from a `0` exit code).
2. **Empty `HOME` / `CLAUDE_CONFIG_DIR` onboarding behavior:** Verify whether the unmodified `claude` binary accepts `CLAUDE_CODE_OAUTH_TOKEN` cleanly with a completely empty `HOME` and `CLAUDE_CONFIG_DIR`, or whether a minimal ephemeral `hasCompletedOnboarding` state file is required.
3. **`--tools ""` + `--json-schema` compatibility & `num_turns`:** Verify on the live wire that combining `--tools ""` with `--json-schema` returns `structured_output` with `num_turns == 1` (and does not conflict with or invoke an internal structured-output tool that reports `num_turns == 2`).
4. **Exact `modelUsage` key format:** Verify whether `modelUsage` keys match the exact requested pinned model ID (for example, `claude-sonnet-4-5-20250929`) or return a variant identifier that triggers `MODEL_MISMATCH`.
5. **Invalid/revoked token fail-closed behavior:** Confirm an invalid or revoked `CLAUDE_CODE_OAUTH_TOKEN` fails closed cleanly with a non-zero exit or error envelope and never falls back to Keychain or ambient credentials.

---

## 6. Owner Credential & Single-Repo Synthetic-PR Setup Handoff

Execute these steps only when you are ready to run a single-repo, single-synthetic-PR personal advisory test:

1. **Mint the OAuth token locally:** Run `claude setup-token` in your own local interactive terminal/browser session. Never run interactive login inside GitHub Actions.
2. **Create a dedicated single-repo secret:** Add repository (or environment) secret `CLAUDE_CODE_OAUTH_PILOT_TOKEN` scoped strictly to **one** personal pilot repository. Never scope it organization-wide, and never reuse or overwrite `CLAUDE_CODE_OAUTH_TOKEN` or `ANTHROPIC_API_KEY`.
3. **Install the disabled-by-default template at an immutable pin:** Copy [`examples/pilot-oauth-cli-advisory.yml`](../examples/pilot-oauth-cli-advisory.yml) into `.github/workflows/pilot-oauth-cli-advisory.yml` in the pilot repository and replace `REPLACE_WITH_PINNED_40_CHAR_PILOT_COMMIT_SHA` in all three jobs with the exact 40-char commit SHA of the reviewed pilot commit. (If `alliecatowo/claude-review-gate` is private and the pilot runs in a different repository, supply a separate read-only checkout token scoped solely to `contents: read` on `alliecatowo/claude-review-gate`.)
4. **Provision the unmodified official `claude` binary outside `GITHUB_WORKSPACE`:** Add a pinned, checksum-verified installation of the unmodified official Claude Code CLI binary to `/usr/local/bin/claude` (matching `CLAUDE_OAUTH_CLI_PATH`) strictly outside `GITHUB_WORKSPACE`; never use unpinned `curl | bash` scripts or place the binary inside `GITHUB_WORKSPACE`.
5. **Enable explicitly for the single test:** In the pilot workflow copy, set `CLAUDE_OAUTH_PILOT_ENABLED: "true"`, `CLAUDE_GATE_PROVIDER: "claude-oauth-cli"`, and an explicit pinned `CLAUDE_GATE_MODEL` (for example, `claude-sonnet-4-5-20250929`), and uncomment `CLAUDE_CODE_OAUTH_TOKEN: ${{ secrets.CLAUDE_CODE_OAUTH_PILOT_TOKEN }}` in the `review` job only. Keep `CLAUDE_GATE_MODE: "report-only"`, `CLAUDE_GATE_OPT_IN_MODE: "label"`, `CLAUDE_GATE_OPT_IN_LABEL: "claude-review-oauth-pilot"`, `CLAUDE_GATE_ALLOW_DRAFT: "false"`, and `CLAUDE_GATE_ALLOWED_ASSOCIATIONS: "OWNER"`.
6. **Run on one disposable synthetic PR:** Open one same-repo synthetic PR from the repository owner account, apply label `claude-review-oauth-pilot`, and inspect job logs and step summaries for `claude-oauth-pilot-preflight`, `claude-oauth-pilot-review`, and `claude-oauth-pilot-report`. Verify zero PR comments, zero reviews/approvals, `gate_passed=false` (`PROVIDER_NOT_ENFORCEMENT_CAPABLE` on a clean diff, or `BLOCKING_FINDINGS` on a seeded defect), and all five live wire checks in Section 5.
7. **Close without merging & clean up:** Close the disposable synthetic PR without merging, remove the pilot workflow and `CLAUDE_CODE_OAUTH_PILOT_TOKEN` secret once evaluation concludes, and leave ordinary CI checks and branch/ruleset protections unchanged throughout.

---

## 7. Local Offline Verification (Zero Network, Zero Secrets)

Before adopting or editing the pilot template, verify the offline test suite, workflow linters, and secret scanner locally:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
jactionlint --strict-exit examples/pilot-oauth-cli-advisory.yml
jactionlint --profile correctness --strict-exit examples/pilot-oauth-cli-advisory.yml
zizmor --offline --pedantic examples/pilot-oauth-cli-advisory.yml
```


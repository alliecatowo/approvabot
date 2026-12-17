# Anthropic workload identity federation (WIF) pilot

**Offline, report-only candidate.** The CLI can select WIF explicitly. Existing hosted workflows
and consumer permissions are unchanged. See the [exchange reference](https://platform.claude.com/docs/en/manage-claude/wif-reference)
and [GitHub Actions guide](https://platform.claude.com/docs/en/manage-claude/wif-providers/github-actions).

## What this slice adds

| Path | Role |
| --- | --- |
| `src/claude_review_gate/provider.py` | Typed credential selection (`ApiKeyCredentialSource`, `CredentialSource` protocol, `select_credential_source`), optional keyword `credential_source` on `AnthropicProvider` / `create_provider`. |
| `src/claude_review_gate/anthropic_wif.py` | `WifConfig`, `WifTokenExchanger` (bounded, injectable), `WifExchangeProof`, `WifCredentialSource`. |
| `tests/test_wif_cli.py` and `tests/test_anthropic_wif.py` | Offline tests with fabricated values and injected stubs only. |

The existing `AnthropicProvider(api_key=...)` request is unchanged (same exact header set).
`create_provider(name, api_key=...)`, the registry and one-argument factories are unchanged.
Subscription OAuth is not implemented in this repository; the new protocol is a seam for
it and nothing here touches it.

## Behavior

1. **Exchange (separate from inference).** `WifTokenExchanger.exchange()` sends one POST to the
   fixed constant `https://api.anthropic.com/v1/oauth/token` with the injected identity token and
   the configured identifiers. No retries. It never calls `/v1/messages`.
2. **Proof.** `WifExchangeProof.as_dict()` is secret-free: `ok`, `reason_code`, `http_status`,
   `token_type`, `expires_in_seconds`, `bearer_issued`, a 12-hex `config_fingerprint`,
   `inference_performed: false`, `credential_fallback_used: false`. It holds no token or identifier.
3. **Inference.** `WifCredentialSource.resolve_bearer()` returns the cached bearer until
   `expires_in - 60s`, then re-exchanges. `AnthropicProvider` sends
   `Authorization: Bearer <token>` (no `x-api-key`) through the unchanged response parsing
   (`max_tokens` truncation, model confirmation, content-block checks).
4. **Explicit selection, no fallback.** Missing identity token, denied/invalid/oversize/truncated
   exchange, redirect, timeout or transport error all return `ok=False`
   (`PROVIDER_NOT_CONFIGURED` / `PROVIDER_ERROR`, detail ends "no credential fallback") and make no
   inference call. Supplying an API key together with a WIF source raises `ValueError`.
5. **Bounds.** Exchange response ≤ 16 KiB, declared `Content-Length` must match, no redirects (all
   3xx rejected, including cross-origin), only HTTP 200 accepted, `token_type` must be `Bearer`,
   `expires_in` an integer in 1..86400, bearer ≤ 4096 visible-ASCII chars, identity token must be
   JWT-shaped and ≤ 8192 chars, timeout ≤ 60s and capped by the request timeout.
6. **No leakage.** Error text is fixed strings (exception text is never propagated). `repr` of
   config, exchanger, source and result hides identifiers and tokens. The module has no
   `logging`, `print`, `os`, `subprocess` or `socket`; a test scans for this.

## Known limits and caveats

* `sanitize.sanitize_error_detail` does not mask bare JWTs, short bearers or `Authorization:`
  values unless passed in `secrets=`. This slice avoids the problem by using fixed strings and
  passing the bearer explicitly; improving `sanitize.py` is outside this lease.
* The default opener uses `urllib.request.build_opener`, which honors process proxy settings, like
  the existing provider opener.
* The GitHub OIDC identity-token fetch (`ACTIONS_ID_TOKEN_REQUEST_*`) is deliberately **not**
  implemented. It is a network call and belongs in a trusted job, injected as a callable.
* **Engine pin.** Changing `src/claude_review_gate` invalidates the engine digest checked by
  `tests/test_workflow_security.py`. The coordinator must refresh the pin after publication; this
  slice does not touch workflows.

## Review CLI and runner

The existing `review` command defaults to `CLAUDE_GATE_ANTHROPIC_AUTH=api_key`. WIF requires
`CLAUDE_GATE_PROVIDER=anthropic`, `CLAUDE_GATE_MODE=report-only`, the existing explicit model,
and `CLAUDE_GATE_ANTHROPIC_AUTH=wif`. Only a trusted parent job may supply the following values.

| Variable | Requirement |
| --- | --- |
| `ANTHROPIC_FEDERATION_RULE_ID` | Required tagged `fdrl_` ID |
| `ANTHROPIC_ORGANIZATION_ID` | Required UUID |
| `ANTHROPIC_IDENTITY_TOKEN` | Required short-lived, signed OIDC JWT, at most 8192 ASCII characters |
| `ANTHROPIC_SERVICE_ACCOUNT_ID` | Optional tagged `svac_` ID matching the rule |
| `ANTHROPIC_WORKSPACE_ID` | Supply the tagged `wrkspc_` ID for multi-workspace and all-workspace rules. Omit only for a single workspace. |

The identity supplier reads the injected JWT only after eligibility, live head and base checks,
and bounded diff coverage. The issuer and the exchange service validate the identity. The CLI
checks the JWT shape and length locally. It rejects any competing API key, auth token, profile
or token file in WIF mode, including empty variables. It never mints a GitHub JWT or accesses a
profile. Keep the JWT out of command arguments, summaries, outputs, files and artifacts.

The runner accepts `anthropic_auth="wif"` and a `wif_source` from `WifCredentialSource`.
It rejects an API key, provider override or registry alongside WIF. A failed provider verdict
remains a failed review even though report-only mode permits the job to finish.
For the exchange-only smoke use `WifTokenExchanger.exchange().proof.as_dict()` separately.
The review command invokes Messages after a successful exchange.

## Trust requirements for the live pilot

* The user reports the Anthropic rule covers repositories under their owner account. **Owner-wide
  trust is not sufficient and is not claimed.** Before any live exchange, an independent reviewer
  must verify in Anthropic Console that the rule is narrowed to the exact repository, the
  protected ref (for example `refs/heads/main`), and the intended workflow
  (`job_workflow_ref`) or a gated GitHub environment.
* Existing repository tests forbid `write` permissions and `pull_request_target`, require
  top-level `permissions: {}`, SHA-pinned actions and `persist-credentials: false`. A pilot job
  needs an explicitly approved, separately scoped `id-token: write` exception; preflight and gate
  jobs and the comment job must never receive it or any secret.
* The pilot stays report-only.

## Gates

Offline (no network, no secrets):

* **O1** `PYTHONPATH=src python3 -m unittest tests.test_anthropic_wif tests.test_wif_cli` passes.
* **O2** Existing focused suites pass: `test_provider_transport`, `test_anthropic_protocol_compat`,
  `test_runner`, `test_workflow_security` (engine digest expected to need a pin refresh), then
  `PYTHONPATH=src python3 -m unittest discover -s tests -t .` bounded by a timeout.
* **O3** Independent review of this diff by someone other than the author.
* **O4** Reconcile exchange field names, content type and inference headers against the Anthropic
  reference, including conditional workspace scope.
* **O5** Coordinator publishes and refreshes the engine pin/digest.

Hosted (each needs separate approval):

* **H1** Independent verification of the narrowed federation rule (see above). No exchange before this.
* **H2** Trusted-job design review: dedicated report-only job, `id-token: write` only there, fork
  and ineligible PRs excluded before mint, exact ref/workflow/environment match.
* **H3** **Exchange-only acceptance:** one exchange from the trusted job, with the proof JSON
  attached. Success means `ok: true` and `inference_performed: false`. No `/v1/messages` call.
* **H4** **Single billable inference (separate from H3):** only after confirmed included usage on
  the plan, a stated spend ceiling and no overage billing, plus explicit user approval. One call,
  report-only, then stop and review.

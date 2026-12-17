# Portfolio-Wide Report-Only Rollout Dossier (`alliecatowo/claude-review-gate`)

## 1. Anchor Metadata & Explicit Boundaries

- **Snapshot date:** `2026-12-17`
- **Local candidate commit:** `4f6bd7a560f698116ed9cc2b36ae2d0a311b19e2` (docs-only rollout branch off `local/reviewer-anthropic-compat`)
- **Verified engine SHA-256 digest:** `7919e1eaf14550b882fb024497e48ba2b9aa722238e56d755a27e4b715d7eac8`
- **Untouched upstream gate anchor:** Open private PR `#4` (`0097b17ab054a8aca8da4b2c656de6045e1d70f0` on `main` `b8f2e235bd`, pinned workflow commits `98feb5ba` / `419cb0a2`), held PRs `#2` (`fd6c0668ba`) and `#3` (`8f49cd90b9`), and the external distribution hold remain completely untouched.
- **Downstream unpinned local candidates (awaiting `#4` non-squash merge + later authorized 3-commit immutable repin: engine -> reusable workflow -> smoke/caller):**
  - `26e32d68` — defensive Anthropic transport guard
  - `3f6c91ad` — sibling official-source provider/auth compatibility matrix
  - `4f6bd7a5` — low-cost Claude model sampling/thinking response compatibility

> **Explicit Boundaries & Offline-Fixture Disclaimer:**
> - This dossier documents live read-only repository metadata (`2026-12-17`) and deterministic offline fixture checks only. Zero repository mutations, ruleset edits, deployments, OAuth/entitlement changes, hosted paid provider runs, PR approvals/submissions, force actions, or distribution changes were executed.
> - Offline synthetic fixture verification proves local packaging and fail-closed gating behavior **only**; it does **not** prove paid model quality, billing, cross-repository reusable workflow resolution, or live provider API compatibility.
> - Automated diff-only review never approves or merges pull requests and never substitutes for independent human review or native CI, GPU, macOS/AppKit, browser/Playwright, SVG-oracle, database, billing, or deployment checks. See [../README.md](../README.md).

---

## 2. Systemic Portfolio Gates & Normalized Least-Privilege Pilot Contract

### Systemic Blocker 1 — Cross-Repo Private Action Callability (`actions/permissions/access: {"access_level": "none"}`)

- `alliecatowo/claude-review-gate` is currently `private`, owner `alliecatowo` (`User`), `license: None`, `access_level: none`.
- **Callable today:** **YES** for `alliecatowo/claude-review-gate` itself only (verified via automatic `Consumer smoke`). **NO** for all 9 other active repositories and staged `alliecatowo/morbstack`.
- **7 active public repositories** (`lumen`, `glassy`, `puml`, `k9k`, `ticket-master`, `jupyterlite-web-mcp`, `patches`) plus staged public `morbstack` **cannot** call a private reusable workflow at all (even `access_level: user` shares only with private user-owned repositories); they require an explicit owner license, provenance, and clean-history public distribution decision.
- **2 active private repositories** (`astra-starter`, `tessryl`) are blocked today by `access_level: none`. Calling the reusable workflow requires either an explicit owner decision for `access_level: user` (note: user-level sharing exposes the workflow to **all** private repositories owned by `alliecatowo`) plus private-diff handling policy clearance, or public distribution.

### Systemic Blocker 2 — Required Human Approval Ruleset Posture

- **1 of 10 active repositories** (`alliecatowo/jupyterlite-web-mcp`) sets `required_approving_review_count: 1` (ruleset `24272617`, with a bots-bypass rule, `0` approvals across 20 open PRs, and bypassed by stacked non-`main` PRs `#105`/`#106`).
- **2 repositories** (`puml`, `patches`) have active `pull_request` rules explicitly set to `required_approving_review_count: 0`.
- **4 active public repositories** (`lumen`, `glassy`, `k9k`, `ticket-master`) plus staged `morbstack` have `protect-default-branch` + `require-ci` (`strict_required_status_checks_policy: false`) with **no** `pull_request` approval rule while `allow_auto_merge: true`.
- **3 private repositories** (`astra-starter`, `tessryl`, `claude-review-gate`) have **zero rulesets** and unprotected `main`.
- Reference ruleset template for later human adoption (not applied): [../examples/ruleset-auto-merge-reference.json](../examples/ruleset-auto-merge-reference.json).

### Normalized Least-Privilege Report-Only Pilot Trigger Contract (Uniform Across Repos)

Apply [../examples/caller-report-only.yml](../examples/caller-report-only.yml) uniformly once access/distribution is cleared:

- **Trigger & concurrency:** `on: pull_request: types: [opened, synchronize, reopened, labeled, ready_for_review]` with per-PR `concurrency` (`cancel-in-progress: true`). Never use `pull_request_target` or `workflow_dispatch` (fail-closed rejected as `UNTRUSTED_EVENT`).
- **Permissions & secrets:** top-level `permissions: {}`; caller job `permissions: { contents: read, pull-requests: read }` only; **zero** `pull-requests: write`, **zero** `secrets:` block, never `secrets: inherit`.
- **Inputs & immutable pin:** `mode: "report-only"`, `opt_in_mode: "label"`, `opt_in_label: "claude-review"`, `provider: "none"`, `model: ""`, `allow_draft: false`, `allowed_associations: "OWNER,MEMBER,COLLABORATOR"`, `max_diff_bytes: 120000`, `max_files: 40`; pin `uses:` to an authorized 40-char commit SHA of `alliecatowo/claude-review-gate/.github/workflows/claude-review-gate.yml@<PINNED_SHA>`.
- **Required-check separation:** exclude the advisory report check (`claude-review-advisory / report`) from required branch status checks (`report-only` natively exits `0` while keeping `gate_passed=false`).
- **Diff-only pilot scope:** visual/binary or oversized PRs (e.g., `glassy` binary assets, `puml` PNG evidence or 328+ SVG fixtures, `k9k` 86-file `#22`) intentionally fail closed with `DIFF_TRUNCATED` / limit errors above byte/file caps; begin pilots on small code-only PRs (e.g., `glassy #75`, `puml #1675`) and never substitute diff-only review for native GPU/macOS/Playwright/SVG-oracle/Fly/Stripe/Postgres gates.

---

## 3. Per-Repo Rollout Matrix (Exact Priority Order 1–10)

All 10 active repositories are owned by `alliecatowo` (`User`).

| Pri | Repository (`alliecatowo/*`) | Visibility / License | `main` SHA | Auto-Merge | Required CI Checks | Human Approvals | Callable Today | Realistic Post-Clearance Pilot Target |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `lumen` | `public` / `MIT` | `a55fefb349` | `true` | `Formatting`, `Clippy`, `Check (ubuntu-latest)`, `Test (ubuntu-latest)` | `0` (no PR rule) | **NO** (public) | Non-draft `#224`/`#225` or clean synthetic same-repo PR |
| 2 | `glassy` | `public` / `MIT` | `2e55f11135` | `true` | `build / lint / test (ubuntu-latest)`, `build / lint / test (macos-latest)` | `0` (no PR rule) | **NO** (public) | Small code-only PR (e.g., non-draft `#75`) |
| 3 | `puml` | `public` / `MIT` | `61bbaaa72d` | `true` | `fmt-clippy-test-coverage-quick` only (`differential-svg-oracle` missing) | `0` (`count: 0`) | **NO** (public) | Small Rust code-only PR (`#1675`-style) |
| 4 | `k9k` | `public` / `NOASSERTION` | `bdb6ccce30` | `true` | `Go safety and protocol`, `Native macOS app` | `0` (no PR rule) | **NO** (public) | Small code-only PR (not 86-file `#22`) |
| 5 | `ticket-master` | `public` / `Apache-2.0` | `929bc99a4d` | `true` | `ts`, `web`, `vscode`, `swift`, `test (ubuntu-latest)` | `0` (no PR rule) | **NO** (public) | Scoped non-draft PR after separate reviewer closes `#80`/`#83` |
| 6 | `jupyterlite-web-mcp` | `public` / `MIT` | `7bc6273259` | `true` | `build`, `test`, `analyze` | `1` (ruleset `24272617`*) | **NO** (public) | Single `main`-targeted code PR |
| 7 | `astra-starter` | `private` / `None` | `f3523ae12f` | `false` | None configured on branch | `0` (0 rulesets) | **NO** (`access: none`) | Synthetic same-repo PR after enabling `main` rulesets |
| 8 | `patches` | `public` / `MIT` | `b044eb262d` | `true` | `ci-ok` (non-strict) | `0` (`count: 0`) | **NO** (public) | Small code-only PR |
| 9 | `tessryl` | `private` / `Apache-2.0` | `b917f68a21` | `false` | None configured on branch | `0` (0 rulesets) | **NO** (`access: none`) | Small same-repo PR after CI green + `main` rulesets |
| 10 | `claude-review-gate` | `private` / `None` | `b8f2e235bd` | `false` | None configured on branch | `0` (0 rulesets) | **YES** (self only) | Active via `.github/workflows/consumer-smoke.yml` |

*\*`jupyterlite-web-mcp` ruleset `24272617` carries a bots-bypass rule, shows `0` live approvals across 20 open PRs, and is bypassed on stacked non-`main` PRs `#105`/`#106`.*

### Per-Repo Gate, Evidence & Native/Visual Limit Notes

1. **`alliecatowo/lumen`** (`public`, `MIT`)
   - **Active candidates (all 18/18 CI green, 0 reviews):** `#225` (`dbb43efeab`, draft, conformance syntax docs — defensive exact-pair audit: conditionally clear after human review/draft exit); `#224` (`cf3faa8a40`, draft, offline examples + bounded VM/JIT parity — defensive exact-pair audit: conditionally clear after human review/draft exit); `#222` (`ec5f233f9e`, draft, playground WCAG/retry — defensive exact-pair audit: **HOLD**, 11 commits behind `main`, PR CI runs zero VitePress/Playwright checks yet merge publishes live Pages/Workers, plus inline-retry focus-drop & sibling-block `wasmFailed` edge cases). Uncommitted local trust repair `fix/verify-certificate-fields` has no PR/CI (strict/CLI release held). Backlog: 10 Dependabot + 2 legacy self-host drafts (`#15`, `#16`).
   - **Pilot & gates:** Cannot call private action today (public repo). Post-public distribution, pilot via [../examples/caller-report-only.yml](../examples/caller-report-only.yml) on non-draft `#224`/`#225` or a clean synthetic same-repo test PR.

2. **`alliecatowo/glassy`** (`public`, `MIT`)
   - **Active candidates (all 2/2 CI green, 0 reviews, zero exact-pair independent review receipts):** `#75` (`cd6ca03894`, draft, installer/demo reliability — cleanest code-only candidate), `#74` (`aa74c47130`, draft, command-block caret/rail layout), `#73` (`953670ded2`, draft, macOS Option-as-Alt/composed input/AppKit menu/IME); plus do-not-merge `#69` (`18e759031b`) and 4 Dependabot PRs.
   - **Missing gates, native limits & pilot:** Needs independent reviews (`#75`/`#74`/`#73`) and human approval ruleset. Diff-only review cannot verify Metal/Vulkan GPU shaders, CoreText emoji, AppKit/IME, real PTY `SIGWINCH` timing, signed DMG/notarization, or binary PNG/ICNS/terminfo assets (which fail closed as `DIFF_TRUNCATED`). Post-public distribution, pilot on code-only PR (e.g., `#75` once non-draft); expect advisory `DIFF_TRUNCATED` on binary/asset PRs.

3. **`alliecatowo/puml`** (`public`, `MIT`)
   - **Active candidates (0 reviews):** `#1676` (`d79a76e860`, draft, 9/9 green, **no independent review**), `#1675` (`1831a5fd29`, draft, 8/9 green + intentional red `differential-svg-oracle`, **no independent review**, cleanest code-only pilot candidate), `#1673` (`24da629419`, draft, HOLD for current-base browser pass on `61bbaaa72d`), `#1665` (`2e4db7ff84`, draft, HOLD on 330-unit collinear actor routes + stale pre-`#1670` base), `#1660` (`3807f29a01`, HOLD on `class/14` tab occlusion + stale pre-`#1670` base); plus superseded `#1666`, older `#1572`/`#1571`, and 8 failing Dependabot PRs.
   - **Missing gates, visual limits & pilot:** Live ruleset `24403125` omits `differential-svg-oracle` and sets `required_approving_review_count: 0`; needs ruleset repair (`approvals >= 1` + `differential-svg-oracle`), independent reviews (`#1675`/`#1676`), and visual fixes/rebases (`#1660`/`#1665`/`#1673`). Mandatory binary PNG evidence (`docs/pr-evidence/<N>/*.png`) and 328+ SVG fixture regenerations routinely trigger expected `DIFF_TRUNCATED`; SVG paint-order occlusion, collinear actor routes, Chromium/WebKit QA, and PlantUML `1.2026.3` JAR oracle cannot be replaced by diff-only review. Post-public distribution, pilot on `#1675`-style small Rust change and document expected `DIFF_TRUNCATED` on PNG/SVG-heavy PRs.

4. **`alliecatowo/k9k`** (`public`, `NOASSERTION` [MIT + Apple sample-code notice])
   - **Active candidate & audit:** `#22` (`49a3f8deb7`, draft, 16 commits / 86 files, 2/2 CI green, 0 reviews) + 1 Dependabot (`#21`). Defensive exact-pair audit on `#22`: **HOLD** — prior independent preview only covered older head `28bc8e34` (5 commits / 50 files landed afterward); PR CI runs zero `zola build` check on 10 rewritten `Docs/site/**` files despite merge publishing Pages; idle-window native macOS GUI checklist remains open; ad-hoc signing only (no Developer ID/notarization).
   - **Pilot & gates:** Cannot call private action today (public repo). Post-public distribution, pilot on a small code-only PR (not 86-file `#22`, which exceeds `max_files: 40` -> expected `DIFF_TRUNCATED` / file-limit rejection).

5. **`alliecatowo/ticket-master`** (`public`, `Apache-2.0`)
   - **Active candidates (CI/receipt observation ONLY — separate independent reviewer owns code review for `#80` and `#83`; zero duplicate code review performed here):** `#80` (`281b125eb1` -> `main`, draft, 7/7 CI green, 0 GitHub reviews) and `#83` (`a17f3328ba` -> `main`, draft, 7/7 CI green, 0 GitHub reviews). Prior separate-reviewer receipts attested earlier heads, so live heads `281b125eb1` and `a17f3328ba` await that separate independent reviewer's exact-head sign-off. Plus `#46` (`983c224b41`, `web` failing) and 9 Dependabot PRs.
   - **Pilot & gates:** Needs exact-head attestation from the separate independent reviewer, human approval ruleset (`approvals >= 1`), and public distribution of `claude-review-gate`. Post-public distribution, pilot on a scoped code-only non-draft PR after the separate reviewer closes `#80`/`#83`.

6. **`alliecatowo/jupyterlite-web-mcp`** (`public`, `MIT`)
   - **Active candidates (0 live GitHub approvals across 20 open PRs):** `#107` (`1cb10cd13e` -> `main`, 6 green + 1 skipped, **no review receipt**), `#106` (`07ecb30a99` -> stacked on `#105`, live head **no review receipt**), `#105` (`fc8faaee3e` -> stacked on `#102`, bypasses `main` ruleset/`analyze`/`CodeQL`), `#104` (`ab0a352f5d` -> `main`, JupyterLite 0.9.0, reviewed — awaits human approval), `#103` (`0507467cf4` -> `main`, Vite 6.4.6), `#102` (`3ebeccfb1b` -> `main`, sole hosted Vercel preview on 0.8.5) + 14 Dependabot PRs.
   - **Pilot & gates:** Needs human approvals on all PRs, `main`-base checks on `#105`/`#106`, combined hosted Vercel preview on 0.9.0, exact-head review of `#107` & `#106`, and triage of 22 default-branch dependency alerts. Post-public distribution, pilot on a single `main`-targeted code PR.

7. **`alliecatowo/astra-starter`** (`private`, `None`)
   - **Active state:** `0` open PRs; live `main` (`f3523ae12f`) is ahead of last reviewed commit `1918ce3` and has **no independent review or post-merge `smoke` receipt**.
   - **Missing gates & pilot:** Needs `main` rulesets + `approvals >= 1`, independent review of `main` `f3523ae12f`, hosted D1 migrations (`0004`–`0005`), authorized Stripe Checkout & `/api/stripe` webhook 2xx verification, open issue `#2`, and private-diff policy + owner sharing clearance (`access_level: user`, which exposes all private `alliecatowo` repos, or public distribution). Post-access clearance, pilot on a synthetic same-repo test PR after enabling `main` rulesets.

8. **`alliecatowo/patches`** (`public`, `MIT`)
   - **Active candidates (20 open PRs, 0 GitHub approvals):** `#692` (`0246f9a05f`), `#694` (`a61d02ad71`), `#695` (`19b7598b06`), `#696` (`ed414a81c3`), `#697` (`15ba48c3db`), `#699` (`749bada7be`), and `#700` (`849c904132`) all `ci-ok: success` with matching scoped review receipts (held on Fly dual-path deploy check); `#698` (`2d73247047`, stacked on `#695`, prior HOLD on earlier head — **live head unreviewed**); `#701` (`0cbf768c22`, draft, `ci-ok: success`, **no review receipt**); plus 8 older `#665`–`#674` PRs and 3 Dependabot (`#691`/`#690` failing, `#670` passing).
   - **Missing gates & pilot:** Needs Fly.io GitHub App dual-path deploy check (preventing un-gated push deploy), `approvals >= 1`, strict up-to-date status checks, hosted Playwright E2E gate, and exact-head reviews for `#698` & `#701`. Post-public distribution, pilot on a small code-only PR.

9. **`alliecatowo/tessryl`** (`private`, `Apache-2.0`)
   - **Active candidates (11 open PRs, 0 reviews):** `#49` (`61cf165bb8` -> `main`, hosted Linux `rust` FAILING ENOSPC exit 101; prior HOLD on earlier head — **live head unreviewed**), `#53` (`06af8f3e7f`, draft stacked on `#49`, all 4 split Rust jobs FAILING, **no review receipt**), plus 9 Dependabot PRs.
   - **Missing gates & pilot:** Needs Linux runner disk/Rust + live Postgres + RustFS S3 CI pass, G0–G8 milestone/security gates, `main` rulesets + `approvals >= 1`, exact-head reviews once CI turns green, and owner `access_level: user` + private-diff clearance (or public distribution). Post-CI green + access clearance, pilot on a small same-repo test PR after enabling `main` rulesets.

10. **`alliecatowo/claude-review-gate`** (`private`, `None`)
    - **Active candidates:** `#4` (`0097b17ab0` -> `main`, `policy-tests` + automatic `Consumer smoke` green, awaiting human **non-squash** merge to preserve immutable pin commits `98feb5ba` and `419cb0a2`); held `#2` (`fd6c0668ba`) and held `#3` (`8f49cd90b9`) remain untouched. Downstream local unpinned commits (`26e32d68`, `3f6c91ad`, `4f6bd7a5`) await `#4` merge + authorized 3-commit immutable repin (engine -> reusable workflow -> smoke/caller).
    - **Missing gates & pilot:** Callable today (**YES — same-repo self only**), already exercised via [../.github/workflows/consumer-smoke.yml](../.github/workflows/consumer-smoke.yml) (`provider: none`, `report-only`, zero secrets). Needs `#4` human non-squash merge + `main` ruleset (`approvals >= 1`, `policy-tests`, `Consumer smoke`), authorized 3-commit immutable repin (engine -> reusable workflow -> smoke/caller) covering `26e32d68`, `3f6c91ad`, and `4f6bd7a5`, owner license/provenance/distribution decision, and later authorized private workspace-scoped live provider trial + approved quality/cost benchmark.

---

## 4. Exact Missing Human & Distribution Decisions (Unskippable Gates)

| Gate / Decision | Authority | Unblocks | Cannot Be Bypassed By |
| --- | --- | --- | --- |
| Non-squash merge of `claude-review-gate` `#4` (`0097b17ab0`) + `main` ruleset (`approvals >= 1`, `policy-tests`, `Consumer smoke`); keep `#2`/`#3` held | Repo owner | Immutable pin ancestry (`98feb5ba` / `419cb0a2`) & downstream 3-commit immutable repin (engine -> reusable workflow -> smoke/caller) covering `26e32d68`, `3f6c91ad`, and `4f6bd7a5` | Squash merge or history rewrite (invalidates reachable pins) |
| Owner license, provenance & clean-history public distribution decision | Repo owner | Calling reusable workflow from 7 active public repos + staged `morbstack` | `access_level: user` (private repos only) or in-repo smoke runs |
| Owner private sharing (`access_level: user`, exposing all private `alliecatowo` repos) + private-diff handling policy clearance | Repo owner | Pre-public pilots in private `astra-starter` & `tessryl` | Same-repo `Consumer smoke` |
| Enable default-branch human approval rulesets (`approvals >= 1`, strict CI, dismiss stale reviews) on 9 repos; add `differential-svg-oracle` to `puml` ruleset `24403125`; close `jupyterlite-web-mcp` bots-bypass & stacked-PR gaps | Repo owner | Safe auto-merge & independent human review enforcement | Advisory `report-only` checks |
| Repo-specific runtime/visual/deploy gates (`lumen` `#222` rebase/VitePress/Playwright + `fix/verify-certificate-fields` PR; `glassy` GPU/AppKit/IME; `puml` visual fixes/rebases; `k9k` `zola build`/macOS GUI; `jupyterlite-web-mcp` 0.9.0 Vercel preview + 22 alerts; `astra-starter` D1 `0004`–`0005` + Stripe 2xx + `#2`; `patches` Fly dual-path + Playwright; `tessryl` Linux ENOSPC + Postgres/RustFS + G0–G8) | Repo owner / maintainers | Safe merges & release readiness per repository | Diff-only automated review |
| Authorized private workspace-scoped live provider trial + approved quality/cost benchmark | Repo owner | Any future transition from `provider: none` / `report-only` to `provider: anthropic` or `mode: enforce` | Offline synthetic fixture passes |

---

## 5. Reproducible Local Offline Report-Only Packaging Verification

Verified on commit `4f6bd7a560f698116ed9cc2b36ae2d0a311b19e2` (engine SHA-256 digest `7919e1eaf14550b882fb024497e48ba2b9aa722238e56d755a27e4b715d7eac8`) against [../tests/fixtures/pr_same_repo_opted_in.json](../tests/fixtures/pr_same_repo_opted_in.json) (`acme/widget#42`, zero live network calls, zero secrets):

| Case | Mode / Provider | Preflight | Synthetic GETs | Gate Verdict & Exit | `gate_passed` | Comment Payload & Publisher |
| --- | --- | --- | --- | --- | --- | --- |
| `opt_in_missing` | `report-only` / `none` | `False (OPT_IN_MISSING)` | `0` | `FAIL/OPT_IN_MISSING`, exit `0` | `false` | Empty payload, `COMMENT_DISABLED` |
| `draft_excluded` | `report-only` / `none` | `False (DRAFT_PR)` | `0` | `FAIL/DRAFT_PR`, exit `0` | `false` | Empty payload, `COMMENT_DISABLED` |
| `provider_disabled` | `report-only` / `none` | `True (ELIGIBLE)` | `1` | `FAIL/PROVIDER_DISABLED`, exit `0` | `false` | 704 B base64 (leading marker + `"never approves or merges pull requests"`), `COMMENT_DISABLED` |
| `stale_head_pre` | `report-only` / `none` | `True (ELIGIBLE)` | `1` | `FAIL/HEAD_SHA_MISMATCH_PRE`, exit `0` | `false` | 812 B base64 payload, `COMMENT_DISABLED` |
| `stale_base_pre` | `report-only` / `none` | `True (ELIGIBLE)` | `1` | `FAIL/BASE_SHA_MISMATCH_PRE`, exit `0` | `false` | 812 B base64 payload, `COMMENT_DISABLED` |
| `enforce_disabled_contrast` | `enforce` / `none` | `True (ELIGIBLE)` | `1` | `FAIL/PROVIDER_DISABLED`, exit `1` | `false` | 700 B base64 payload, `COMMENT_DISABLED` |

### Self-Contained Local Offline Reproduction Commands (Zero Network, Zero Secrets)

```bash
# 1. Verify engine SHA-256 digest (expected: 7919e1eaf14550b882fb024497e48ba2b9aa722238e56d755a27e4b715d7eac8)
PYTHONPATH=src python3 -B -m claude_review_gate.cli engine-digest

# 2. Run the offline test suite (on unpinned local candidate 4f6bd7a5: 121/122 pass; the single expected
#    fail-closed failure is tests/test_workflow_security.py::TestWorkflowSecurityAudit::
#    test_reusable_workflows_pin_verified_immutable_engine_sha_and_digest [1410c267... pinned 98feb5ba vs
#    7919e1ea...] until the authorized post-#4 workflow repin)
PYTHONPATH=src python3 -B -m unittest discover -s tests -v

# 3. Run offline CLI preflight on tests/fixtures/pr_same_repo_opted_in.json (eligible vs OPT_IN_MISSING)
for LABEL in claude-review missing-opt-in-label; do
  CLAUDE_GATE_MODE=report-only CLAUDE_GATE_OPT_IN_MODE=label CLAUDE_GATE_OPT_IN_LABEL="$LABEL" \
  CLAUDE_GATE_PROVIDER=none CLAUDE_GATE_MODEL="" CLAUDE_GATE_ALLOW_DRAFT=false \
  GITHUB_EVENT_NAME=pull_request GITHUB_REPOSITORY=acme/widget \
  GITHUB_EVENT_PATH=tests/fixtures/pr_same_repo_opted_in.json \
  PYTHONPATH=src python3 -B -m claude_review_gate.cli preflight
done

# 4. Run offline CLI gate for provider_disabled matching actual run_review output for provider: none
#    (Reviewed Head/Base SHA: n/a; report-only exits 0, enforce exits 1, both gate_passed=false)
for MODE in report-only enforce; do
  CLAUDE_GATE_MODE="$MODE" CLAUDE_GATE_PROVIDER=none CLAUDE_GATE_MODEL="" \
  PREFLIGHT_RESULT=success PREFLIGHT_ELIGIBLE=true PREFLIGHT_REASON_CODE=ELIGIBLE \
  PR_REPOSITORY=acme/widget PR_NUMBER=42 \
  EXPECTED_HEAD_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
  EXPECTED_BASE_SHA=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb \
  REVIEW_RESULT=success REVIEW_VERDICT=FAIL REVIEW_REASON_CODE=PROVIDER_DISABLED \
  REVIEWED_HEAD_SHA="" REVIEWED_BASE_SHA="" EXACT_HEAD_VERIFIED=false \
  BLOCKING_COUNT=0 REVIEW_PROVIDER=none REVIEW_MODEL="" \
  PYTHONPATH=src python3 -B -m claude_review_gate.cli gate; echo "mode=$MODE exit=$?"
done
```

*Disclaimer: These offline fixture checks confirm deterministic local packaging and fail-closed gating behavior only; they do not prove paid model quality, billing, cross-repo reusable workflow resolution, or live provider API compatibility.*

---

## 6. Staged Read-Only Intake Order: `alliecatowo/morbstack`

- **Status:** **STAGED READ-ONLY INTAKE ONLY** — **NOT** an active implementation project while current portfolio lanes remain open.
- **Live read-only baseline (`2026-12-17`):** `public`, `Apache-2.0`, `main` `8cb3270b90`, `allow_auto_merge: true`, required CI `lint`, `build-and-test`, `extension` (`strict_required_status_checks_policy: false`), `approvals: 0` (no PR rule). Open PRs: `#34` (`58f1383f21`, Dependabot `@types/node`, 2 failing checks), `#31` (`2e4ac5781c`, green), `#27` (`b06a802e77`, green), `#1` (`0cc307b2a6`, stale draft, 3 failing checks). Callable today: **NO** (public repo).
- **4-Step Staged Read-Only Intake Order:**
  1. Wait until at least one active portfolio lane actually clears.
  2. Run read-only CI, ruleset, and PR-hygiene intake (triage `#34` failure, `#1` stale draft, and missing human-approval ruleset).
  3. Wait for authorized public `claude-review-gate` distribution and a verified immutable 40-char workflow SHA pin.
  4. Validate one least-privilege `report-only` (`provider: none`) opt-in dry-run on a clean same-repo test PR without weakening human approval or required CI gates.

---

## 7. Next Independent Review Batches (Exact Unreviewed Heads Queue)

### Batch A — Immediate Independent Review Queue (Exact Live Heads Lacking Receipts)

- **`alliecatowo/glassy`:** `#75` (`cd6ca03894`), `#74` (`aa74c47130`), `#73` (`953670ded2`) — 2/2 CI green, zero exact-pair independent review receipts.
- **`alliecatowo/puml`:** `#1676` (`d79a76e860`, 9/9 green), `#1675` (`1831a5fd29`, 8/9 green + intentional red `differential-svg-oracle`) — no independent review (`#1673` `24da629419`, `#1665` `2e4db7ff84`, `#1660` `3807f29a01` remain held for visual fixes/rebases onto `61bbaaa72d`).
- **`alliecatowo/jupyterlite-web-mcp`:** `#107` (`1cb10cd13e`), `#106` (`07ecb30a99`) — live heads unreviewed (also require `main`-base checks on `#105`/`#106`, combined 0.9.0 Vercel preview, and human approvals across `#102`–`#107`).
- **`alliecatowo/patches`:** `#698` (`2d73247047`, live head unreviewed after prior HOLD), `#701` (`0cbf768c22`, draft, no review receipt); `#692`/`#694`/`#695`/`#696`/`#697`/`#699`/`#700` hold scoped receipts and wait on the Fly.io dual-path deploy check.
- **`alliecatowo/astra-starter`:** `main` (`f3523ae12f`, ahead of reviewed `1918ce3`) — no independent review or post-merge `smoke` receipt.

### Batch B — Routed to Existing Separate Independent Reviewer (No Duplicate Review Here)

- **`alliecatowo/ticket-master`:** `#80` (`281b125eb1`) and `#83` (`a17f3328ba`) remain explicitly routed to their existing separate independent reviewer for exact-head sign-off (prior receipts attested earlier heads; zero duplicate code review queued here).

### Batch C — Deferred Pending Prerequisite Fixes, Rebases, or Green CI

- **`alliecatowo/lumen`:** `#222` (`ec5f233f9e`, HOLD — rebase 11 commits + add VitePress/Playwright CI + fix inline-retry focus-drop & sibling-block `wasmFailed` edge cases) and uncommitted `fix/verify-certificate-fields` (once opened with CI); `#224` (`cf3faa8a40`) and `#225` (`dbb43efeab`) await human review and draft exit.
- **`alliecatowo/k9k`:** `#22` (`49a3f8deb7`, HOLD — add `zola build` CI on `Docs/site/**`, close idle-window native macOS GUI checklist, then perform exact-head review).
- **`alliecatowo/tessryl`:** `#49` (`61cf165bb8`) and `#53` (`06af8f3e7f`) — blocked on failing Linux ENOSPC / split Rust CI; queue exact-head review only after CI turns green.
- **`alliecatowo/claude-review-gate`:** `#4` (`0097b17ab0`) awaits human non-squash merge; downstream local candidates (`26e32d68`, `3f6c91ad`, `4f6bd7a5`) queue under the post-`#4` authorized 3-commit immutable repin (engine -> reusable workflow -> smoke/caller).

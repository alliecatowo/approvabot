# ApprovaBot Maintainer Quickstart (Offline Validation & Safe Rollout)

This guide walks a repository maintainer through validating ApprovaBot's base-owned configuration offline, running deterministic fixture checks, understanding install and human-approval boundaries, recovering from stale-target warnings, and rolling back safely.

> **Offline-First & Zero-Secret Scope:** Every command in this quickstart runs 100% offline with Python 3 stdlib, zero network calls, zero credentials, and zero live provider execution.

---

## 1. Offline Base Config Validation

Use [`scripts/approvabot-config-check.py`](../scripts/approvabot-config-check.py) to validate `.github/approvabot.json` and `REVIEWERS.md` directly from a local base checkout and inspect the resolved `EffectivePolicy` receipt. This CLI performs **offline config validation only**—it never invokes providers, inspects credentials, makes network calls, or approves PRs.

### 1a. Missing Config Defaults (`config_source == "none"`)

When neither `.github/approvabot.json` nor `REVIEWERS.md` exists in the base checkout, ApprovaBot safely resolves built-in defaults (`provider: none`, `strictness: standard`, `blocking_severities: critical, high`, `command_policy_mode: disabled`) and exits `0`:

```bash
python3 scripts/approvabot-config-check.py \
  --repo-dir . \
  --base-sha bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb \
  --head-sha aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

### 1b. Normal Valid Config (`.github/approvabot.json` + `REVIEWERS.md`)

Run against a local scratch checkout containing a valid `.github/approvabot.json` and `REVIEWERS.md` (with `--json` for a deterministic machine-readable receipt, or omit `--json` for the human summary):

```bash
TMP_REPO=$(mktemp -d)
mkdir -p "$TMP_REPO/.github"
cat > "$TMP_REPO/.github/approvabot.json" <<'EOF'
{
  "schema_version": "1.0",
  "guidance": {
    "use_reviewers_md": true,
    "max_reviewers_md_bytes": 16384
  },
  "review": {
    "strictness": "strict",
    "blocking_severities": ["critical", "high", "medium"],
    "max_diff_bytes": 80000,
    "max_files": 25
  },
  "acceptance": {
    "required_criteria": [
      "Verify authorization checks on state-changing handlers."
    ]
  },
  "command_policy": {
    "mode": "disabled"
  }
}
EOF
printf "# Reviewer Guidance\nCheck auth and input bounds.\n" > "$TMP_REPO/REVIEWERS.md"

python3 scripts/approvabot-config-check.py \
  --repo-dir "$TMP_REPO" \
  --base-sha bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb \
  --head-sha aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
  --json
```

Expected: exit code `0`, `"valid": true`, `"reason_code": "OK"`, `"config_source": "base_config"`, `"reviewers_md_loaded": true`, `"strictness": "strict"`, `"command_policy_mode": "disabled"`.

### 1c. Invalid Config or Capability Escalation Failure (Exit `1`)

Unknown schema keys fail closed with `CONFIG_SCHEMA_ERROR`, and any non-`"disabled"` `command_policy` fails closed with `CONFIG_CAPABILITY_ESCALATION_REJECTED`:

```bash
TMP_BAD=$(mktemp -d)
mkdir -p "$TMP_BAD/.github"
cat > "$TMP_BAD/.github/approvabot.json" <<'EOF'
{
  "schema_version": "1.0",
  "command_policy": {
    "mode": "allowlist"
  }
}
EOF

python3 scripts/approvabot-config-check.py \
  --repo-dir "$TMP_BAD" \
  --base-sha bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb \
  --head-sha aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

Expected: exit code `1`, `Status: INVALID`, `reason_code: CONFIG_CAPABILITY_ESCALATION_REJECTED`.

### 1d. PR Changed-Config Warning (`policy_change_detected`)

When a pull request edits `.github/approvabot.json` or `REVIEWERS.md`, ApprovaBot still enforces only the trusted `base_sha` snapshot and emits a prominent warning (`policy_change_detected: True`) so human reviewers inspect the policy diff:

```bash
python3 scripts/approvabot-config-check.py \
  --repo-dir "$TMP_REPO" \
  --base-sha bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb \
  --head-sha aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
  --changed-file .github/approvabot.json \
  --changed-file REVIEWERS.md
```

Expected: exit code `0`, `policy_change_detected: True`, and a `WARNING:` banner listing `[.github/approvabot.json, REVIEWERS.md]`.

### 1e. Stale Base SHA Drift Failure (`CONFIG_STALE_BASE`) & Recovery

Simulate live base branch movement by passing a different `--live-base-sha`:

```bash
# Failure: live base drifted from expected base checkout SHA
python3 scripts/approvabot-config-check.py \
  --repo-dir "$TMP_REPO" \
  --base-sha bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb \
  --head-sha aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
  --live-base-sha eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee
# -> exits 1 with reason_code: CONFIG_STALE_BASE

# Recovery: refresh base checkout to the current base SHA and re-run with matching SHAs
python3 scripts/approvabot-config-check.py \
  --repo-dir "$TMP_REPO" \
  --base-sha eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee \
  --head-sha aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
  --live-base-sha eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee
# -> exits 0 with reason_code: OK
```

Clean up temporary directories when finished (`rm -rf "$TMP_REPO" "$TMP_BAD"`). For the full schema and precedence specification, see [base-policy-config-precedence.md](base-policy-config-precedence.md).

---

## 2. Deterministic Offline Fixture Review & Local Preview

Run the deterministic stdlib `unittest` suite completely offline (zero network, zero secrets, warnings treated as errors):

```bash
PYTHONPATH=src python3 -B -W error -m unittest discover -s tests
```

To run only the config-check CLI and base-policy regression tests:

```bash
PYTHONPATH=src python3 -B -W error -m unittest tests.test_approvabot_config_check tests.test_base_policy_config -v
```

You can also preview the offline CLI preflight gate against the checked-in fixture PR payload:

```bash
CLAUDE_GATE_MODE=report-only \
CLAUDE_GATE_OPT_IN_MODE=label \
CLAUDE_GATE_OPT_IN_LABEL=claude-review \
CLAUDE_GATE_PROVIDER=none \
CLAUDE_GATE_MODEL="" \
CLAUDE_GATE_ALLOW_DRAFT=false \
GITHUB_EVENT_NAME=pull_request \
GITHUB_REPOSITORY=acme/widget \
GITHUB_EVENT_PATH=tests/fixtures/pr_same_repo_opted_in.json \
PYTHONPATH=src python3 -B -m claude_review_gate.cli preflight
```

**Preview workflow note:** Keep [examples/caller-report-only.yml](../examples/caller-report-only.yml) in its safe default configuration (`mode: "report-only"`, `provider: "none"`, `model: ""`, `opt_in_mode: "label"`). In this preview configuration, runs make zero external model calls, require zero secrets, and never block merges.

---

## 3. Install Boundaries & Preserved Human Gates

ApprovaBot enforces strict privilege separation and never weakens branch protection:

- **Read-only review runtime vs. separate optional publisher:**
  - The review workflow runs with `permissions: {}` at workflow top level and only `contents: read` and `pull-requests: read` on the review job. It never holds write permissions or repository admin rights.
  - Any future status/check publishing uses a **separate optional publisher** scoped strictly to `checks: write` and `metadata: read`, isolated from model execution and credentials.
- **Selected repositories only:** Install or attach caller workflows and any optional App strictly to **selected repositories only**—never organization-wide wildcards. Cross-repository and forked PRs remain rejected with `UNTRUSTED_FORK_PR`.
- **Preserved human and CI gates:** Required native CI status checks and fresh human approvals remain intact and are **never bypassed**:
  - `required_approving_review_count >= 1`
  - `dismiss_stale_reviews_on_push: true`
  - `require_last_push_approval: true`
  - Automated review never approves or merges pull requests. See the reference ruleset template in [examples/ruleset-auto-merge-reference.json](../examples/ruleset-auto-merge-reference.json).

---

## 4. Finding & Recovering from a Changed-Head / Stale-Target Warning

### How to Spot Stale-Target Failures

Check the job summary, JSON receipt, or CLI output for these fail-closed reason codes:

| Reason Code | Meaning |
| --- | --- |
| `HEAD_SHA_MISMATCH_PRE` | The PR's live `head_sha` changed before diff collection / review execution began. |
| `HEAD_SHA_MISMATCH_POST` | A new commit was pushed while review was in flight; the resulting verdict is rejected before publication or gating. |
| `BASE_SHA_MISMATCH_PRE` | The PR's live `base_sha` shifted before review execution began. |
| `CONFIG_STALE_BASE` | Live PR `base_sha` drifted from the `expected_base_sha` used to read `.github/approvabot.json` / `REVIEWERS.md`. |

### Why ApprovaBot Fails Closed

A review bound to an older `head_sha` or drifted `base_sha` does not cover the code or base policy currently targeted for merge. Rather than rubber-stamping a superseded commit or carrying forward an outdated verdict, ApprovaBot rejects the stale result immediately.

### Clean Recovery

1. **In GitHub Actions:** Let the `pull_request` (`synchronize`) trigger—paired with per-PR `concurrency` (`cancel-in-progress: true`)—run a fresh job bound to the exact current `head_sha` and `base_sha`, or manually rerun the workflow once pushes settle.
2. **Locally with `approvabot-config-check.py`:** Fetch/check out the updated base commit and re-run with the refreshed matching `--base-sha`, `--live-base-sha`, and `--head-sha` values.

---

## 5. Safe Rollback

ApprovaBot has zero lock-in and leaves existing repository protections untouched when removed:

1. **Stop triggering immediately:** Remove the opt-in label (default `claude-review`) from open PRs, or delete/disable the caller workflow file (for example `.github/workflows/claude-review.yml`).
2. **Keep branch protections intact:** Leave all native CI required checks and human PR approval rules (`required_approving_review_count >= 1`, `dismiss_stale_reviews_on_push`, `require_last_push_approval`) enabled unchanged. If an ApprovaBot check context was previously added to a ruleset, remove only that check context—never weaken human review or CI requirements.
3. **Uninstall optional App (if installed):** If the separate optional publisher App was ever installed on selected repositories, uninstall or revoke it for those repositories in GitHub settings.

---

## 6. Why the Paid Provider Path Is Gated

Live model inference (`provider: "anthropic"`) remains **disabled and gated** (`provider: "none"` by default) until the repository owner/coordinator:

1. Independently confirms **Claude API Console authorization** for automated CI usage.
2. Verifies the **included usage cap** / spending limits on the API Console account.
3. Gives **explicit approval** to enable live provider calls for a specific scoped workflow.

ApprovaBot **NEVER** substitutes subscription OAuth tokens, personal CLI sessions, automatic credential fallback, or uncapped billable overages.

---

## 7. Private Implementation vs. Existing Public Immutable Pins

Keep the private staging repository clearly separated from the already-distributed public action pins:

| Surface | Repository / Reference | Exact Pins & Digests | Notes |
| --- | --- | --- | --- |
| **Private staging repository (this repo)** | `alliecatowo/claude-review-gate` (`feat/approvabot-*` local branches) | Core engine SHA-256 digest: `7919e1eaf14550b882fb024497e48ba2b9aa722238e56d755a27e4b715d7eac8` | Staging base-policy loader, offline validation CLI, and documentation. |
| **Existing public immutable `v0.1.0` action** | `alliecatowo/claude-review-gate-action` tag `v0.1.0` | Tag `v0.1.0` @ `cdd3ad0c77daaccedebdb80bbeb66bf4d2e53cd8`; pinned reusable workflow: `5aadac657a127a41cc94c33ef5ff40f4465d9868`; pinned engine: `d280bad81a0fa60154e3cde9f8689a9b49fc830e` | Already-distributed immutable public pins. Existing public report-only pilots (**Lumen** and **Ticketmaster**) remain untouched. |

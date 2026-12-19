# ApprovaBot

Advisory pull request reviews by Claude, posted as **approvabot[bot]**.

ApprovaBot is a GitHub App. Install it on a repository and every pull request gets one review: a short summary, a severity table, and inline comments on the lines that matter. It only comments. It never blocks, approves or merges, and a clean PR gets a one-line "no issues found" review, so you can always tell that it ran.

<!-- screenshots -->

## What it reviews

- Same-repository pull requests when they are opened, pushed to, reopened or marked ready for review. Drafts and forks are skipped.
- On demand: comment `@approvabot review` (owners, members and collaborators), or re-run the **ApprovaBot** check.

Each review looks for real bugs, security issues, data loss, races, broken contracts and risky untested logic. It is told not to report style, naming, docs, or "verify that…" items, and to report at most 8 findings, each with the trigger, the consequence and a fix. Findings already reported on the PR and still unresolved are not repeated, so a push that changes nothing adds nothing.

## How it works

```
GitHub webhook ──▶ Vercel function ──▶ installation token ──▶ PR files via API
                                                               │
                         one COMMENT review + check run ◀── Claude
```

1. The webhook signature is verified, the request is answered at once, and the review runs in the background.
2. ApprovaBot reads the diff and the full changed files at the head commit through the GitHub API. It never checks out or runs PR code. Lockfiles, generated, vendored and binary files are dropped first. Repository guidance in `CLAUDE.md`, `AGENTS.md` or `.github/approvabot.md` on the base branch is included.
3. **claude-sonnet-5-5** reviews the PR with structured output. A PR too big for one call (about 150k tokens of context) is split by directory across up to four Sonnet reviewers in parallel, and **claude-opus-5-5** merges and dedupes their findings without seeing the code. Anything still over budget is listed as not reviewed: the review says "reviewed X of N files" instead of failing.
4. Findings are anchored to changed lines (or the nearest one), and the review is posted as `COMMENT` on the exact commit it reviewed. The **ApprovaBot** check run concludes `success` (no issues) or `neutral` (issues, or an error with a plain reason). It never fails.

## Configuration

Optional `.github/approvabot.yml` on the default branch:

```yaml
enabled: true
model: claude-sonnet-5-5          # or claude-opus-5-5
orchestrator_model: claude-opus-5-5  # merges split reviews; null to merge without a model
effort: high                      # low | medium | high | xhigh
max_findings: 8
max_context_tokens: 150000        # per reviewer call
max_reviewers: 4                  # parallel reviewers for big PRs
review_drafts: false
ignore:
  - "docs/**"
instructions: |
  Our SQL must always use parameterised queries.
```

Invalid config never stops a review: ApprovaBot falls back to defaults and says why in the check run.

## Running your own

ApprovaBot runs on Vercel Functions. The GitHub App's private key and webhook secret live only in Vercel environment variables, and Claude access uses [Workload Identity Federation](https://platform.claude.com/docs/en/manage-claude/workload-identity-federation) with Vercel's OIDC token, so no Anthropic secret is stored anywhere.

1. Deploy: `vercel link` and `vercel deploy --prod`.
2. Create the GitHub App: `node scripts/setup.mjs --url https://<your-deployment>`. It opens a local page that creates the App from a manifest; GitHub hands the credentials to the script, which stores them straight into Vercel and redeploys.
3. In the Claude Console, under **Workload identity**, add a Custom OIDC issuer `https://oidc.vercel.com/<team-slug>` and a rule matching subject `owner:<team-slug>:project:<project>:environment:production`, audience `https://vercel.com/<team-slug>`. Set `ANTHROPIC_FEDERATION_RULE_ID`, `ANTHROPIC_ORGANIZATION_ID`, `ANTHROPIC_SERVICE_ACCOUNT_ID` and `ANTHROPIC_WORKSPACE_ID` in Vercel. (An `ANTHROPIC_API_KEY` works as a fallback.) Details and troubleshooting: [docs/vercel-wif.md](docs/vercel-wif.md).
4. Install the App on your repositories.

`GET /api/github` reports which credentials are configured, never their values.

## Development

```bash
npm install
npm run typecheck
npm test
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

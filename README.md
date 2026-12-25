# ApprovaBot

<img src="https://avatars.githubusercontent.com/in/6292650?v=4" width="108" align="right" alt="ApprovaBot cat">

**Get to approval. Get it shipped.**

Run advisory pull request reviews with Claude, Codex or Gemini. The [portable reviewer](docs/portable.md) runs in GitHub Actions, Docker or an opt-in GitHub App deployment. Choose the provider order, follow up in inline threads and recheck fixes on each push. [See the v3 roadmap](docs/roadmap.md).

## Default hosted App

ApprovaBot approves with a list of bugs you can fix after merge. It requests changes for regressions serious enough to warrant a rollback and explains why each one needs fixing before merge. The [mixed reviewer](docs/stacks.md#verifying-findings-and-handling-follow-ups) checks the full diff on every push and requires fresh change evidence for new blockers. The hosted mixed engine reviews [large comparisons in resumable batches](docs/portable.md#large-changes) and supports [stacked PRs](docs/stacks.md). Each layer receives a separate verdict. The App only requests auto-merge where enabled and subject to GitHub's branch requirements. The standalone Claude Code sandbox is also available.

<!-- screenshots -->

## When it runs

- Same-repository pull requests, when they are opened, pushed to, reopened or marked ready for review. Drafts and forks are skipped.
- On demand: comment `@approvabot review` (owners, members and collaborators), or re-run the **ApprovaBot** check.

A re-run does not repeat comments that are still unresolved on the PR, and it resolves the ones that are fixed.

## How it works

```
GitHub webhook ─▶ Vercel function ─▶ Vercel Sandbox: git clone + claude -p "/code-review base..head"
                        ▲                                   │
                        └── APPROVE / REQUEST_CHANGES ◀────┘ findings
```

1. The webhook signature is verified, the request is answered at once, and the review runs in the background.
2. A [Vercel Sandbox](https://vercel.com/docs/sandbox) (a throwaway microVM) checks out the trusted merge base and installs a pinned Claude Code.
3. Claude Code runs its built-in `/code-review` on **claude-sonnet-5-5** over the PR's commits. It uses the merge base for review policy and the explicit commit range for proposed changes. It can only read and search: no edits, no web. In the same session it then restates its findings as JSON.
4. The function, not the sandbox, submits one review on the exact commit it reviewed: inline comments on changed lines, anything else in the body. It is APPROVE when nothing important was found, and REQUEST_CHANGES otherwise. Each run also checks ApprovaBot's earlier open comments against the new code. Those still present keep blocking if they are important and aren't posted again. Those that are fixed get a reply saying so and are resolved. Before each run, ApprovaBot dismisses its own approvals of older commits. The **ApprovaBot** check fails on blocking findings or incomplete reviews for repositories using the credential chain or App auto-merge.

## Making its approval required

In a repository ruleset (or branch protection) for your default branch, turn on **Require a pull request before merging**. Set **Required approvals** to 1 and turn on **Dismiss stale pull request approvals when new commits are pushed**. Optionally, turn on **Require conversation resolution before merging** so that a human has to resolve any thread ApprovaBot left open.

Set `APPROVABOT_AUTO_MERGE_REPOS` to exact repository names or use [installation defaults](docs/portable.md#installation-defaults). Only the installed App uses this setting. For these repositories, ApprovaBot requests GitHub's auto-merge (squash) for that commit, so the pull request merges as soon as your branch rules pass. It never merges directly or bypasses a rule. It requires a ruleset pinning the ApprovaBot check to the installed App and a ruleset that requires at least one approval and dismisses stale approvals after pushes. It turns auto-merge off again if a later review requests changes. To use it, turn on **Allow auto-merge** and **Allow squash merging** in the repository settings.

GitHub counts an approval only from someone with write access, so the App asks for **Contents: Read and write**. It also asks for **Workflows: Read and write**, without which GitHub refuses to merge pull requests that change `.github/workflows`. ApprovaBot never pushes with either. The token it mints for the sandbox's clone is narrowed to read-only on the one repository. Pull requests from forks are never reviewed (their content could try to talk the reviewer into approving), so they still need a human approval.

**Upgrading an existing App:** in the App's settings, under **Permissions & events**, set **Contents** and **Workflows** to **Read and write**. Then accept the new permission on each installation (**Settings → Applications → Installed GitHub Apps → Configure**). Until you accept it, ApprovaBot's approvals don't count toward required reviews.

The sandbox holds no credentials. Its network can reach the Claude API and nothing else, and Vercel's network proxy adds the credentials on the way out. For the clone, that's a read-only GitHub token for that one repository. For the review, it's a short-lived Claude token. The pull request's code and the agent can never read either. The PR's own `.claude` settings, hooks and MCP servers are not loaded.

## Running your own

ApprovaBot runs on Vercel Functions and Vercel Sandbox. The GitHub App's private key and webhook secret live only in Vercel environment variables, and Claude access uses [Workload Identity Federation](https://platform.claude.com/docs/en/manage-claude/workload-identity-federation) with Vercel's OIDC token, so no Anthropic secret is stored anywhere.

1. Deploy: `vercel link` and `vercel deploy --prod`.
2. Create the GitHub App: `node scripts/setup.mjs --url https://<your-deployment>`. It opens a local page that creates the App from a manifest; GitHub hands the credentials to the script, which stores them straight into Vercel and redeploys.
3. In the Claude Console, under **Workload identity**, add a Custom OIDC issuer `https://oidc.vercel.com/<team-slug>` and a rule matching subject `owner:<team-slug>:project:<project>:environment:production`, audience `https://vercel.com/<team-slug>`. Set `ANTHROPIC_FEDERATION_RULE_ID`, `ANTHROPIC_ORGANIZATION_ID`, `ANTHROPIC_SERVICE_ACCOUNT_ID` and `ANTHROPIC_WORKSPACE_ID` in Vercel. Details and troubleshooting: [docs/vercel-wif.md](docs/vercel-wif.md).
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

# Security

ApprovaBot reads code that someone else wrote and then approves it. So the main risk is a pull request that talks the reviewer into approving, or into leaking a credential.

## What keeps it contained

- **No credential enters the sandbox.**
  - The sandbox's network can reach the Claude API, and GitHub only while cloning. Nothing else is reachable.
  - Vercel's network proxy adds credentials on the way out: a read-only, single-repository GitHub token for the clone, and a short-lived Claude token that only works for model requests.
  - The pull request's code and the agent can never read either credential.
- **Read-only review.** Claude Code runs with only Read, Grep and Glob. Edits, shell commands that change things, and web access are denied. The pull request's own `.claude` settings, hooks and MCP servers are not loaded.
- **The verdict is posted outside the sandbox.** The function submits the review with its own token. The sandbox only returns findings.
- **Forks are never reviewed.** Fork content can't earn an approval.
- **Fails closed.** Errors, timeouts and superseded runs submit no review, so nothing is approved by accident.
- **Approvals expire.** ApprovaBot dismisses its own approvals of older commits.
- **No Anthropic secret is stored.** Claude access uses Workload Identity Federation with Vercel's OIDC token. The GitHub App's private key and webhook secret live only in Vercel environment variables.
- **Webhooks are verified.** Unsigned or mis-signed requests are rejected.

## What it can't promise

- **The model can be wrong.** It can miss a bug, or flag something that isn't one. Keep required CI checks, and keep human review where it matters.
- **Prompt injection.** Text in a same-repository pull request is read by the model. Only people who can already push branches to your repository can open one, but treat their pull requests with that in mind.

## Reporting a vulnerability

Please report privately, as described in [SECURITY.md](https://github.com/alliecatowo/approvabot/blob/main/SECURITY.md), and not in a public issue.

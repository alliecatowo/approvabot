# Security policy

ApprovaBot is a hosted GitHub App. It clones pull requests on repositories where it is installed into a sandbox, where Claude Code reviews them through the Claude API. It holds a GitHub App private key and Anthropic credentials, so we treat security reports as the top priority.

## Reporting a vulnerability

Please do not open a public issue, discussion or pull request.

1. Use [GitHub private vulnerability reporting](https://github.com/alliecatowo/approvabot/security/advisories/new).
2. Include what you found, how to reproduce it, and its impact.

If you cannot use GitHub's form, email me@allisons.dev with the subject `[approvabot security]`. You should get an acknowledgement within 3 days, and you will be credited in the advisory unless you prefer otherwise.

## In scope

- Forged or replayed webhooks that the service accepts
- Anything that lets pull request content make the bot approve code with important problems, write outside its own review, check run and auto-merge setting, merge without the branch's rules passing, or act on another repository
- Prompt injection that leaks data from outside the pull request, or that reaches anything but the Claude API from the sandbox
- Exposure of the App private key, the webhook secret or Anthropic credentials

## Design notes

- Webhooks are verified with `X-Hub-Signature-256` before anything else runs.
- Pull request code is cloned only into a Vercel Sandbox microVM, which can reach the Claude API and nothing else. Claude Code there can only read and search; it cannot edit files or use the web, and the PR's own `.claude` settings, hooks and MCP servers are not loaded.
- No credential enters the sandbox. Vercel's network proxy adds a read-only, single-repository GitHub token for the clone and a short-lived Claude token for the review on the way out. The review is posted by the function with its own token, outside the sandbox. The App holds Contents: write because GitHub counts approvals only from writers and it is needed to turn on auto-merge, and Workflows: write so those merges can include workflow changes. Nothing in ApprovaBot pushes or merges directly, and neither permission reaches the sandbox.
- The bot approves only after a completed review with no important findings; errors, timeouts and superseded runs submit no review. It dismisses its own approvals of older commits. It never merges directly: it only turns on auto-merge, and only where the branch requires status checks. Fork pull requests are never reviewed, so outside content cannot talk it into an approval.
- Re-runs by comment are accepted only from owners, members and collaborators.
- Pull requests from forks are not reviewed.
- Credentials live only in Vercel environment variables. Claude access uses Workload Identity Federation with Vercel's OIDC token, so no Anthropic secret is stored.

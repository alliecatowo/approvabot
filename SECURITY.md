# Security policy

ApprovaBot is a hosted GitHub App. It reads pull requests on repositories where it is installed and sends their diffs and changed files to the Claude API. It holds a GitHub App private key and Anthropic credentials, so we treat security reports as the top priority.

## Reporting a vulnerability

Please do not open a public issue, discussion or pull request.

1. Use [GitHub private vulnerability reporting](https://github.com/alliecatowo/approvabot/security/advisories/new).
2. Include what you found, how to reproduce it, and its impact.

If you cannot use GitHub's form, email me@allisons.dev with the subject `[approvabot security]`. You should get an acknowledgement within 3 days, and you will be credited in the advisory unless you prefer otherwise.

## In scope

- Forged or replayed webhooks that the service accepts
- Anything that lets pull request content make the bot write outside its own review and check run, approve or merge, or act on another repository
- Prompt injection that leaks data from outside the pull request
- Exposure of the App private key, the webhook secret or Anthropic credentials

## Design notes

- Webhooks are verified with `X-Hub-Signature-256` before anything else runs.
- Pull request code is never checked out or executed: files are read through the GitHub API as text.
- The bot only posts `COMMENT` reviews and a check run that concludes `success` or `neutral`. It cannot block, approve or merge.
- Re-runs by comment are accepted only from owners, members and collaborators.
- Pull requests from forks are not reviewed.
- Credentials live only in Vercel environment variables. Claude access uses Workload Identity Federation with Vercel's OIDC token, so no Anthropic secret is stored.

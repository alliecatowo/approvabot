# Contributing

Thanks for helping. Bug reports, review-quality examples (a finding that was wrong, or a bug it missed) and pull requests are all welcome.

- For anything larger than a small fix, open an issue first so we can agree on the approach.
- Security problems go through [SECURITY.md](SECURITY.md), not public issues.

## Development

You need Node.js 22 or later.

```bash
npm install
npm run typecheck
npm test
```

The code is small on purpose:

| File | What it does |
| --- | --- |
| `api/github.ts` | Webhook endpoint: verifies the signature, routes the event, runs the review in the background |
| `src/webhook.ts` | Which events start a review |
| `src/review.ts` | One review: check run, tokens, sandbox, posting |
| `src/sandbox.ts` | Runs Claude Code's `/code-review` in a Vercel Sandbox with locked-down network |
| `src/anthropic.ts` | Short-lived Claude token through Workload Identity Federation |
| `src/diff.ts` | Which lines of a diff can take an inline comment |
| `src/render.ts` | Markdown for the review and comments |
| `scripts/setup.mjs` | One-time GitHub App creation into Vercel env |

ApprovaBot deliberately uses Claude Code's review as it ships. Please don't add review prompts or tuning knobs here: if the review misses something, that belongs upstream in Claude Code.

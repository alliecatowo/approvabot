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
| `src/review.ts` | One review: check run, context, Claude, posting |
| `src/context.ts` | Chooses files within the token budget and splits big PRs |
| `src/prompt.ts` | The reviewer and merge prompts |
| `src/claude.ts` | Claude API calls (structured output, WIF credentials) |
| `src/render.ts` | Ranking, dedupe, line anchoring, Markdown |
| `scripts/setup.mjs` | One-time GitHub App creation into Vercel env |

Changes to the prompt should come with an example PR showing the effect.

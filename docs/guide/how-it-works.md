# How it works

```
GitHub webhook ─▶ Vercel function ─▶ Vercel Sandbox: git clone + claude -p "/code-review base..head"
                        ▲                                   │
                        └── APPROVE / REQUEST_CHANGES ◀────┘ findings
```

1. GitHub sends a webhook. The function verifies its signature, answers at once, and runs the review in the background.
2. A [Vercel Sandbox](https://vercel.com/docs/sandbox), a throwaway microVM, clones the pull request's head and installs a pinned Claude Code.
3. Claude Code runs its built-in `/code-review` on **claude-sonnet-5-5** over the pull request's commits.
   - It reads the repository itself and follows the repo's `CLAUDE.md` and `REVIEW.md`.
   - It can only read and search: it has no edit tools and no web access.
   - In the same session, it then restates its findings as JSON.
4. The function, not the sandbox, submits one review on the exact commit that was reviewed.
   - Findings on changed lines become inline comments. Everything else goes in the review body.
   - The review is **APPROVE** when nothing important was found and **REQUEST_CHANGES** otherwise.

## Severity

Claude Code labels each finding:

| Severity | Blocks? | Meaning |
| --- | --- | --- |
| Important | yes | A bug or risk this change introduces |
| Nit | no | A minor issue worth knowing about |
| Pre-existing | no | A real bug the change didn't introduce |

## Re-runs and earlier comments

Every push is reviewed again. Before each run, ApprovaBot dismisses its own approvals of older commits, so an approval never outlives the code it approved.

Each run also checks ApprovaBot's earlier open comments against the new code:

- **Still present:** it isn't posted again. If it is important, it keeps blocking, and the review body lists it under "still blocking".
- **Fixed:** ApprovaBot replies "Looks fixed at `abc1234`" and resolves the thread. You can reopen it.

## The ApprovaBot check

Each run shows its outcome as an **ApprovaBot** check on the commit:

- **success** when it approved;
- **neutral** when it requested changes, failed, timed out, or was superseded by a newer push.

The check never fails, so it adds no red X. The review itself is what counts toward your rules.

## Failure modes

- **Error or timeout:** no review is submitted, so nothing is approved. The check says what went wrong. Comment `@approvabot review` to try again.
- **Superseded:** if a newer push lands while a run is in progress, that run submits nothing, and the newer push gets its own review.

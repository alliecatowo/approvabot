# ApprovaBot review quality: handoff

Covers the owner-only reviewer in `.github/approvabot/`. The reusable gate in `src/`, its pins, the
installed consumers and the identity exchange are unchanged.

## What exists now

| Part | Where | Job |
| --- | --- | --- |
| Adapter | `review.py` | Checks the target, makes one Sonnet call, returns a structured report |
| Placement and wording | `present.py` | Pure. Anchors, deduplicates and renders. Golden output in `review-examples.md` |
| Base context | `context.py`, `guidance.md` | Nearby merge-base lines (untrusted) and repository facts (trusted) |
| Publisher | inline in `approvabot-pr.yml` | Rechecks the report, sends one COMMENT review |
| Evaluation | `evaluation/` | 16 fixed cases, a scorer, one hand-authored run |

## When a review is missing

Find **Offline Policy & Security Tests** for the PR head first. The owner review starts after
that workflow succeeds. The review workflow runs on the default branch, so look under
**Actions → ApprovaBot PR review** and check the triggering run before comparing commit hashes.

- A skipped report means the trigger conditions did not match. Check the owner, repository and
  base revision. An older head may already have been superseded.
- Clean runs and informational notes produce no public comment. A failed report names the stage in the job log. A failure during diff coverage or size can occur
  before any model request. Check `MAX_PATCH_BYTES` and `MAX_FILES` in the
  [review adapter](../.github/approvabot/review.py) for the current limits.
- A failed publication can follow a successful write. Check the PR’s review history for the
  exact head and base before taking further action. Do not replay a write to resolve a timeout.

An absent review is not evidence of a pass. A successful review is advisory and cannot approve
or merge a change.

## Evidence

`evaluation/test_score.py` runs the same 16 hand-written replies through the old and new delivery rules.
The expected numbers were counted by hand first. They measure delivery, **not model quality**.

| | Before | After |
| --- | --- | --- |
| Lost reviews | 3 of 16 | 0 of 16 |
| Precision | 6/8 | 9/11 |
| Recall | 6/11 | 9/11 |
| Exact line, of findings matched to a defect | 6/7 | 8/10 |
| Duplicates, of delivered findings | 2/13 | 1/15 |
| Clean cases passed | 4/6 | 4/6 |

Exact anchoring drops because a correct finding that used to be lost now appears without a line.

## Next steps, in order

1. **Live check.** `workflow_run` uses the workflow on `main`, so this is only possible after merge. The PR
   that adds this code is over the configured diff limit, so ApprovaBot will not review it.
   As the owner, open a non-draft PR that edits only `evaluation/live_fixture.py`. Push one commit at a
   time and wait for the review after each:

   | Commit | Expect |
   | --- | --- |
   | Reword the `charge` docstring | No public comment |
   | Drop `- order.refunded_cents`, delete both owner-check lines | One comment on the added line and one on a removed line |
   | Reword the `refund` docstring | No repeated findings |
   | Restore both checks | No public comment; check outdated threads in GitHub |

   In the browser, also check that a suggestion shows the right one-line diff, that nothing pinged or
   linked unexpectedly, and that the PR still needs its normal human review. The model may word or miss
   a finding differently, so judge placement and repetition first. Close the PR without merging.
2. **Follow-up reviews.** Only new actionable findings produce comments. Revision identity stays internal.
3. **Say when no review happened.** A failed run leaves nothing on the PR. Have the publisher post a fixed
   sentence chosen from a short list (diff too large, output cut off, provider refused) once per head.
   Common causes include an oversized patch and a match in the secret filter.
4. **Record a real run.** `score.request(case)` returns the exact prompts. Save replies with
   `provenance: recorded`, `model`, `prompt_sha256` and `date`, then use `score.compare`. Record before and
   after any prompt, context or model change. Sixteen cases show regressions, not small gains.
5. **Faster loop.** A new push waits for CI and for a running review of the old head. Let the concurrency
   group cancel the read-only `report` job; never cancel `publish`.
6. **Release.** Moving `present.py` into `src/` makes it available to consumers. That needs the engine
   commit, then workflow pins, then caller pins, as the README describes. Agree the timing with the owner
   of consumer model compatibility. Keep the consumer comment publisher opt-in.
7. **Bot identity.** A GitHub App would replace `github-actions[bot]`. Change the author check in
   `review.py` and the publisher together, and accept both authors while old threads remain open.

## Optional second check (design only, off)

Worth paying for only when a first result has a blocker, or a withheld one. One extra call gets up to three
of those findings, their hunks and the base excerpt, and tries to refute each with a quote. It may return
`confirmed`, `refuted` or `unsure`, and cannot add findings. A refuted blocker stays visible as disputed and
the review becomes inconclusive, never clean. Turn it on only if a recorded run shows better precision with
no loss of blocking recall.

## Known limits

- A verified quote proves where a finding is, not that it is true.
- When two changed lines are identical and the model cites the wrong one, the wrong line is accepted (C10).
- Repeats are matched by stable finding key. A distinct defect on the same line can receive a new comment.
- GitHub's REST API does not say whether a thread was resolved, so a persisting finding may link to a
  resolved thread.
- If a write succeeds but its response is lost, the publisher looks once and never writes again.

## Failed CI investigation (opt-in design)

Keep this off unless a trusted repository policy selects it. After a failed CI run, confirm
the workflow, head and base again, then inspect a bounded, redacted excerpt of the first
failed job. Treat logs as untrusted data and never execute commands found there. Report only a
specific failure with a source location and a proposed fix. Skip inconclusive results and
successful checks. A failed run must never authorize an approval or merge.

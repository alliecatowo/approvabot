# Reviewing stacked pull requests

The hosted App reads GitHub's native stack membership and position from GraphQL. The trunk can be any branch, including a release branch. Each PR receives its own check, review, inline comments and verdict against its immediate base. Comment `@approvabot review` to refresh one layer or `@approvabot review stack` to refresh all open, ready layers of a native stack. The second command falls back to the current PR if GitHub reports no native stack. Both commands require a trusted repository role.

Consider `main ← A ← B ← C`. A review on B examines the effect of B on A. A defect introduced in A belongs on A. GitHub applies the trunk's rules to each layer. A native merge through B lands A and B together if both meet requirements. C remains open. A blocked C need not delay A or B. When the stack changes, the App checks the current base ref and commit, head and lower layers before publishing. A change to a lower branch triggers a refresh of direct children. GitHub's subsequent rebase or retarget events refresh the affected comparisons. A changed base invalidates previous bot approval even if GitHub retained the approval.

## Review options

| APPROVABOT_STACK_REVIEW | Effect |
| --- | --- |
| `context` (default) | Include lower PR numbers, titles, head revisions and trunk as context. Findings must be grounded in the current layer. |
| `layer` | Supply only the layer's diff and its own conversations. |

Both modes produce separate reviews. Context does not put every lower diff in one model prompt. Neither mode guarantees detection of interactions spanning batches.

## Merge options

| APPROVABOT_STACK_MERGE | Eligible targets |
| --- | --- |
| `bottom` (default) | Only the first layer. Review again after GitHub rebases or retargets the remaining stack. |
| `manual` | Review stacked PRs without requesting auto-merge. |
| `through` | An eligible reviewed layer, including a middle one. GitHub applies auto-merge to that layer and the prefix below it. Lower layers can land first. |
| `all` | Only the current top. Lower layers must already be approved when the top is reviewed. Rerun the top after approvals change. |

These settings govern new requests by ApprovaBot. GitHub remains responsible for merge eligibility and queue behavior. A higher layer requires current App approvals and GitHub approval decisions on the layers below it. The App checks the trunk ruleset and never bypasses protections, writes a rebase or force-pushes branches. Requesting a review does not change the merge policy. A stack-wide rerun can finish out of order. It does not create a transaction across independent reviews.

Configure environment variables in the deployment. A repository-specific JSON override takes precedence over defaults. For example, to leave a release repository manual while allowing a different repository to land eligible prefixes, set `APPROVABOT_STACK_OVERRIDES` to the following value.

```json
{
  "org/release": {"review":"layer","merge":"manual"},
  "org/service": {"review":"context","merge":"through"}
}
```

The existing installation allowlist and branch requirements still apply. PR files cannot grant merge permissions. These options apply to the hosted mixed review engine. Standalone Actions and Docker remain advisory.

## Other stack tools

For an ordinary branch chain without native metadata, the App identifies open parents by matching same-repository head and base branches. It holds auto-merge into the parent. After a middle merge, the owner or stack tool should restack and target the intended branch. Merging a child into a feature branch can collapse its changes into the parent. It is different from GitHub's native prefix merge.

Graphite can merge a prefix and restack remaining work. Use manual merge mode and exclude repositories from App auto-merge when an external tool owns landing. For ghstack's synthetic `gh/user/number/base` branches, the App leaves landing to ghstack. Cross-fork stacks are unsupported.

## References

GitHub documents [stack semantics and protection rules](https://docs.github.com/en/pull-requests/reference/stacked-pull-requests), [stack APIs](https://docs.github.com/en/rest/pulls/stacks) and [asynchronous merge requests](https://docs.github.com/en/rest/pulls/pulls#merge-a-pull-request-asynchronously). ApprovaBot requests native auto-merge through the existing installation client. It does not directly invoke the asynchronous merge endpoint. See also [Graphite stack merge](https://graphite.com/docs/merge-pull-requests), [manual restacking](https://graphite.com/docs/merge-stack-prs-github) and [ghstack's branch model](https://github.com/ezyang/ghstack).

## Verifying findings and handling follow-ups

The hosted mixed-provider reviewer asks a separate model call to challenge proposed findings and reassess earlier threads. Both calls use the configured provider order and may use the same model. Reviewers get the immediate diff and can request bounded read-only source excerpts from the exact head, base, or a named lower layer in context mode. Findings stay on the PR that introduces them. An upstream fix only counts when present in the reviewed revision.

The App approves with visible bug reports when a fix can wait. The independent reviewer evaluates confidence, exposure and impact. Only high-confidence failures that would justify an immediate rollback qualify for a change request.

| Impact | Normal use | Edge case |
| --- | --- | --- |
| Data loss, persistent corruption or a security boundary violation | Block | Block |
| Required build fails, a core flow breaks or users get materially wrong results | Block | Follow up |
| Limited defect, diagnostic or compatibility gap | Follow up | Follow up |

A new blocker also needs a realistic trigger and a quote from a newly changed diff hunk or changed metadata. A changed dependency can supply that evidence when the verifier identifies a new interaction. With review history available, moving an old hunk to a different line number does not make it new. Without history, the first review treats the full comparison as new.

The App puts optional feedback in the review summary so it creates no required conversations. Bugs appear above optional recommendations. A new concern without matching change evidence stays advisory. Existing important threads keep blocking until reassessed. A retraction or a downgrade of a blocker requires a quoted excerpt from the supplied evidence. Fixes require changed-line evidence plus independent confirmation. Reviewers should explain incorrect earlier findings in-thread. Checks distinguish fixes from withdrawals, reclassification and follow-ups.

Reply directly on a bot thread with `I'll follow up in #123` or `@approvabot defer to #123` to request deferral. ApprovaBot checks repository write access, considers the latest trusted reply and only accepts a deferral for a minor issue. A promise cannot clear a material blocker. Deferral records the decision in the thread and resolves it without claiming a code fix. It does not create a ticket or verify the referenced ticket.

In production, private Blob storage keeps per-installation and per-PR patch and hunk hashes and a rolling history of up to 1,500 decisions, including short titles and reasons that may quote code. The next review uses matching paths to focus on new behavior and dependency changes. It still reads the complete diff. Resolved GitHub thread titles provide additional context. Remove the corresponding private decisions blob to reset stored decisions. Existing GitHub discussions remain visible.

### Optional project references

The hosted reviewer reads excerpts of AGENTS.md, README.md and CONTRIBUTING.md at the base revision. Configure extra documentation and an optional public GitHub upstream in the deployment's `APPROVABOT_CONTEXT_OVERRIDES` environment variable. Use lowercase repository keys and pin the reference implementation to a full commit SHA. For example, replace the sample repository names and SHA below.

```json
{
  "org/service": {
    "docs": ["docs/compatibility.md", "contracts/architecture.md"],
    "upstream": {
      "repository": "example/reference",
      "sha": "0123456789abcdef0123456789abcdef01234567"
    }
  }
}
```

Lookup requests are bounded and optional. They use supported source and documentation paths only. Public upstream reads send no installation token. Missing context is not evidence that a prior blocker was wrong. The verifier does not run PR code or execute test suites.

## Review history

Earlier blockers are a snapshot of the review when submitted. Each link opens the current GitHub conversation, which may since have been resolved or reopened. On hosted mixed-provider installations, a trusted maintainer can use `@approvabot refresh summaries` or `@approvabot refresh summaries stack` to relabel older App lists as historical. This edits the App's review text only. It does not run inference, resolve threads, change verdicts, or enable auto-merge.

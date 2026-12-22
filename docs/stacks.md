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

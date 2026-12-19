# Making its approval required

ApprovaBot's review only gates merging if your branch rules ask for an approval. In a repository ruleset, or in classic branch protection, for your default branch, set:

- **Require a pull request before merging**: on.
- **Required approvals**: 1.
- **Dismiss stale pull request approvals when new commits are pushed**: on. ApprovaBot also dismisses its own approvals of older commits, but GitHub doing it as well closes the gap until the next review.
- **Require status checks to pass**: on, with your CI's checks. Leave the **ApprovaBot** check out: it is never red, and the review is what counts.
- **Require conversation resolution before merging**: optional. When it is on, a person has to resolve every thread ApprovaBot leaves open, nits included.

A pull request then merges only after ApprovaBot (or a person with write access) has approved its latest commit.

## Who can still merge without it

These pull requests need a human approval instead:

- Pull requests from forks: ApprovaBot never reviews them.
- Drafts: it reviews them once they are marked ready.
- Any review that errored or timed out: comment `@approvabot review` to retry.

Ruleset bypass lists still apply as configured.

# Repository owner comments

ApprovaBot posts a GitHub review comment after Offline Policy & Security Tests passes for an open pull request authored by the repository owner from a branch in this repository. The default branch and pull request revisions must match the verified policy run. Drafts and forks do not qualify.

Check **Actions → ApprovaBot PR review** and the pull request's review history. The comment identifies the reviewed commit and base. A clean comment records the review result while GitHub's review and merge rules still apply. A failed or skipped report leaves the pull request without a new comment. Compare the current commit with the workflow run before interpreting a previous comment.

This workflow does not change the separate reusable review gate. Consumer smoke still tests that gate with the provider disabled.

# Auto-merge on approve <span class="ab-status">not yet deployed</span>

::: warning Status
This describes [approvabot#27](https://github.com/alliecatowo/approvabot/pull/27). It is in review and is not live yet. Until it ships, ApprovaBot approves or requests changes but never touches auto-merge.
:::

When ApprovaBot approves, it turns on GitHub's own auto-merge (squash) for the commit it reviewed. GitHub then merges the pull request as soon as your branch rules pass. ApprovaBot never merges directly and never bypasses a rule.

## When it turns auto-merge on

All of these must hold:

- The review is an **APPROVE**.
- The repository allows auto-merge and squash merging. These are on/off switches in its settings, under **General → Pull Requests**.
- The base branch requires at least one status check, through a ruleset or classic protection. Without a required check, the approval alone would merge the pull request even while CI is red, so ApprovaBot leaves it off.
- Nobody has already turned auto-merge on for the pull request.

GitHub only lets auto-merge be turned on while a pull request can't merge yet. So ApprovaBot turns it on just before submitting its approval, while the required review is still missing.

## When it turns auto-merge off

- If submitting the approval fails.
- If a later review requests changes, and ApprovaBot was the one that turned auto-merge on. Auto-merge that someone else turned on is left alone.

## Setup

1. Allow auto-merge and squash merging in the repository settings.
2. Require your CI checks and one approval on the default branch (see [Making its approval required](./required-approval)).
3. Give the App **Workflows: Read and write**, so it can also merge pull requests that change `.github/workflows` (see [Permissions](./permissions#workflows)).

## Also in approvabot#27

- **One verdict per commit.** A push and an `@approvabot review` comment that arrive together start two runs. The run whose check was created first does the review, and the other stops.
- **Maintainer replies are read.** On re-review, ApprovaBot reads replies from people with write access in its threads. If a reply shows a comment was wrong or intended, for example by citing documentation, ApprovaBot withdraws the comment and resolves the thread. You can reopen it.

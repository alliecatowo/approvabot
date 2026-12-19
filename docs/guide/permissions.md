# Permissions

`scripts/setup.mjs` creates the App with these permissions:

| Permission | Access | Why |
| --- | --- | --- |
| Pull requests | Read and write | Read the diff, post the review and its inline comments, and resolve its own threads. |
| Contents | Read and write | GitHub counts an approval toward required reviews only from someone with write access. With Contents: read, the approvals show up but don't count. |
| Checks | Read and write | Show each run's outcome as the **ApprovaBot** check. |
| Issues | Read and write | React 👀 to `@approvabot review` comments. |
| Metadata | Read | Required by every App. |

Webhook events: `pull_request`, `issue_comment`, `check_run`, `check_suite`.

## What write access is used for

ApprovaBot never pushes. Contents: write is there so its approvals count.

The sandbox doesn't get the App's token. For the clone, ApprovaBot mints a separate token that is read-only and covers only the one repository being reviewed, and the network proxy adds it outside the VM.

## Workflows <span class="ab-status">with auto-merge</span>

[Auto-merge on approve](./auto-merge) (approvabot#27, not yet deployed) adds **Workflows: Read and write**.

- **Why:** GitHub refuses a merge by an App that changes files under `.github/workflows` unless the App holds this permission. Dependabot's GitHub Actions updates are pull requests like that.
- **Without it:** auto-merge still works for every other pull request. Pull requests that change workflows just wait for a person to merge them.
- **Like Contents: write,** it stays outside the sandbox. ApprovaBot never pushes with it.

## Upgrading an existing App

1. In the App's settings, under **Permissions & events**, raise the permission.
2. On each installation, accept the update under **Settings → Applications → Installed GitHub Apps → Configure**.

Until the update is accepted, the installation keeps the old permissions.

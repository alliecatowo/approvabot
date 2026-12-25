# Get to approval. Get it shipped.

ApprovaBot reads a pull request diff and its own open threads. It posts an advisory GitHub review with the provider and commit, anchors suggestions on changed hunks and answers follow-up questions. It never approves or merges in this mode.

## GitHub Actions

Save this as `.github/workflows/approvabot.yml`. Replace `REVIEWED_SHA` with a reviewed 40-character ApprovaBot commit containing the root Action. Add the two keys under Settings → Secrets and variables → Actions. For one provider, set `providers` to its name and remove the other credential. No checkout, App installation or Vercel webhook is required.

```yaml
name: ApprovaBot
on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
  issue_comment:
    types: [created]
  pull_request_review_comment:
    types: [created]
  workflow_dispatch:
    inputs:
      pr:
        description: Pull request number
        required: true
permissions:
  contents: read
  pull-requests: write
concurrency:
  group: approvabot-${{ github.event.pull_request.number || github.event.issue.number || inputs.pr }}
  cancel-in-progress: false
jobs:
  review:
    if: >-
      github.actor == github.repository_owner &&
      (github.event_name != 'pull_request' ||
       (github.event.pull_request.head.repo.id == github.repository_id && !github.event.pull_request.draft))
    runs-on: ubuntu-latest
    timeout-minutes: 8
    steps:
      - uses: alliecatowo/approvabot@REVIEWED_SHA
        with:
          providers: claude,codex
          dry-run: 'true'
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
```

The example targets a personal repository. For organizations select trusted actors explicitly. Start in preview, then remove `dry-run` for publication. Preview writes the assessment to the job log. Keep logs private for private code. Avoid running the App and Action on the same PR. They have different identities and cannot deduplicate each other's reviews.

Comment exactly `@approvabot review`, reply to an inline finding, use Run workflow with a PR number, or use Re-run jobs after a failure. Comments must come from an owner, member or collaborator allowed by the workflow. After a successful review the same head, base and human conversation are skipped. A new push rechecks open portable findings. Resolution requires the model to identify a fix and quote an added line present both in the PR diff and in the changes since the finding. This checks evidence, not program behavior. Deletion-only fixes and rewritten history may need manual resolution. Only portable threads started by this bot are eligible.

## Credentials

Set environment variables on the Action step or runner. The default is API authentication. Use separate secrets per provider.

| Provider | Mode | Configuration |
| --- | --- | --- |
| Claude | `CLAUDE_AUTH=api` | `ANTHROPIC_API_KEY`, optional `CLAUDE_MODEL` |
| Claude | `CLAUDE_AUTH=oauth` | `CLAUDE_CODE_OAUTH_TOKEN` from Claude Code's supported setup flow. The CLI runs with tools off. |
| Claude | `CLAUDE_AUTH=wif` | `ANTHROPIC_AUDIENCE`, `ANTHROPIC_FEDERATION_RULE_ID`, `ANTHROPIC_ORGANIZATION_ID` and, when scoped, `ANTHROPIC_SERVICE_ACCOUNT_ID` and `ANTHROPIC_WORKSPACE_ID` |
| Codex | `CODEX_AUTH=api` | `OPENAI_API_KEY`, optional `CODEX_MODEL` for the Responses API |
| Codex | `CODEX_AUTH=oauth` | On a dedicated trusted host install Codex CLI, run `codex login` and check `codex login status` as the runner user. Uses the CLI default model. |
| Codex | `CODEX_AUTH=wif` | `OPENAI_AUDIENCE`, `OPENAI_IDENTITY_PROVIDER_ID`, `OPENAI_SERVICE_ACCOUNT_ID` |

For GitHub WIF add `id-token: write` to permissions and map the provider's settings from repository variables into the step environment. Match the exact audience and restrict the trust policy to your repository and trusted workflow/ref. See [Anthropic federation](https://platform.claude.com/docs/en/manage-claude/workload-identity-federation) and [OpenAI GitHub federation](https://developers.openai.com/api/docs/guides/workload-identity-federation/github-actions). Never copy interactive Codex login files into repository secrets. Use API or WIF on ephemeral GitHub runners. The stock container includes Claude Code, not a signed-in Codex CLI.

Both configured providers may receive the diff and review conversation. The second gets them only on rate limits or recognized credit exhaustion. SDK retries are disabled. Invalid credentials, network errors, incomplete patches and malformed reviews stop the run. The per-batch prompt limit is 240,000 bytes, with up to 100 threads and 100 comments per owned thread. Reviews skip drafts, closed PRs and forks.

## Docker

Build from a trusted checkout. Set the variables below in your secret manager or shell. Supply a repository-scoped GitHub App installation token with contents read and pull requests write. Use the App slug without the bot suffix for `BOT_LOGIN`. For preview, read access suffices.

```sh
docker build -t approvabot .
docker run --rm -e GITHUB_TOKEN -e ANTHROPIC_API_KEY -e OPENAI_API_KEY \
  -e GITHUB_REPOSITORY=owner/repo -e PR_NUMBER=42 -e BOT_LOGIN=approvabot \
  -e PROVIDERS=claude,codex -e DRY_RUN=true approvabot
```

Run one container per event from CI or a scheduler. Serialize jobs per PR. Remove `DRY_RUN` to publish. No checkout or inbound port is needed. For local Codex OAuth use Node 24, `npm ci` and `CODEX_AUTH=oauth PROVIDERS=codex DRY_RUN=true node portable/run.mjs` with the same GitHub environment.

## GitHub App

Keep the existing [Vercel setup](../README.md#running-your-own). Setting `PROVIDERS=claude,codex` opts into this advisory diff engine instead of the sandbox and its check runs. Configure API keys or WIF for both providers. Vercel supplies the deployment identity for WIF. Subscribe existing Apps to pull request review comments to process replies. Leave PROVIDERS unset to retain the original Claude sandbox.

## Costs

The software is open source. Actions runs consume runner time, including reruns. Standard GitHub-hosted runners in public repositories are free. Private repositories draw on included minutes and may incur charges. You pay for your own infrastructure and provider usage under your plan. See [GitHub Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions). No paid managed plan is required.

## Ordered credential profiles

Each comma-separated entry accepts a provider, optional authentication method and optional uppercase suffix. A bare provider retains its existing environment settings. Explicit methods override them. The following order tries two Claude keys, a Claude federation rule, an OpenAI organization key, a second OpenAI federation identity and finally the local Codex CLI.

```yaml
with:
  providers: claude:api:PRIMARY,claude:api:SECONDARY,claude:wif,codex:api:ORG,codex:wif:TEAM,codex:oauth
```

Supply `ANTHROPIC_API_KEY_PRIMARY`, `ANTHROPIC_API_KEY_SECONDARY`, unsuffixed Claude WIF variables, `OPENAI_API_KEY_ORG`, `OPENAI_IDENTITY_PROVIDER_ID_TEAM`, `OPENAI_SERVICE_ACCOUNT_ID_TEAM` and `OPENAI_AUDIENCE_TEAM`. Optional OpenAI routing headers use `OPENAI_ORGANIZATION_ORG` and `OPENAI_PROJECT_ORG` for the ORG key. Apply the same suffix to every variable belonging to a named credential, including `CLAUDE_CODE_OAUTH_TOKEN` for Claude OAuth. Codex OAuth uses one signed-in CLI per host. Omit it on ephemeral runners. Use only credentials authorized for this repository and workload. Never put key material in the order string.

There are at most 12 distinct slots. An exhausted slot advances immediately. An invalid credential, failed trust exchange or malformed result stops the review. Published attribution shows the provider only.

## Counting reviews with the installed App

Set `APPROVABOT_REVIEW_REPOS` to exact comma-separated repository names and `APPROVABOT_REVIEW_ORDER` to e.g. `claude:wif,codex:wif`. Leave `PROVIDERS` unset. The App submits the required check and review with an installation client. Only [material regressions with change evidence](stacks.md#verifying-findings-and-handling-follow-ups) and outstanding blockers prevent approval after a complete review. Unlisted repositories retain the Claude sandbox. Set `APPROVABOT_AUTO_MERGE_REPOS` separately to allow the App to request native auto-merge on protected branches with required checks. No user token is used for this path. Existing manual auto-merge requests are left alone. Disable personal merge scripts separately.

While the App is installed, use the Action in manual preview mode to test credentials without sending duplicate reviews.

## Installation defaults

Use `*` for all installed repositories, `owner/*` for one account or a comma-separated list of repositories. Add `!owner/repository` for an exception. Exclusions win. Set these on the App deployment, never in pull request files.

- `APPROVABOT_REVIEW_REPOS=*` selects verified diff reviews.
- `APPROVABOT_REVIEW_ORDER=claude:wif,codex:wif,gemini:gateway` tries each provider in order after a confirmed quota or rate limit.
- `APPROVABOT_AUTO_MERGE_REPOS=*,!owner/reviewer` lets the installed App request native auto-merge on eligible repositories except the reviewer itself. Repositories still need squash, auto-merge, a ruleset requiring the ApprovaBot check from this App and a ruleset that requires fresh approval after pushes.

The App uses its installation client for reviews, replies and native merge requests. Inference credentials never grant GitHub permissions. The person who triggers a review can still appear as the initiating actor. Existing personal merge requests remain owned by the person who queued them.

## OAuth on a trusted workstation

Run `npm run review:local -- https://github.com/owner/repo/pull/123` after signing in with the official Claude, Codex and GitHub CLIs. This command only previews. It tries Claude Code then Codex using their native logins. If the linked project has a Vercel OIDC token it can also try Gemini. Override the order with `PROVIDERS`. This local command never copies personal login files into Actions or a Vercel deployment.

## Gemini

- `gemini:gateway` uses the Vercel project identity for AI Gateway. Default model `google/gemini-2.5-flash-lite`. Supply `GEMINI_MODEL` without the provider prefix to change it.
- `gemini:api:TEAM` uses `GEMINI_API_KEY_TEAM` with the Gemini generateContent API.
- `gemini:wif:TEAM` exchanges the runner identity via Google Cloud STS. Set `GEMINI_WIF_PROVIDER_TEAM` to the full identity pool provider audience, `GEMINI_AUDIENCE_TEAM` to its permitted GitHub OIDC audience and `GEMINI_PROJECT_TEAM` to the Vertex AI project. Grant the federated principal only the required inference access.
- `gemini:oauth` uses Google Application Default Credentials on a trusted machine with `GEMINI_PROJECT`. Run `gcloud auth application-default login` for a local user identity. This is separate from a Gemini CLI session.

## Large changes

ApprovaBot verifies file and line counts and parses every hunk. For missing GitHub patches or comparisons beyond the file API limit, the mixed App uses an isolated bare Git repository with the exact merge base and head. The portable runner uses local Git. Neither path checks out the proposed code. The Git manifest and independent line statistics must agree. Binary changes are reviewed by path, mode, object identity and size. The model cannot interpret their bytes.

Text changes are divided into batches of up to 180,000 encoded bytes. Oversized files can span batches, including individual long lines. Up to three model calls run concurrently. Only a complete aggregate may publish. A failed batch or a changed comparison prevents a verdict. The reviewer can miss interactions across segments, and a split file's old thread stays open if the reviewer lacks sufficient context.

In production, connect a private Vercel Blob store through `BLOB_READ_WRITE_TOKEN` and configure the queue trigger in `vercel.json`. The App saves compressed diffs, thread decisions and findings in the private store between worker invocations. Queue messages carry a random checkpoint identifier. Workers process up to six batches per invocation and delete consumed checkpoints. Interrupted jobs can leave orphaned objects. The installation and provider credentials are never stored in a checkpoint. Without the store, reviews run within one invocation. Self-hosted runners need Git and enough runtime for the whole comparison.

There is no fixed batch-count ceiling. Memory, Git fetch time, provider context and quota, repository access, GitHub output limits and worker availability still constrain jobs. See [stacked pull requests](stacks.md) for layer review and merge options.

### Check ownership

The hosted App elects one reviewer per comparison. Waiting deliveries use **ApprovaBot queue**. Require **ApprovaBot** from the installed App in the branch ruleset. Only the elected reviewer promotes its check to that name. It answers pending maintainer replies together.

ApprovaBot can rebuild missing additions and deletions from the exact Git blob GitHub lists for that file. It checks the blob identity, byte count, text encoding and line counts. If coverage still fails, the check explains the gap. No findings are published or replayed from past checks.

Set `APPROVABOT_APP_ONLY_OWNER` to a personal account login to cancel owner-initiated auto-merge requests in that account's eligible same-repository PRs where App auto-merge is enabled. This includes requests made manually. Cancellation is asynchronous and cannot prevent a merge that has already completed. Other maintainers' requests are left alone.

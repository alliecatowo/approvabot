import type { App } from "octokit";
import { claudeAccessToken } from "./anthropic.js";
import { disableAutoMerge, enableAutoMerge } from "./automerge.js";
import { parsePatch } from "./diff.js";
import { cleanBody, commentBody, isImportant, reviewBody, sortFindings, titleOf, type Stats } from "./render.js";
import { reviewInSandbox, type Finding } from "./sandbox.js";

export const CHECK_NAME = "ApprovaBot";
type Octokit = import("octokit").Octokit;

export interface ReviewRequest {
  app: App;
  installationId: number;
  slug: string;
  owner: string;
  repo: string;
  pull: number;
  trigger: string;
  deadlineMs: number;
  log?: (msg: string, extra?: Record<string, unknown>) => void;
}

export async function runReview(req: ReviewRequest) {
  const { owner, repo, pull } = req;
  // Logins are built from the bare app slug, even if it was configured as "<slug>[bot]".
  const slug = req.slug.replace(/\[bot\]$/, "");
  const log = req.log ?? (() => {});
  const octokit = await req.app.getInstallationOctokit(req.installationId);
  const { data: pr } = await octokit.rest.pulls.get({ owner, repo, pull_number: pull });
  if (pr.state !== "open" || pr.head.repo?.full_name !== pr.base.repo.full_name) return { status: "skipped" as const };
  const headSha = pr.head.sha;

  const { data: check } = await octokit.rest.checks.create({
    owner, repo, name: CHECK_NAME, head_sha: headSha, status: "in_progress",
    output: { title: "Reviewing…", summary: `Claude Code is reviewing this pull request (triggered by ${req.trigger}).` },
  });
  const complete = (conclusion: "success" | "neutral", title: string, summary: string) =>
    octokit.rest.checks.update({ owner, repo, check_run_id: Number(check.id), status: "completed", conclusion, output: { title, summary } });

  // Set once the review is on the PR, so a later failure isn't reported as "nothing submitted".
  let submitted: { event: "APPROVE" | "REQUEST_CHANGES"; findings: number } | undefined;
  try {
    const [{ data: compare }, files, readToken, claudeToken] = await Promise.all([
      octokit.rest.repos.compareCommitsWithBasehead({ owner, repo, basehead: `${pr.base.sha}...${headSha}`, per_page: 1 }),
      octokit.paginate(octokit.rest.pulls.listFiles, { owner, repo, pull_number: pull, per_page: 100 }),
      // Read-only, this repository only, expires within the hour: all the sandbox needs to clone.
      req.app.octokit.rest.apps
        .createInstallationAccessToken({ installation_id: req.installationId, repositories: [repo], permissions: { contents: "read" } })
        .then((r) => r.data.token),
      claudeAccessToken(),
    ]);

    await dismissStaleApprovals(octokit, owner, repo, pull, slug, log);
    const open = await openBotThreads(octokit, owner, repo, pull, slug);
    const result = await reviewInSandbox({
      repoUrl: `https://github.com/${owner}/${repo}.git`,
      readToken,
      headSha,
      baseSha: compare.merge_base_commit.sha,
      claudeToken,
      deadlineMs: req.deadlineMs,
      openComments: open.map((c) => `${c.path}:${c.line} ${c.title}`),
    });

    const stats: Stats = {
      headSha, files: files.length,
      additions: files.reduce((n, f) => n + f.additions, 0), deletions: files.reduce((n, f) => n + f.deletions, 0),
    };
    // Earlier comments are either still a problem (and keep blocking if important) or fixed
    // (and the bot resolves them, visibly). Nothing drops out silently.
    const stillOpen = new Set(result.still_open);
    const persisting = open.filter((_, i) => stillOpen.has(i + 1));
    const fixed = open.filter((_, i) => !stillOpen.has(i + 1));
    const findings = sortFindings(result.findings);
    const event = verdict(findings, persisting);
    const blocking = findings.filter((f) => f.severity === "important").length + persisting.filter((c) => c.important).length;

    const anchors = new Map(files.map((f) => [f.filename, parsePatch(f.patch).right]));
    const inline = findings.filter((f) => anchors.get(f.path)?.has(f.line));
    const inBody = findings.filter((f) => !inline.includes(f));

    const { data: latest } = await octokit.rest.pulls.get({ owner, repo, pull_number: pull });
    if (latest.head.sha !== headSha) {
      await complete("neutral", "Superseded by a newer push", result.summary);
      return { status: "superseded" as const };
    }

    const base = { owner, repo, pull_number: pull, commit_id: headSha, event };
    const persistingImportant = persisting.filter((c) => c.important);
    const body = findings.length || persistingImportant.length
      ? reviewBody(result, findings, inBody, stats, persistingImportant)
      : cleanBody(stats);
    const comments = inline.map((f) => ({ path: f.path, line: f.line, side: "RIGHT" as const, body: commentBody(f) }));
    const is422 = (err: unknown) => (err as { status?: number }).status === 422;
    const target = { owner, repo, nodeId: latest.node_id, baseRef: latest.base.ref, headSha };
    // Approving: let GitHub merge once the branch's rules pass (turned on before the approval,
    // while the PR can't merge yet). Requesting changes: take back auto-merge ApprovaBot turned on.
    const armed = event === "APPROVE" && !latest.auto_merge && (await enableAutoMerge(octokit, target, log));
    if (event === "REQUEST_CHANGES" && latest.auto_merge?.enabled_by?.login === `${slug}[bot]`) {
      await disableAutoMerge(octokit, latest.node_id, log);
    }
    try {
      await octokit.rest.pulls.createReview({ ...base, body, comments }).catch(async (err: unknown) => {
        // GitHub rejects the whole review if it can't place one comment, so retry with every finding
        // in the body. The verdict stands: only nits and pre-existing bugs can be in an approval.
        if (!is422(err) || !comments.length) throw err;
        await octokit.rest.pulls.createReview({ ...base, body: reviewBody(result, findings, findings, stats, persistingImportant) });
      });
    } catch (err) {
      if (armed) await disableAutoMerge(octokit, latest.node_id, log);
      if (!is422(err)) throw err;
      throw new Error(`GitHub rejected the ${event} review: ${(err as Error).message}`);
    }
    submitted = { event, findings: findings.length };
    // A push can land between the check above and the review: then this approval is of an
    // older commit, so withdraw it (the newer push gets its own review).
    if (event === "APPROVE") await dismissStaleApprovals(octokit, owner, repo, pull, slug, log);
    await resolveFixed(octokit, owner, repo, pull, fixed, headSha, log);

    const title = event === "APPROVE"
      ? findings.length ? `Approved with ${findings.length} minor note${findings.length === 1 ? "" : "s"}` : "Approved: no issues found"
      : `Changes requested: ${blocking} important issue${blocking === 1 ? "" : "s"}`;
    await complete(event === "APPROVE" ? "success" : "neutral", title, result.summary || title);
    log("reviewed", { event, autoMerge: armed, findings: findings.length, blocking, inline: inline.length, open: open.length, resolved: fixed.length, costUsd: result.costUsd, report: result.report?.slice(0, 3000) });
    return { status: "reviewed" as const, findings: findings.length };
  } catch (err) {
    const reason = String((err as Error)?.message ?? err).slice(0, 1000);
    log("review error", { error: reason, submitted: submitted?.event });
    if (submitted) {
      const what = submitted.event === "APPROVE" ? "Approved" : "Changes requested";
      await complete("neutral", `${what}, but cleanup failed`, `${reason}\n\nThe review was submitted, but a step after it failed. Comment \`@approvabot review\` to run it again.`).catch(() => {});
      return { status: "reviewed" as const, findings: submitted.findings };
    }
    await complete("neutral", "Review did not complete", `${reason}\n\nNo review was submitted, so nothing was approved. Comment \`@approvabot review\` to try again.`).catch(() => {});
    return { status: "errored" as const, reason };
  }
}

const THREADS = `query($owner:String!,$repo:String!,$pr:Int!,$after:String){repository(owner:$owner,name:$repo){pullRequest(number:$pr){
  reviewThreads(first:100,after:$after){pageInfo{hasNextPage endCursor} nodes{id isResolved path line originalLine comments(first:1){nodes{databaseId author{login} body}}}}}}}`;

export interface OpenThread { id: string; commentId: number; path: string; line: number | string; title: string; important: boolean }

/** The bot's own unresolved review threads. */
async function openBotThreads(octokit: Octokit, owner: string, repo: string, pr: number, slug: string): Promise<OpenThread[]> {
  type Thread = { id: string; isResolved: boolean; path: string; line: number | null; originalLine: number | null; comments: { nodes: Array<{ databaseId: number; author: { login: string } | null; body: string }> } };
  type Page = { repository: { pullRequest: { reviewThreads: { pageInfo: { hasNextPage: boolean; endCursor: string | null }; nodes: Thread[] } } } };
  const open: OpenThread[] = [];
  let after: string | null = null;
  do {
    const data: Page = await octokit.graphql(THREADS, { owner, repo, pr, after });
    const page = data.repository.pullRequest.reviewThreads;
    for (const t of page.nodes) {
      const first = t.comments.nodes[0];
      const title = first && first.author?.login === slug ? titleOf(first.body) : null;
      if (!t.isResolved && title) {
        open.push({ id: t.id, commentId: first.databaseId, path: t.path, line: t.line ?? t.originalLine ?? "?", title, important: isImportant(first.body) });
      }
    }
    after = page.pageInfo.hasNextPage ? page.pageInfo.endCursor : null;
  } while (after);
  return open;
}

/** Resolve the bot's own threads that the new review found fixed, saying so in the thread. */
async function resolveFixed(octokit: Octokit, owner: string, repo: string, pull: number, fixed: OpenThread[], headSha: string, log: NonNullable<ReviewRequest["log"]>) {
  for (const t of fixed) {
    try {
      await octokit.rest.pulls.createReplyForReviewComment({ owner, repo, pull_number: pull, comment_id: t.commentId, body: `Looks fixed at \`${headSha.slice(0, 7)}\`, so ApprovaBot resolved this. Reopen it if not.` });
      await octokit.graphql(`mutation($id:ID!){resolveReviewThread(input:{threadId:$id}){thread{isResolved}}}`, { id: t.id });
    } catch (err) {
      log("could not resolve thread", { thread: t.id, status: (err as { status?: number }).status });
    }
  }
}

/**
 * APPROVE only when this review found nothing important and no earlier important comment is
 * still a problem. Errors never reach here, so they never approve.
 */
export function verdict(findings: Finding[], persisting: Array<{ important: boolean }> = []): "APPROVE" | "REQUEST_CHANGES" {
  return findings.some((f) => f.severity === "important") || persisting.some((c) => c.important) ? "REQUEST_CHANGES" : "APPROVE";
}

/**
 * Withdraw this bot's approvals of earlier commits, so an approval never outlives the code
 * it approved, even where the repository doesn't dismiss stale approvals itself.
 */
async function dismissStaleApprovals(octokit: Octokit, owner: string, repo: string, pull: number, slug: string, log: NonNullable<ReviewRequest["log"]>) {
  // Compare with the PR's head now, not this run's commit: an older run must never dismiss
  // an approval of a newer push.
  const { data: current } = await octokit.rest.pulls.get({ owner, repo, pull_number: pull });
  const headSha = current.head.sha;
  const reviews = await octokit.paginate(octokit.rest.pulls.listReviews, { owner, repo, pull_number: pull, per_page: 100 });
  for (const r of reviews) {
    // REST names the bot "<slug>[bot]"; GraphQL uses the bare slug.
    if (r.user?.login !== `${slug}[bot]` || r.state !== "APPROVED" || r.commit_id === headSha) continue;
    await octokit.rest.pulls
      .dismissReview({ owner, repo, pull_number: pull, review_id: Number(r.id), message: "New commits were pushed; ApprovaBot is reviewing them again.", event: "DISMISS" })
      .catch((err: unknown) => log("could not dismiss stale approval", { review: r.id, status: (err as { status?: number }).status }));
  }
}

export type { Finding };

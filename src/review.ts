import type { App } from "octokit";
import { claudeAccessToken } from "./anthropic.js";
import { parsePatch } from "./diff.js";
import { cleanBody, commentBody, reviewBody, sortFindings, titleOf, type Stats } from "./render.js";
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

    await dismissStaleApprovals(octokit, owner, repo, pull, req.slug, headSha, log);
    const open = await openBotComments(octokit, owner, repo, pull, req.slug);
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
    // Trust "already open" only where the bot really has an open comment on that file.
    const openPaths = new Set(open.map((c) => c.path));
    const all = sortFindings(result.findings).map((f) => ({ ...f, already_open: Boolean(f.already_open && openPaths.has(f.path)) }));
    // The verdict counts every important finding in this review, including ones already
    // commented on; only new findings are posted again.
    const blocking = all.filter((f) => f.severity === "important");
    const findings = all.filter((f) => !f.already_open);
    const event = verdict(all);

    const anchors = new Map(files.map((f) => [f.filename, parsePatch(f.patch).right]));
    const inline = findings.filter((f) => anchors.get(f.path)?.has(f.line));
    const inBody = findings.filter((f) => !inline.includes(f));

    const { data: latest } = await octokit.rest.pulls.get({ owner, repo, pull_number: pull });
    if (latest.head.sha !== headSha) {
      await complete("neutral", "Superseded by a newer push", result.summary);
      return { status: "superseded" as const };
    }

    const base = { owner, repo, pull_number: pull, commit_id: headSha, event };
    const body = findings.length || blocking.length
      ? reviewBody(result, findings, inBody, stats, blocking.filter((f) => f.already_open))
      : cleanBody(stats);
    const comments = inline.map((f) => ({ path: f.path, line: f.line, side: "RIGHT" as const, body: commentBody(f) }));
    try {
      await octokit.rest.pulls.createReview({ ...base, body, comments });
    } catch (err) {
      // GitHub rejects the whole review if it can't place one comment; keep every finding in the body instead.
      if ((err as { status?: number }).status !== 422 || !comments.length) throw err;
      await octokit.rest.pulls.createReview({ ...base, body: reviewBody(result, findings, findings, stats, blocking.filter((f) => f.already_open)) });
    }

    const title = event === "APPROVE"
      ? findings.length ? `Approved with ${findings.length} minor note${findings.length === 1 ? "" : "s"}` : "Approved: no issues found"
      : `Changes requested: ${blocking.length} important issue${blocking.length === 1 ? "" : "s"}`;
    await complete(event === "APPROVE" ? "success" : "neutral", title, result.summary || title);
    log("reviewed", { event, findings: findings.length, blocking: blocking.length, inline: inline.length, open: open.length, costUsd: result.costUsd, report: result.report?.slice(0, 3000) });
    return { status: "reviewed" as const, findings: findings.length };
  } catch (err) {
    const reason = String((err as Error)?.message ?? err).slice(0, 1000);
    log("review error", { error: reason });
    await complete("neutral", "Review did not complete", `${reason}\n\nThis check is advisory and never blocks merging. Comment \`@approvabot review\` to try again.`).catch(() => {});
    return { status: "errored" as const, reason };
  }
}

const THREADS = `query($owner:String!,$repo:String!,$pr:Int!){repository(owner:$owner,name:$repo){pullRequest(number:$pr){
  reviewThreads(first:100){nodes{isResolved path line originalLine comments(first:1){nodes{author{login} body}}}}}}}`;

/** The bot's own unresolved review comments, so a re-run doesn't repeat what is already on the PR. */
async function openBotComments(octokit: Octokit, owner: string, repo: string, pr: number, slug: string) {
  type Thread = { isResolved: boolean; path: string; line: number | null; originalLine: number | null; comments: { nodes: Array<{ author: { login: string } | null; body: string }> } };
  const data: { repository: { pullRequest: { reviewThreads: { nodes: Thread[] } } } } = await octokit.graphql(THREADS, { owner, repo, pr });
  const open: Array<{ path: string; line: number | string; title: string }> = [];
  for (const t of data.repository.pullRequest.reviewThreads.nodes) {
    const first = t.comments.nodes[0];
    const title = first && first.author?.login === slug ? titleOf(first.body) : null;
    if (!t.isResolved && title) open.push({ path: t.path, line: t.line ?? t.originalLine ?? "?", title });
  }
  return open;
}

/** APPROVE only when this review found nothing important. Errors never reach here, so they never approve. */
export function verdict(findings: Finding[]): "APPROVE" | "REQUEST_CHANGES" {
  return findings.some((f) => f.severity === "important") ? "REQUEST_CHANGES" : "APPROVE";
}

/**
 * Withdraw this bot's approvals of earlier commits, so an approval never outlives the code
 * it approved, even where the repository doesn't dismiss stale approvals itself.
 */
async function dismissStaleApprovals(octokit: Octokit, owner: string, repo: string, pull: number, slug: string, headSha: string, log: NonNullable<ReviewRequest["log"]>) {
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

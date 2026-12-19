import type { App } from "octokit";
import { claudeAccessToken } from "./anthropic.js";
import { parsePatch } from "./diff.js";
import { leaderOf } from "./lock.js";
import { cleanBody, commentBody, reviewBody, sortFindings, titleOf, type Stats } from "./render.js";
import { reviewInSandbox, type Finding } from "./sandbox.js";

export const CHECK_NAME = "ApprovaBot";
/** An in-progress check run older than this belongs to a run that died; it no longer holds the commit. */
const STALE_RUN_MS = 15 * 60 * 1000;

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

  // Another delivery for this same commit may already be reviewing it (a push and an
  // `@approvabot review` comment often arrive together). Only the oldest run goes on.
  const yieldTo = async () => {
    const runs = await octokit
      .paginate(octokit.rest.checks.listForRef, { owner, repo, ref: headSha, check_name: CHECK_NAME, filter: "all", per_page: 100 })
      .catch(() => []);
    const leader = leaderOf(runs, req.slug, Date.now(), STALE_RUN_MS);
    return leader !== null && leader !== Number(check.id) ? leader : null;
  };
  const duplicate = async (leader: number) => {
    log("duplicate", { headSha, leader });
    await complete("neutral", "Already being reviewed", `Another ApprovaBot run is reviewing \`${headSha.slice(0, 7)}\` (check run ${leader}); its review is the one that counts.`).catch(() => {});
    return { status: "duplicate" as const };
  };
  const first = await yieldTo();
  if (first !== null) return duplicate(first);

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

    const open = await openBotComments(octokit, owner, repo, pull, req.slug);
    const result = await reviewInSandbox({
      repoUrl: `https://github.com/${owner}/${repo}.git`,
      readToken,
      headSha,
      baseSha: compare.merge_base_commit.sha,
      claudeToken,
      deadlineMs: req.deadlineMs,
      openComments: open,
    });

    const stats: Stats = {
      headSha, files: files.length,
      additions: files.reduce((n, f) => n + f.additions, 0), deletions: files.reduce((n, f) => n + f.deletions, 0),
    };
    const findings = sortFindings(result.findings);

    const anchors = new Map(files.map((f) => [f.filename, parsePatch(f.patch).right]));
    const inline = findings.filter((f) => anchors.get(f.path)?.has(f.line));
    const inBody = findings.filter((f) => !inline.includes(f));

    const { data: latest } = await octokit.rest.pulls.get({ owner, repo, pull_number: pull });
    if (latest.head.sha !== headSha) {
      await complete("neutral", "Superseded by a newer push", result.summary);
      return { status: "superseded" as const };
    }
    // Checked again in case the first listing missed a run created at the same moment.
    const later = await yieldTo();
    if (later !== null) return duplicate(later);

    const base = { owner, repo, pull_number: pull, commit_id: headSha, event: "COMMENT" as const };
    if (findings.length) {
      const comments = inline.map((f) => ({ path: f.path, line: f.line, side: "RIGHT" as const, body: commentBody(f) }));
      try {
        await octokit.rest.pulls.createReview({ ...base, body: reviewBody(result, findings, inBody, stats), comments });
      } catch (err) {
        // GitHub rejects the whole review if it can't place one comment; keep every finding in the body instead.
        if ((err as { status?: number }).status !== 422) throw err;
        await octokit.rest.pulls.createReview({ ...base, body: reviewBody(result, findings, findings, stats) });
      }
    } else if (open.length === 0) {
      await octokit.rest.pulls.createReview({ ...base, body: cleanBody(stats) });
    }

    const title = findings.length
      ? `${findings.length} issue${findings.length === 1 ? "" : "s"}`
      : open.length ? `No new issues; ${open.length} earlier comment${open.length === 1 ? "" : "s"} still open` : "No issues found";
    await complete(findings.length || open.length ? "neutral" : "success", title, result.summary || title);
    log("reviewed", { findings: findings.length, inline: inline.length, open: open.length, costUsd: result.costUsd, report: result.report?.slice(0, 3000) });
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
async function openBotComments(octokit: Awaited<ReturnType<App["getInstallationOctokit"]>>, owner: string, repo: string, pr: number, slug: string) {
  type Thread = { isResolved: boolean; path: string; line: number | null; originalLine: number | null; comments: { nodes: Array<{ author: { login: string } | null; body: string }> } };
  const data: { repository: { pullRequest: { reviewThreads: { nodes: Thread[] } } } } = await octokit.graphql(THREADS, { owner, repo, pr });
  const open: string[] = [];
  for (const t of data.repository.pullRequest.reviewThreads.nodes) {
    const first = t.comments.nodes[0];
    const title = first && first.author?.login === slug ? titleOf(first.body) : null;
    if (!t.isResolved && title) open.push(`${t.path}:${t.line ?? t.originalLine ?? "?"} ${title}`);
  }
  return open;
}

export type { Finding };

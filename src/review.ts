import type { Octokit } from "octokit";
import { CONFIG_PATH, parseConfig, resolveModel, resolveOrchestrator } from "./config.js";
import { planContext, type PrFile } from "./context.js";
import { parsePatch, type Anchors } from "./diff.js";
import { addUsage, mergeFindings, reviewWithClaude, ReviewError, type ReviewOutput, type Usage } from "./claude.js";
import { buildFilesBlock, buildTaskBlock } from "./prompt.js";
import {
  checkSummary, cleanBody, extractFingerprints, extractTitle, fingerprint, isCleanBody, prepareFindings, reviewBody, type ReviewStats,
} from "./render.js";

export const CHECK_NAME = "ApprovaBot";
const STALE_RUN_MS = 6 * 60_000;
const GUIDANCE_FILES = ["CLAUDE.md", "AGENTS.md", ".github/approvabot.md"];

export interface ReviewRequest {
  octokit: Octokit;
  appId: number;
  /** The App's slug; its user is `${slug}[bot]`. */
  slug: string;
  owner: string;
  repo: string;
  pull: number;
  /** Re-run even if this commit already has a review (comment or check re-request). */
  force: boolean;
  trigger: string;
  deadlineMs: number;
  log?: (msg: string, extra?: Record<string, unknown>) => void;
}

export type ReviewOutcome =
  | { status: "skipped"; reason: string }
  | { status: "reviewed"; findings: number; posted: "findings" | "clean" | "none"; checkRunId: number }
  | { status: "errored"; reason: string; checkRunId: number };

export async function runReview(req: ReviewRequest): Promise<ReviewOutcome> {
  const { octokit, owner, repo, pull } = req;
  const log = req.log ?? (() => {});
  const botLogins = new Set([`${req.slug}[bot]`, req.slug]); // REST uses "slug[bot]", GraphQL plain "slug"
  const { data: pr } = await octokit.rest.pulls.get({ owner, repo, pull_number: pull });

  if (pr.state !== "open") return { status: "skipped", reason: "pull request is not open" };
  if (pr.head.repo?.full_name !== pr.base.repo.full_name) {
    return { status: "skipped", reason: "pull requests from forks are not reviewed yet" };
  }

  const configText = await readFile(octokit, owner, repo, CONFIG_PATH, pr.base.ref);
  const { config, warning } = parseConfig(configText);
  if (!config.enabled) return { status: "skipped", reason: `disabled in ${CONFIG_PATH}` };
  if (pr.draft && !config.review_drafts && !req.force) return { status: "skipped", reason: "draft pull request" };

  const headSha = pr.head.sha;
  if (!req.force) {
    const { data: runs } = await octokit.rest.checks.listForRef({ owner, repo, ref: headSha, check_name: CHECK_NAME, app_id: req.appId });
    const live = runs.check_runs.find((r) => r.status === "completed" || Date.now() - Date.parse(r.started_at ?? "") < STALE_RUN_MS);
    if (live) return { status: "skipped", reason: `commit already reviewed (check run ${live.id})` };
  }

  const { data: check } = await octokit.rest.checks.create({
    owner, repo, name: CHECK_NAME, head_sha: headSha, status: "in_progress",
    output: { title: "Reviewing…", summary: `Triggered by ${req.trigger}.` },
  });
  const checkRunId = Number(check.id);
  const complete = (conclusion: "success" | "neutral", output: { title: string; summary: string; text?: string }) =>
    octokit.rest.checks.update({ owner, repo, check_run_id: checkRunId, status: "completed", conclusion, output });

  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), Math.max(10_000, req.deadlineMs - Date.now()));
  try {
    const files = (await octokit.paginate(octokit.rest.pulls.listFiles, { owner, repo, pull_number: pull, per_page: 100 })) as PrFile[];
    const model = resolveModel(config);
    const plan = await planContext(files, {
      budgetTokens: config.max_context_tokens,
      maxChunks: config.max_reviewers,
      ignore: config.ignore,
      fetchContent: (path) => readFile(octokit, owner, repo, path, headSha),
    });
    // Bin-packing can overshoot the reviewer cap; report what doesn't fit instead of failing.
    const chunks = plan.chunks.slice(0, config.max_reviewers);
    for (const extra of plan.chunks.slice(config.max_reviewers)) {
      for (const f of extra) plan.skipped.push({ path: f.path, reason: "over the review budget" });
    }
    const reviewed = chunks.flat();
    const stats: ReviewStats = {
      headSha, model, reviewedFiles: reviewed.length, totalFiles: files.length,
      additions: files.reduce((n, f) => n + f.additions, 0), deletions: files.reduce((n, f) => n + f.deletions, 0),
    };
    if (reviewed.length === 0) {
      await complete("success", { title: "Nothing to review", summary: "Every changed file is generated, vendored, a lockfile or binary." });
      return { status: "reviewed", findings: 0, posted: "none", checkRunId };
    }

    const [previous, guidance] = await Promise.all([
      previousFindings(octokit, owner, repo, pull, botLogins),
      Promise.all(GUIDANCE_FILES.map(async (path) => ({ path, text: await readFile(octokit, owner, repo, path, pr.base.ref) }))),
    ]);
    const guidanceFound = guidance.filter((g): g is { path: string; text: string } => !!g.text);

    const taskFor = (i: number) =>
      buildTaskBlock({
        title: pr.title, body: pr.body, baseRef: pr.base.ref, headSha, plan,
        instructions: config.instructions, previous: previous.items, maxFindings: config.max_findings, guidance: guidanceFound,
        part: chunks.length > 1
          ? { index: i + 1, count: chunks.length, otherFiles: reviewed.filter((f) => !chunks[i]!.includes(f)).map((f) => f.path) }
          : undefined,
      });
    const results = await Promise.all(
      chunks.map((chunk, i) =>
        reviewWithClaude({
          model, effort: config.effort, filesBlock: buildFilesBlock(chunk), taskBlock: taskFor(i), signal: abort.signal,
          // Caching pays off on re-runs of normal PRs; on split PRs the write premium costs more than it saves.
          cache: chunks.length === 1,
        }),
      ),
    );

    let output: ReviewOutput;
    let usage: Usage = results.map((r) => r.usage).reduce(addUsage);
    if (results.length === 1) {
      output = results[0]!.output;
    } else {
      const candidates = results.flatMap((r) => r.output.findings);
      const orchestrator = resolveOrchestrator(config);
      if (orchestrator && candidates.length > 0) {
        const merged = await mergeFindings({
          model: orchestrator, prTitle: pr.title, summaries: results.map((r) => r.output.summary),
          findings: candidates, maxFindings: config.max_findings, signal: abort.signal,
        });
        output = merged.output;
        usage = addUsage(usage, merged.usage);
      } else {
        output = { summary: results.map((r) => r.output.summary).join(" "), findings: candidates };
      }
    }
    stats.model = usage.model;

    const anchors = new Map<string, Anchors>(files.map((f) => [f.filename, parsePatch(f.patch)]));
    const rendered = prepareFindings(output, anchors, previous.fingerprints, config.max_findings);
    const summary = checkSummary({ rendered, output, reviewedFiles: reviewed.length, totalFiles: files.length, skipped: plan.skipped, usage, configWarning: warning });

    // Don't post for a commit that is no longer the head: the newer push has its own run.
    const { data: latest } = await octokit.rest.pulls.get({ owner, repo, pull_number: pull });
    if (latest.head.sha !== headSha) {
      await complete("neutral", { title: "Superseded by a newer push", summary: summary.summary, text: summary.text });
      return { status: "reviewed", findings: rendered.kept.length, posted: "none", checkRunId };
    }

    let posted: "findings" | "clean" | "none" = "none";
    if (rendered.kept.length > 0) {
      await postReview(octokit, { owner, repo, pull, headSha }, reviewBody({ output, rendered, stats }), rendered.comments, () =>
        reviewBody({ output, rendered, stats, allInBody: true }),
      );
      posted = "findings";
    } else if (rendered.duplicates === 0 && previous.fingerprints.size === 0 && !previous.lastReviewWasClean) {
      // A clean PR gets a one-line review, so silence never means the bot didn't run.
      await postReview(octokit, { owner, repo, pull, headSha }, cleanBody(stats), [], () => cleanBody(stats));
      posted = "clean";
    }
    // Earlier findings still open on the PR keep the check neutral, so a re-run never reads as "all clear".
    const stillOpen = previous.fingerprints.size;
    if (!rendered.kept.length && stillOpen) {
      summary.title = `No new issues; ${stillOpen} earlier finding${stillOpen === 1 ? "" : "s"} still open`;
    }
    await complete(rendered.kept.length || stillOpen ? "neutral" : "success", summary);
    log("reviewed", { findings: rendered.kept.length, duplicates: rendered.duplicates, chunks: chunks.length, cost: usage.costUsd, model: usage.model });
    return { status: "reviewed", findings: rendered.kept.length, posted, checkRunId };
  } catch (err) {
    const reason = explain(err, abort.signal.aborted);
    log("review error", { error: String(err), request_id: (err as { requestID?: string }).requestID });
    await complete("neutral", { title: "Review did not complete", summary: `${reason}\n\nThis check is advisory and never blocks merging.` }).catch(() => {});
    return { status: "errored", reason, checkRunId };
  } finally {
    clearTimeout(timer);
  }
}

function explain(err: unknown, timedOut: boolean): string {
  if (err instanceof ReviewError) return err.message;
  if (timedOut) return "The review did not finish in time. Comment `@approvabot review` to try again.";
  const status = (err as { status?: number }).status;
  if (status === 529 || status === 503) return "Claude was overloaded and the retries ran out. Comment `@approvabot review` to try again.";
  if (status === 429) return "The Anthropic API rate limit was hit. Comment `@approvabot review` to try again later.";
  if (status === 401) {
    return "Anthropic rejected the credentials. With Workload Identity Federation, check that the federation rule matches this deployment's Vercel OIDC token; otherwise check ANTHROPIC_API_KEY in Vercel.";
  }
  if (status === 403) return "GitHub refused an API call: the App may be missing a permission on this repository.";
  return `The review failed: ${(err as Error)?.message ?? String(err)}`.slice(0, 1000);
}

async function postReview(
  octokit: Octokit,
  where: { owner: string; repo: string; pull: number; headSha: string },
  body: string,
  comments: Array<{ path: string; line: number; side: "RIGHT" | "LEFT"; start_line?: number; start_side?: "RIGHT"; body: string }>,
  bodyOnly: () => string,
) {
  const base = { owner: where.owner, repo: where.repo, pull_number: where.pull, commit_id: where.headSha, event: "COMMENT" as const };
  try {
    await octokit.rest.pulls.createReview({ ...base, body, comments });
  } catch (err) {
    // GitHub rejects the whole review if one comment's line can't be resolved; keep every finding in the body instead.
    if ((err as { status?: number }).status !== 422 || comments.length === 0) throw err;
    await octokit.rest.pulls.createReview({ ...base, body: bodyOnly(), comments: [] });
  }
}

export async function readFile(octokit: Octokit, owner: string, repo: string, path: string, ref: string): Promise<string | null> {
  try {
    const res = await octokit.rest.repos.getContent({ owner, repo, path, ref, mediaType: { format: "raw" } });
    return typeof res.data === "string" ? res.data : null;
  } catch (err) {
    if ((err as { status?: number }).status === 404) return null;
    throw err;
  }
}

const THREADS_QUERY = `query($owner:String!,$repo:String!,$pr:Int!,$cursor:String){repository(owner:$owner,name:$repo){pullRequest(number:$pr){
  reviewThreads(first:100,after:$cursor){pageInfo{hasNextPage endCursor}nodes{isResolved path line originalLine comments(first:1){nodes{author{login} body}}}}}}}`;

interface ThreadsPage {
  repository: { pullRequest: { reviewThreads: {
    pageInfo: { hasNextPage: boolean; endCursor: string | null };
    nodes: Array<{ isResolved: boolean; path: string; line: number | null; originalLine: number | null; comments: { nodes: Array<{ author: { login: string } | null; body: string }> } }>;
  } } };
}

/** What the bot already said and is still open, so a new push doesn't repeat it. Resolved threads may be raised again. */
export async function previousFindings(octokit: Octokit, owner: string, repo: string, pull: number, botLogins: Set<string>) {
  const fingerprints = new Set<string>();
  const items: Array<{ path: string; line: number | null; title: string }> = [];
  let cursor: string | null = null;
  for (let page = 0; page < 10; page++) {
    const data: ThreadsPage = await octokit.graphql(THREADS_QUERY, { owner, repo, pr: pull, cursor });
    const threads = data.repository.pullRequest.reviewThreads;
    for (const t of threads.nodes) {
      const first = t.comments.nodes[0];
      if (t.isResolved || !first || !botLogins.has(first.author?.login ?? "")) continue;
      const fps = extractFingerprints(first.body);
      if (!fps.length) continue;
      fps.forEach((fp) => fingerprints.add(fp));
      const title = extractTitle(first.body);
      if (title) items.push({ path: t.path, line: t.line ?? t.originalLine, title });
    }
    if (!threads.pageInfo.hasNextPage) break;
    cursor = threads.pageInfo.endCursor;
  }
  // Findings that could only go in a review body have no thread; count them from the bot's latest review.
  const reviews = await octokit.paginate(octokit.rest.pulls.listReviews, { owner, repo, pull_number: pull, per_page: 100 });
  const mine = reviews.filter((r) => botLogins.has(r.user?.login ?? ""));
  const last = mine.at(-1);
  for (const m of (last?.body ?? "").matchAll(/^- \*\*[^*]+\*\* `([^`]+):(\d+)` — (.+?): .*<!-- approvabot:fp=([0-9a-f]{12}) -->$/gm)) {
    if (fingerprints.has(m[4]!)) continue;
    fingerprints.add(m[4]!);
    items.push({ path: m[1]!, line: Number(m[2]), title: m[3]! });
  }
  return { fingerprints, items: items.slice(-60), lastReviewWasClean: isCleanBody(last?.body) };
}

export { fingerprint };

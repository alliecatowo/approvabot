import type { Octokit } from "octokit";
import { CONFIG_PATH, parseConfig, resolveModel } from "./config.js";
import { planContext, type PrFile } from "./context.js";
import { parsePatch, type Anchors } from "./diff.js";
import { reviewWithClaude, ReviewError } from "./claude.js";
import { buildFilesBlock, buildTaskBlock } from "./prompt.js";
import { checkSummary, extractFingerprints, extractTitle, prepareFindings, reviewBody } from "./render.js";

export const CHECK_NAME = "ApprovaBot";
const STALE_RUN_MS = 6 * 60_000;

export interface ReviewRequest {
  octokit: Octokit;
  appId: number;
  botLogin: string;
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
  | { status: "reviewed"; findings: number; posted: boolean; checkRunId: number }
  | { status: "errored"; reason: string; checkRunId: number };

export async function runReview(req: ReviewRequest): Promise<ReviewOutcome> {
  const { octokit, owner, repo, pull } = req;
  const log = req.log ?? (() => {});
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
    const live = runs.check_runs.find(
      (r) => r.status === "completed" || Date.now() - Date.parse(r.started_at ?? "") < STALE_RUN_MS,
    );
    if (live) return { status: "skipped", reason: `commit already reviewed (check run ${live.id})` };
  }

  const { data: check } = await octokit.rest.checks.create({
    owner,
    repo,
    name: CHECK_NAME,
    head_sha: headSha,
    status: "in_progress",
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
      ignore: config.ignore,
      fetchContent: (path) => readFile(octokit, owner, repo, path, headSha),
    });
    if (plan.files.length === 0) {
      await complete("success", { title: "Nothing to review", summary: "Every changed file is generated, vendored, a lockfile or binary." });
      return { status: "reviewed", findings: 0, posted: false, checkRunId };
    }

    const previous = await previousFindings(octokit, owner, repo, pull, req.botLogin);
    const { output, usage } = await reviewWithClaude({
      model,
      effort: config.effort,
      filesBlock: buildFilesBlock(plan),
      taskBlock: buildTaskBlock({
        title: pr.title,
        body: pr.body,
        baseRef: pr.base.ref,
        headSha,
        plan,
        instructions: config.instructions,
        previous: previous.items,
        maxFindings: config.max_findings,
      }),
      signal: abort.signal,
    });

    const anchors = new Map<string, Anchors>(files.map((f) => [f.filename, parsePatch(f.patch)]));
    const rendered = prepareFindings(output, anchors, previous.fingerprints, config.max_findings);
    const summary = checkSummary({ rendered, output, reviewedFiles: plan.files.length, skipped: plan.skipped, usage, configWarning: warning });

    // Don't post a review for a commit that is no longer the head: a newer push has its own run.
    const { data: latest } = await octokit.rest.pulls.get({ owner, repo, pull_number: pull });
    if (latest.head.sha !== headSha) {
      await complete("neutral", { title: "Superseded by a newer push", summary: summary.summary, text: summary.text });
      return { status: "reviewed", findings: rendered.kept.length, posted: false, checkRunId };
    }

    let posted = false;
    if (rendered.kept.length > 0) {
      await octokit.rest.pulls.createReview({
        owner,
        repo,
        pull_number: pull,
        commit_id: headSha,
        event: "COMMENT",
        body: reviewBody({ output, rendered, headSha, usage }),
        comments: rendered.comments,
      });
      posted = true;
    }
    await complete(rendered.kept.length ? "neutral" : "success", summary);
    log("reviewed", { findings: rendered.kept.length, duplicates: rendered.duplicates, cost: usage.costUsd, model: usage.model });
    return { status: "reviewed", findings: rendered.kept.length, posted, checkRunId };
  } catch (err) {
    const reason =
      err instanceof ReviewError
        ? err.message
        : abort.signal.aborted
          ? "The review did not finish in time. Comment `@approvabot review` to try again."
          : `The review failed: ${(err as Error).message}`.slice(0, 1000);
    log("review error", { error: String(err) });
    await complete("neutral", { title: "Review did not complete", summary: `${reason}\n\nThis check is advisory and never blocks merging.` }).catch(() => {});
    return { status: "errored", reason, checkRunId };
  } finally {
    clearTimeout(timer);
  }
}

async function readFile(octokit: Octokit, owner: string, repo: string, path: string, ref: string): Promise<string | null> {
  try {
    const res = await octokit.rest.repos.getContent({ owner, repo, path, ref, mediaType: { format: "raw" } });
    return typeof res.data === "string" ? res.data : null;
  } catch (err) {
    if ((err as { status?: number }).status === 404) return null;
    throw err;
  }
}

/** What approvabot[bot] already said on this PR, so a new push doesn't repeat it. */
async function previousFindings(octokit: Octokit, owner: string, repo: string, pull: number, botLogin: string) {
  const fingerprints = new Set<string>();
  const items: Array<{ path: string; line: number | null; title: string }> = [];
  const comments = await octokit.paginate(octokit.rest.pulls.listReviewComments, { owner, repo, pull_number: pull, per_page: 100 });
  for (const c of comments) {
    if (c.user?.login !== botLogin) continue;
    const fps = extractFingerprints(c.body);
    if (!fps.length) continue;
    fps.forEach((fp) => fingerprints.add(fp));
    const title = extractTitle(c.body);
    if (title) items.push({ path: c.path, line: c.line ?? c.original_line ?? null, title });
  }
  const reviews = await octokit.paginate(octokit.rest.pulls.listReviews, { owner, repo, pull_number: pull, per_page: 100 });
  for (const r of reviews) {
    if (r.user?.login !== botLogin) continue;
    for (const m of (r.body ?? "").matchAll(/^- \*\*[^*]+\*\* `([^`]+):(\d+)` — (.+?): .*<!-- approvabot:fp=([0-9a-f]{12}) -->$/gm)) {
      fingerprints.add(m[4]!);
      items.push({ path: m[1]!, line: Number(m[2]), title: m[3]! });
    }
  }
  return { fingerprints, items: items.slice(-60) };
}

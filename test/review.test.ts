import { beforeEach, describe, expect, it, vi } from "vitest";

const claude = vi.hoisted(() => ({ impl: null as null | ((args: { taskBlock: string }) => Promise<unknown>), merges: 0 }));
vi.mock("../src/claude.js", async (orig) => {
  const real = await orig<typeof import("../src/claude.js")>();
  return {
    ...real,
    reviewWithClaude: vi.fn((args: { taskBlock: string }) => claude.impl!(args)),
    mergeFindings: vi.fn(async (args: { findings: unknown[] }) => {
      claude.merges++;
      return { output: { summary: "merged", findings: args.findings.slice(0, 1) }, usage: { ...usage, model: "claude-opus-5-5" } };
    }),
  };
});
import { ReviewError } from "../src/claude.js";
import { fingerprint } from "../src/render.js";
import { runReview } from "../src/review.js";

const usage = { model: "claude-sonnet-5-5", inputTokens: 1, outputTokens: 1, cacheReadTokens: 0, cacheWriteTokens: 0, costUsd: 0 };
const finding = { path: "src/a.ts", line: 2, start_line: null, side: "RIGHT", severity: "high", title: "Null deref on empty input", body: "b", suggestion: null };

interface Opts { headShas?: string[]; existingRuns?: object[]; fork?: boolean; files?: object[]; threads?: object[]; reviews?: object[]; reject422?: boolean; guidance?: string }

function fakeOctokit(opts: Opts = {}) {
  const shas = [...(opts.headShas ?? ["sha1", "sha1"])];
  const calls: Record<string, Array<Record<string, unknown>>> = { create: [], update: [], review: [] };
  const pr = () => ({
    state: "open", draft: false, title: "t", body: "b",
    head: { sha: shas.shift() ?? "sha1", repo: { full_name: opts.fork ? "x/r" : "o/r" } },
    base: { ref: "main", repo: { full_name: "o/r" } },
  });
  const files = opts.files ?? [{ filename: "src/a.ts", status: "modified", additions: 1, deletions: 0, changes: 1, patch: "@@ -1 +1,2 @@\n a\n+b" }];
  let rejected = false;
  const octokit = {
    rest: {
      pulls: {
        get: vi.fn(async () => ({ data: pr() })),
        listFiles: "listFiles", listReviews: "listReviews",
        createReview: vi.fn(async (a: Record<string, unknown>) => {
          if (opts.reject422 && !rejected && (a.comments as unknown[]).length) { rejected = true; throw Object.assign(new Error("Line could not be resolved"), { status: 422 }); }
          calls.review!.push(a);
          return { data: {} };
        }),
      },
      repos: {
        getContent: vi.fn(async ({ path }: { path: string }) => {
          if (path === "CLAUDE.md" && opts.guidance) return { data: opts.guidance };
          if (path === ".github/approvabot.yml" || path.endsWith(".md")) throw Object.assign(new Error("nf"), { status: 404 });
          return { data: "line\n" };
        }),
      },
      checks: {
        listForRef: vi.fn(async () => ({ data: { check_runs: opts.existingRuns ?? [] } })),
        create: vi.fn(async (a: Record<string, unknown>) => { calls.create!.push(a); return { data: { id: 11 } }; }),
        update: vi.fn(async (a: Record<string, unknown>) => { calls.update!.push(a); return { data: {} }; }),
      },
    },
    graphql: vi.fn(async () => ({ repository: { pullRequest: { reviewThreads: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: opts.threads ?? [] } } } })),
    paginate: vi.fn(async (what: string) => (what === "listFiles" ? files : opts.reviews ?? [])),
  };
  return { octokit: octokit as never, calls };
}

const req = (octokit: never, force = false) => ({
  octokit, appId: 1, slug: "approvabot", owner: "o", repo: "r", pull: 5, force, trigger: "test", deadlineMs: Date.now() + 60_000,
});
const thread = (title: string, isResolved: boolean) => ({
  isResolved, path: "src/a.ts", line: 2, originalLine: 2,
  comments: { nodes: [{ author: { login: "approvabot" }, body: `**🟠 High** — ${title}\n\nb\n\n<!-- approvabot:fp=${fingerprint({ path: "src/a.ts", title })} -->` }] },
});

describe("runReview", () => {
  beforeEach(() => {
    claude.merges = 0;
    claude.impl = async () => ({ output: { summary: "s", findings: [finding] }, usage });
  });

  it("posts one COMMENT review with inline comments and a neutral check", async () => {
    const { octokit, calls } = fakeOctokit({ guidance: "Always use parameterised SQL." });
    let task = "";
    claude.impl = async (a) => { task = a.taskBlock; return { output: { summary: "s", findings: [finding] }, usage }; };
    const out = await runReview(req(octokit));
    expect(out).toMatchObject({ status: "reviewed", findings: 1, posted: "findings" });
    const review = calls.review![0]!;
    expect(review.event).toBe("COMMENT");
    expect(review.commit_id).toBe("sha1");
    expect((review.comments as Array<{ line: number }>)[0]!.line).toBe(2);
    expect(String(review.body)).toMatch(/^\*\*ApprovaBot\*\* · 1 issue · reviewed 1 file \(\+1\/−0\) at `sha1` with claude-sonnet-5-5/);
    expect(task).toContain("From CLAUDE.md:\nAlways use parameterised SQL.");
    expect(calls.update![0]).toMatchObject({ conclusion: "neutral", status: "completed" });
  });
  it("posts a one-line review on a clean PR, but not twice in a row", async () => {
    claude.impl = async () => ({ output: { summary: "fine", findings: [] }, usage });
    const a = fakeOctokit();
    expect(await runReview(req(a.octokit))).toMatchObject({ posted: "clean" });
    expect(String(a.calls.review![0]!.body)).toMatch(/^\*\*ApprovaBot\*\* · no issues found · reviewed 1 file/);
    expect(a.calls.update![0]).toMatchObject({ conclusion: "success" });
    const b = fakeOctokit({ reviews: [{ user: { login: "approvabot[bot]" }, body: String(a.calls.review![0]!.body) }] });
    expect(await runReview(req(b.octokit, true))).toMatchObject({ posted: "none" });
  });
  it("adds nothing on a push when the finding is already open, but re-raises resolved ones", async () => {
    const open = fakeOctokit({ threads: [thread(finding.title, false)] });
    expect(await runReview(req(open.octokit))).toMatchObject({ findings: 0, posted: "none" });
    expect(open.calls.review).toHaveLength(0);
    // The model honours <previously_reported> and returns nothing: still no "no issues found" review.
    claude.impl = async () => ({ output: { summary: "s", findings: [] }, usage });
    const quiet = fakeOctokit({ threads: [thread(finding.title, false)] });
    expect(await runReview(req(quiet.octokit, true))).toMatchObject({ findings: 0, posted: "none" });
    expect(quiet.calls.update![0]).toMatchObject({ conclusion: "neutral", output: { title: "No new issues; 1 earlier finding still open" } });
    claude.impl = async () => ({ output: { summary: "s", findings: [finding] }, usage });
    const resolved = fakeOctokit({ threads: [thread(finding.title, true)] });
    expect(await runReview(req(resolved.octokit))).toMatchObject({ findings: 1, posted: "findings" });
  });
  it("falls back to a body-only review when GitHub rejects a comment line", async () => {
    const { octokit, calls } = fakeOctokit({ reject422: true });
    expect(await runReview(req(octokit))).toMatchObject({ posted: "findings" });
    expect(calls.review![0]!.comments).toEqual([]);
    expect(String(calls.review![0]!.body)).toContain("Null deref on empty input: b");
  });
  it("splits a 100-file PR across Sonnet reviewers and merges with the orchestrator", async () => {
    const files = Array.from({ length: 100 }, (_, i) => ({
      filename: `pkg${i % 5}/f${i}.ts`, status: "modified", additions: 300, deletions: 0, changes: 300,
      patch: `@@ -1 +1,300 @@\n${Array.from({ length: 300 }, (_, j) => `+const v${j} = ${"x".repeat(60)};`).join("\n")}`,
    }));
    const tasks: string[] = [];
    claude.impl = async (a) => { tasks.push(a.taskBlock); return { output: { summary: "part", findings: [{ ...finding, path: "pkg0/f0.ts" }] }, usage }; };
    const { octokit, calls } = fakeOctokit({ files });
    const out = await runReview(req(octokit));
    expect(tasks.length).toBeGreaterThan(1);
    expect(tasks.length).toBeLessThanOrEqual(4);
    expect(tasks[0]).toContain(`reviewer 1 of ${tasks.length}`);
    expect(claude.merges).toBe(1);
    expect(out).toMatchObject({ status: "reviewed", posted: "findings" });
    const body = String(calls.review![0]!.body);
    expect(body).toMatch(/reviewed \d+ of 100 files/);
    expect(body).toContain("claude-sonnet-5-5 + claude-opus-5-5");
    expect(String((calls.update![0]!.output as { text: string }).text)).toContain("over the review budget");
  });
  it("skips forks and already-reviewed commits unless forced", async () => {
    expect(await runReview(req(fakeOctokit({ fork: true }).octokit))).toMatchObject({ status: "skipped" });
    const done = [{ id: 3, status: "completed", started_at: new Date().toISOString() }];
    expect(await runReview(req(fakeOctokit({ existingRuns: done }).octokit))).toMatchObject({ status: "skipped" });
    expect(await runReview(req(fakeOctokit({ existingRuns: done }).octokit, true))).toMatchObject({ status: "reviewed" });
    const stale = [{ id: 3, status: "in_progress", started_at: new Date(Date.now() - 3_600_000).toISOString() }];
    expect(await runReview(req(fakeOctokit({ existingRuns: stale }).octokit))).toMatchObject({ status: "reviewed" });
  });
  it("does not post for a commit that is no longer the head", async () => {
    const { octokit, calls } = fakeOctokit({ headShas: ["sha1", "sha2"] });
    await runReview(req(octokit));
    expect(calls.review).toHaveLength(0);
    expect(calls.update![0]).toMatchObject({ conclusion: "neutral", output: { title: "Superseded by a newer push" } });
  });
  it("concludes neutral with a plain reason, never failure, when the review errors", async () => {
    claude.impl = async () => { throw new ReviewError("Claude declined to review this pull request."); };
    const { octokit, calls } = fakeOctokit();
    expect(await runReview(req(octokit))).toMatchObject({ status: "errored" });
    expect(calls.update![0]).toMatchObject({ conclusion: "neutral", output: { title: "Review did not complete" } });
    claude.impl = async () => { throw Object.assign(new Error("Overloaded"), { status: 529 }); };
    const b = fakeOctokit();
    await runReview(req(b.octokit));
    expect(b.calls.update![0]).toMatchObject({ conclusion: "neutral" });
    expect(String((b.calls.update![0]!.output as { summary: string }).summary)).toContain("overloaded");
  });
});

import { beforeEach, describe, expect, it, vi } from "vitest";

const claude = vi.hoisted(() => ({ impl: null as null | (() => Promise<unknown>) }));
vi.mock("../src/claude.js", async (orig) => {
  const real = await orig<typeof import("../src/claude.js")>();
  return { ...real, reviewWithClaude: vi.fn(() => claude.impl!()) };
});
import { ReviewError } from "../src/claude.js";
import { runReview } from "../src/review.js";

const usage = { model: "claude-opus-5-5", inputTokens: 1, outputTokens: 1, cacheReadTokens: 0, cacheWriteTokens: 0, costUsd: 0 };

function fakeOctokit(opts: { headShas?: string[]; existingRuns?: object[]; fork?: boolean; draft?: boolean } = {}) {
  const shas = [...(opts.headShas ?? ["sha1", "sha1"])];
  const calls: Record<string, unknown[]> = { create: [], update: [], review: [] };
  const pr = () => ({
    state: "open", draft: opts.draft ?? false, title: "t", body: "b",
    head: { sha: shas.shift() ?? "sha1", repo: { full_name: opts.fork ? "x/r" : "o/r" } },
    base: { ref: "main", repo: { full_name: "o/r" } },
  });
  const octokit = {
    rest: {
      pulls: {
        get: vi.fn(async () => ({ data: pr() })),
        listFiles: "listFiles", listReviewComments: "listReviewComments", listReviews: "listReviews",
        createReview: vi.fn(async (a: unknown) => { calls.review!.push(a); return { data: {} }; }),
      },
      repos: { getContent: vi.fn(async ({ path }: { path: string }) => { if (path === ".github/approvabot.yml") throw Object.assign(new Error("nf"), { status: 404 }); return { data: "line\n" }; }) },
      checks: {
        listForRef: vi.fn(async () => ({ data: { check_runs: opts.existingRuns ?? [] } })),
        create: vi.fn(async (a: unknown) => { calls.create!.push(a); return { data: { id: 11 } }; }),
        update: vi.fn(async (a: unknown) => { calls.update!.push(a); return { data: {} }; }),
      },
    },
    paginate: vi.fn(async (what: string) => {
      if (what === "listFiles") return [{ filename: "src/a.ts", status: "modified", additions: 1, deletions: 0, changes: 1, patch: "@@ -1 +1,2 @@\n a\n+b" }];
      if (what === "listReviewComments") return [{ user: { login: "approvabot[bot]" }, path: "src/a.ts", line: 2, body: "**🟡 Medium** — Old thing\n\nx\n\n<!-- approvabot:fp=000000000000 -->" }];
      return [];
    }),
  };
  return { octokit: octokit as never, calls };
}

const req = (octokit: never, force = false) => ({
  octokit, appId: 1, botLogin: "approvabot[bot]", owner: "o", repo: "r", pull: 5, force, trigger: "test", deadlineMs: Date.now() + 60_000,
});

const finding = { path: "src/a.ts", line: 2, start_line: null, side: "RIGHT", severity: "high", title: "Null deref on empty input", body: "b", suggestion: null };

describe("runReview", () => {
  beforeEach(() => { claude.impl = async () => ({ output: { summary: "s", findings: [finding] }, usage }); });

  it("posts one COMMENT review with inline comments and a neutral check", async () => {
    const { octokit, calls } = fakeOctokit();
    const out = await runReview(req(octokit));
    expect(out).toMatchObject({ status: "reviewed", findings: 1, posted: true });
    const review = calls.review![0] as { event: string; comments: Array<{ line: number }> };
    expect(review.event).toBe("COMMENT");
    expect(review.comments[0]!.line).toBe(2);
    expect(calls.update![0]).toMatchObject({ conclusion: "neutral", status: "completed" });
  });
  it("posts nothing and succeeds when there is nothing to say", async () => {
    claude.impl = async () => ({ output: { summary: "fine", findings: [] }, usage });
    const { octokit, calls } = fakeOctokit();
    expect(await runReview(req(octokit))).toMatchObject({ posted: false });
    expect(calls.review).toHaveLength(0);
    expect(calls.update![0]).toMatchObject({ conclusion: "success" });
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
  it("concludes neutral, never failure, when the review errors", async () => {
    claude.impl = async () => { throw new ReviewError("Claude declined to review this pull request."); };
    const { octokit, calls } = fakeOctokit();
    expect(await runReview(req(octokit))).toMatchObject({ status: "errored" });
    expect(calls.update![0]).toMatchObject({ conclusion: "neutral", output: { title: "Review did not complete" } });
    claude.impl = async () => { throw new Error("boom"); };
    const b = fakeOctokit();
    await runReview(req(b.octokit));
    expect(b.calls.update![0]).toMatchObject({ conclusion: "neutral" });
  });
});

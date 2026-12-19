import { beforeEach, describe, expect, it, vi } from "vitest";
import { runReview } from "../src/review.js";
import { reviewInSandbox, type Finding } from "../src/sandbox.js";

vi.mock("../src/anthropic.js", () => ({ claudeAccessToken: async () => "claude-token" }));
vi.mock("../src/sandbox.js", () => ({ reviewInSandbox: vi.fn() }));

const nit: Finding = { path: "a.ts", line: 1, severity: "nit", title: "Typo", body: "Fix it." };
const found = (findings: Finding[]) => vi.mocked(reviewInSandbox).mockResolvedValue({ summary: "ok", findings, still_open: [] });
const http = (status: number, message: string) => Object.assign(new Error(message), { status });

function fake(reviews: unknown[] = [], slug = "approvabot") {
  const pr = { state: "open", head: { sha: "head000", repo: { full_name: "o/r" } }, base: { sha: "base000", repo: { full_name: "o/r" } } };
  const rest = {
    pulls: {
      get: vi.fn(async () => ({ data: pr })),
      listFiles: vi.fn(),
      listReviews: vi.fn(),
      createReview: vi.fn(async (_: { event: string; body: string; comments?: unknown[] }) => {}),
      dismissReview: vi.fn(async (_: { review_id: number }) => {}),
    },
    checks: { create: vi.fn(async () => ({ data: { id: 1 } })), update: vi.fn(async (_: unknown) => {}) },
    repos: { compareCommitsWithBasehead: vi.fn(async () => ({ data: { merge_base_commit: { sha: "base000" } } })) },
  };
  const paginate = vi.fn(async (route: unknown) =>
    route === rest.pulls.listReviews ? reviews : [{ filename: "a.ts", patch: "@@ -0,0 +1 @@\n+x", additions: 1, deletions: 0 }]);
  const graphql = async () => ({ repository: { pullRequest: { reviewThreads: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [] } } } });
  const app = {
    getInstallationOctokit: async () => ({ rest, paginate, graphql }),
    octokit: { rest: { apps: { createInstallationAccessToken: async () => ({ data: { token: "read" } }) } } },
  };
  const run = () => runReview({ app: app as never, installationId: 1, slug, owner: "o", repo: "r", pull: 1, trigger: "test", deadlineMs: Date.now() + 60_000 });
  return { rest, paginate, run };
}

beforeEach(() => {
  found([]);
});

describe("runReview", () => {
  it("reports the submitted review when a cleanup step fails afterwards", async () => {
    const { rest, paginate, run } = fake();
    const list = paginate.getMockImplementation()!;
    let reviewLists = 0;
    paginate.mockImplementation(async (route: unknown) => {
      if (route === rest.pulls.listReviews && ++reviewLists === 2) throw http(502, "Bad gateway");
      return list(route);
    });
    expect(await run()).toEqual({ status: "reviewed", findings: 0 });
    expect(rest.pulls.createReview).toHaveBeenCalledOnce();
    expect(rest.checks.update).toHaveBeenLastCalledWith(expect.objectContaining({
      conclusion: "neutral",
      output: { title: "Approved, but cleanup failed", summary: expect.not.stringContaining("No review was submitted") },
    }));
  });

  it("retries a 422 with the inline findings in the body, keeping the verdict", async () => {
    const { rest, run } = fake();
    found([nit]);
    rest.pulls.createReview.mockRejectedValueOnce(http(422, "Line could not be resolved"));
    expect((await run()).status).toBe("reviewed");
    const retry = rest.pulls.createReview.mock.calls[1]![0];
    expect(retry.event).toBe("APPROVE");
    expect(retry.comments).toBeUndefined();
    expect(retry.body).toContain("`a.ts:1` — Typo");
  });

  it("says why when GitHub rejects a review that has no inline comments", async () => {
    const { rest, run } = fake();
    rest.pulls.createReview.mockRejectedValue(http(422, "Can not approve your own pull request"));
    const reason = "GitHub rejected the APPROVE review: Can not approve your own pull request";
    expect(await run()).toEqual({ status: "errored", reason });
    expect(rest.pulls.createReview).toHaveBeenCalledOnce();
    expect(rest.checks.update).toHaveBeenLastCalledWith(expect.objectContaining({
      output: { title: "Review did not complete", summary: expect.stringContaining("Can not approve your own pull request") },
    }));
  });

  it("matches the bot when the slug was configured with [bot]", async () => {
    const { rest, run } = fake([{ id: 1, user: { login: "approvabot[bot]" }, commit_id: "old0000", state: "APPROVED" }], "approvabot[bot]");
    await run();
    expect(rest.pulls.dismissReview).toHaveBeenCalledWith(expect.objectContaining({ review_id: 1 }));
  });

  it("dismisses only this bot's approvals of older commits", async () => {
    const review = (id: number, login: string, commit_id: string, state = "APPROVED") => ({ id, user: { login }, commit_id, state });
    const { rest, run } = fake([
      review(1, "approvabot[bot]", "old0000"),
      review(2, "approvabot[bot]", "head000"),
      review(3, "someone", "old0000"),
      review(4, "approvabot[bot]", "old0000", "CHANGES_REQUESTED"),
    ]);
    await run();
    expect(new Set(rest.pulls.dismissReview.mock.calls.map((c) => c[0].review_id))).toEqual(new Set([1]));
  });
});

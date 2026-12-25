import { beforeEach, describe, expect, it, vi } from "vitest";
import { pendingReply, runReview } from "../src/review.js";
import { reviewInSandbox, type Finding } from "../src/sandbox.js";

vi.mock("../src/anthropic.js", () => ({ claudeAccessToken: async () => "claude-token" }));
vi.mock("../src/sandbox.js", () => ({ reviewInSandbox: vi.fn() }));

const nit: Finding = { path: "a.ts", line: 1, severity: "nit", title: "Typo", body: "Fix it." };
const found = (findings: Finding[]) => vi.mocked(reviewInSandbox).mockResolvedValue({ summary: "ok", findings, still_open: [] });
const http = (status: number, message: string) => Object.assign(new Error(message), { status });

interface MergeSetup { order?:string; enabled?:boolean; autoMerge?: { enabled_by: { login: string } } | null; rules?: unknown[]; classic?: unknown; allowAutoMerge?: boolean }

function fake(reviews: unknown[] = [], slug = "approvabot", merge: MergeSetup = {}) {
  const pr = {
    state: "open", changed_files:1,node_id: "PR_1", auto_merge: merge.autoMerge ?? null,
    head: { sha: "head000", repo: { full_name: "o/r" } }, base: { sha: "base000", ref: "main", repo: { full_name: "o/r", default_branch:"main" } },
  };
  const freshApproval = { type:"pull_request", parameters:{required_approving_review_count:1,dismiss_stale_reviews_on_push:true}};
  const rules = merge.rules ?? [freshApproval,{ type: "required_status_checks", parameters: { required_status_checks: [{ context: "test" }, {context:"ApprovaBot",integration_id:42}] } }];
  const rest = {
    pulls: {
      get: vi.fn(async () => ({ data: pr })),
      list:vi.fn(),
      listFiles: vi.fn(),
      listReviews: vi.fn(),
      createReview: vi.fn(async (_: { event: string; body: string; comments?: unknown[] }) => {}),
      dismissReview: vi.fn(async (_: { review_id: number }) => {}),
    },
    checks: { create: vi.fn(async () => ({ data: { id: 1 } })), update: vi.fn(async (_: unknown) => {}) },
    repos: {
      compareCommitsWithBasehead: vi.fn(async () => ({ data: { merge_base_commit: { sha: "base000" } } })),
      get: vi.fn(async () => ({ data: { allow_auto_merge: merge.allowAutoMerge ?? true, allow_squash_merge: true } })),
      getBranch: vi.fn(async () => ({ data: { protection: merge.classic } })),
      getBranchRules: vi.fn(),
    },
  };
  const paginate = vi.fn(async (route: unknown) =>
    route === rest.pulls.listReviews ? reviews : route === rest.repos.getBranchRules ? rules : [{ filename: "a.ts", patch: "@@ -0,0 +1 @@\n+x", additions: 1, deletions: 0 }]);
  const graphql = vi.fn(async (query: string, _vars?: unknown) =>
    query.startsWith("mutation") ? {} : { repository: { pullRequest: { reviewThreads: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [] } } } });
  const app = {
    getInstallationOctokit: async () => ({ rest, paginate, graphql }),
    octokit: { rest: { apps: { createInstallationAccessToken: async () => ({ data: { token: "read" } }) } } },
  };
  const run = () => runReview({ order:merge.order,autoMerge:merge.enabled??true,app: app as never, installationId: 1, slug, owner: "o", repo: "r", pull: 1, trigger: "test", deadlineMs: Date.now() + 60_000 });
  const mutations = () => graphql.mock.calls.filter(([q]) => q.startsWith("mutation")).map(([q, vars]) => ({ name: /\{(\w+)\(/.exec(q)![1], vars }));
  return { pr,rest, paginate, graphql, mutations, run };
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.stubEnv("GITHUB_APP_ID","42");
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
      conclusion: "failure",
      output: { title: "Approved, but cleanup failed", summary: expect.not.stringContaining("No review was submitted") },
    }));
  });

  it("approves with optional feedback without opening required conversations", async () => {
    const { rest, run } = fake();
    found([nit, { ...nit, severity: "recommendation", title: "Add coverage" }]);
    await run();
    const review = rest.pulls.createReview.mock.calls[0]![0];
    expect(review).toMatchObject({event:"APPROVE", comments:[]});
    expect(review.body).toContain("Optional feedback (2)");
    expect(review.body).toContain("Add coverage");
    expect(review.body).toContain("no blockers");
  });

  it("retries a 422 with the inline findings in the body, keeping the verdict", async () => {
    const { rest, run } = fake();
    found([{...nit, severity:"important"}]);
    rest.pulls.createReview.mockRejectedValueOnce(http(422, "Line could not be resolved"));
    expect((await run()).status).toBe("reviewed");
    const retry = rest.pulls.createReview.mock.calls[1]![0];
    expect(retry.event).toBe("REQUEST_CHANGES");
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
      {...review(2, "approvabot[bot]", "head000"),body:"<!-- approvabot:base:bWFpbg:base000 -->"},
      {...review(5, "approvabot[bot]", "head000"),body:"<!-- approvabot:base:ZGV2:base000 -->"},
      review(3, "someone", "old0000"),
      review(4, "approvabot[bot]", "old0000", "CHANGES_REQUESTED"),
    ]);
    await run();
    expect(new Set(rest.pulls.dismissReview.mock.calls.map((c) => c[0].review_id))).toEqual(new Set([1,5]));
  });
});

describe("auto-merge", () => {
  const important: Finding = { ...nit, severity: "important", title: "Bug" };

  it("turns on squash auto-merge for the approved commit, before approving", async () => {
    const { rest, graphql, mutations, run } = fake();
    await run();
    expect(mutations()).toEqual([{ name: "enablePullRequestAutoMerge", vars: { id: "PR_1", sha: "head000" } }]);
    expect(graphql.mock.calls.find(([q]) => q.startsWith("mutation"))![0]).toContain("mergeMethod:SQUASH");
    const enabledAt = graphql.mock.invocationCallOrder[graphql.mock.calls.findIndex(([q]) => q.startsWith("mutation"))]!;
    expect(enabledAt).toBeLessThan(rest.pulls.createReview.mock.invocationCallOrder[0]!);
  });

  it("leaves repositories outside the deployment allowlist alone",async()=>{
    const {run,mutations}=fake([],"approvabot",{enabled:false});
    await run();
    expect(mutations()).toEqual([]);
  });

  it("refuses to rely on status checks without native approval invalidation", async () => {
    const { mutations, run } = fake([], "approvabot", { rules: [], classic: { required_status_checks: { contexts: ["ci"], checks: [] } } });
    await run();
    expect(mutations()).toEqual([]);
  });

  it("leaves it off where the branch requires no checks, or the repo has auto-merge off", async () => {
    for (const merge of [{ rules: [{ type: "pull_request" }] }, { rules: [{ type: "required_status_checks", parameters: { required_status_checks: [] } }] }, { allowAutoMerge: false }]) {
      const { rest, mutations, run } = fake([], "approvabot", merge);
      await run();
      expect(mutations()).toEqual([]);
      expect(rest.pulls.createReview).toHaveBeenCalledOnce();
    }
  });

  it("never turns it on when requesting changes, and takes back its own", async () => {
    found([important]);
    const own = fake([], "approvabot", { autoMerge: { enabled_by: { login: "approvabot[bot]" } } });
    await own.run();
    expect(own.rest.checks.update).toHaveBeenCalledWith(expect.objectContaining({conclusion:"failure"}));
    expect(own.mutations()).toEqual([{ name: "disablePullRequestAutoMerge", vars: { id: "PR_1" } }]);
    const someoneElses = fake([], "approvabot", { autoMerge: { enabled_by: { login: "alliecatowo" } } });
    await someoneElses.run();
    expect(someoneElses.mutations()).toEqual([]);
  });

  it("does not touch auto-merge someone already turned on", async () => {
    const { mutations, run } = fake([], "approvabot", { autoMerge: { enabled_by: { login: "github-actions[bot]" } } });
    await run();
    expect(mutations()).toEqual([]);
  });

  it("turns it off again if the approval is not submitted", async () => {
    const { rest, mutations, run } = fake();
    rest.pulls.createReview.mockRejectedValue(http(500, "Server error"));
    expect((await run()).status).toBe("errored");
    expect(mutations().map((m) => m.name)).toEqual(["enablePullRequestAutoMerge", "disablePullRequestAutoMerge"]);
  });

  it("still approves when turning on auto-merge fails", async () => {
    const { rest, graphql, run } = fake();
    const answer = graphql.getMockImplementation()!;
    graphql.mockImplementation(async (q: string, v?: unknown) => {
      if (q.includes("enablePullRequestAutoMerge")) throw new Error("Pull request is in clean status");
      return answer(q, v);
    });
    expect((await run()).status).toBe("reviewed");
    expect(rest.pulls.createReview.mock.calls[0]![0].event).toBe("APPROVE");
  });
});


it("submits a single installation approval after the primary exhausts its credits",async()=>{
  const {rest,run,mutations} = fake([], "approvabot", {order:"claude:api,codex:api"})
  vi.stubEnv("ANTHROPIC_API_KEY","dummy")
  vi.stubEnv("OPENAI_API_KEY","dummy")
  vi.stubGlobal("fetch",vi.fn().mockResolvedValueOnce(Response.json({error:{message:"Credit balance is too low"}},{status:400}))
    .mockResolvedValueOnce(Response.json({object:"response",status:"completed",output:[{type:"message",content:[{type:"output_text",text:JSON.stringify({complete:true,reviewedFiles:1,summary:"ok",findings:[],decisions:[]})}]}]})))
  try {
    expect(await run()).toMatchObject({status:"reviewed"})
    expect(rest.pulls.createReview).toHaveBeenCalledOnce()
    expect(rest.pulls.createReview).toHaveBeenCalledWith(expect.objectContaining({body:expect.stringContaining("Review by codex."),event:"APPROVE",commit_id:"head000"}))
    expect(mutations().map(m=>m.name)).toEqual(["enablePullRequestAutoMerge"])
    expect(reviewInSandbox).not.toHaveBeenCalled()
  }finally{vi.unstubAllEnvs();vi.unstubAllGlobals()}
})
it("keeps body-only blocking findings active after an inline rejection",async()=>{
 const first=fake();
 found([{...nit,severity:"important"}]);
 first.rest.pulls.createReview.mockRejectedValueOnce(http(422,"Bad anchor"));
 await first.run();
 const body=first.rest.pulls.createReview.mock.calls[1]![0].body;
 const next=fake([{id:123,user:{login:"approvabot[bot]"},state:"CHANGES_REQUESTED",body}]);
 found([]);
 expect((await next.run()).status).toBe("errored");
 expect(next.rest.pulls.createReview).not.toHaveBeenCalled();
 expect(next.mutations()).toEqual([]);
 expect(JSON.stringify(next.rest.checks.update.mock.calls)).toContain("dismiss review 123");
});
it("requires this installation's check before queueing a merge",async()=>{
 vi.stubEnv("GITHUB_APP_ID","43");
 const {run,mutations}=fake();
 found([]);
 expect((await run()).status).toBe("reviewed");
 expect(mutations()).toEqual([]);
});
it("leaves duplicate deliveries on a separate queue check",async()=>{
 const {rest,paginate,run}=fake();
 rest.checks.create.mockResolvedValue({data:{id:2}});
 paginate.mockResolvedValueOnce([{id:1,status:"in_progress",external_id:"o:r:1:head000:base000:main:review",app:{slug:"approvabot"}}]);
 expect(await run()).toMatchObject({status:"duplicate"});
 expect(rest.checks.create).toHaveBeenCalledWith(expect.objectContaining({name:"ApprovaBot queue"}));
 expect(rest.checks.update).not.toHaveBeenCalledWith(expect.objectContaining({name:"ApprovaBot"}));
 expect(rest.pulls.createReview).not.toHaveBeenCalled();
});
it("cancels an opted-in owner's personal merge before review",async()=>{
 vi.stubEnv("APPROVABOT_APP_ONLY_OWNER","o");
 const {run,mutations}=fake([],"approvabot",{autoMerge:{enabled_by:{login:"o"}}});
 found([{...nit,severity:"important"}]);
 try {
  await run();
  expect(mutations().map(m=>m.name)).toEqual(["disablePullRequestAutoMerge"]);
 } finally {vi.unstubAllEnvs();}
});
it("only an App response clears a pending maintainer reply",()=>{
 const bot={author:{login:"approvabot",__typename:"Bot"}};
 const maintainer={author:{login:"owner",__typename:"User"},authorAssociation:"OWNER"};
 const outside={author:{login:"other",__typename:"User"},authorAssociation:"NONE"};
 const comments=[bot,maintainer,outside,{author:{login:"otherbot",__typename:"Bot"}}];
 expect(pendingReply(comments,"approvabot")).toBe(true);
 expect(pendingReply([...comments,bot,outside],"approvabot")).toBe(false);
});
it("never posts findings or replays a prior report when one file is missing",async()=>{
 const {rest,run,paginate,mutations}=fake([], "approvabot", {order:"codex:api"});
 const list=paginate.getMockImplementation()!;
 paginate.mockImplementation(async route=>route===rest.pulls.listFiles?[{filename:"binary",status:"added",additions:0,deletions:0}]:list(route));
 expect(await run()).toMatchObject({status:"errored",reason:expect.stringContaining("Incomplete diff")});
 expect(rest.pulls.createReview).not.toHaveBeenCalled();
 expect(mutations()).toEqual([]);
 expect(rest.checks.update).toHaveBeenLastCalledWith(expect.objectContaining({conclusion:"failure"}));
});
it("reviews the current layer but does not queue a merge into an open parent",async()=>{
 const {pr,paginate,run,mutations,rest}=fake();
 pr.base.ref="feature/parent";
 const list=paginate.getMockImplementation()!;
 paginate.mockImplementation(async route=>route===rest.pulls.list?[{number:17,head:{ref:"feature/parent",repo:{full_name:"o/r"}}}]:list(route));
 expect((await run()).status).toBe("reviewed");
 expect(mutations()).toEqual([]);
 expect(rest.pulls.createReview).toHaveBeenCalledWith(expect.objectContaining({body:expect.stringContaining("#17")}));
});

it("approves a real bounded bug with a visible follow-up and no required thread", async () => {
  const { rest, run } = fake();
  found([{ ...nit, severity: "bug", title: "Unusual input loses formatting" }, nit]);
  await run();
  const review = rest.pulls.createReview.mock.calls[0]![0];
  expect(review).toMatchObject({ event: "APPROVE", comments: [] });
  expect(review.body.split("<details>")[0]).toContain("Unusual input loses formatting");
  expect(rest.checks.update).toHaveBeenLastCalledWith(expect.objectContaining({
    conclusion: "success", output: expect.objectContaining({title:"Approved with 1 nonblocking bug"}),
  }));
});

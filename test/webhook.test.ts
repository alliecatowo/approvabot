import { describe, expect, it, vi } from "vitest";
import { routeEvent } from "../src/webhook.js";

const opts = { appId: 42, slug: "approvabot" };
const repo = { installation: { id: 7 }, repository: { name: "r", owner: { login: "o" } } };
const pr = (over: object = {}) => ({ number: 5, draft: false, head: { repo: { full_name: "o/r" } }, base: { repo: { full_name: "o/r" } }, ...over });

describe("routeEvent", () => {
  it("reviews same-repo PRs on open, push and ready", () => {
    for (const action of ["opened", "synchronize", "ready_for_review", "reopened"]) {
      expect(routeEvent("pull_request", { ...repo, action, pull_request: pr() }, opts)).toMatchObject({ pull: 5 });
    }
    expect(routeEvent("pull_request", { ...repo, action: "labeled", pull_request: pr() }, opts)).toBeNull();
  });
  it("skips forks and drafts", () => {
    expect(routeEvent("pull_request", { ...repo, action: "opened", pull_request: pr({ head: { repo: { full_name: "x/r" } } }) }, opts)).toBeNull();
    expect(routeEvent("pull_request", { ...repo, action: "opened", pull_request: pr({ draft: true }) }, opts)).toBeNull();
  });
  it("re-runs on a trusted @approvabot review comment", () => {
    const comment = (body: string, author_association = "OWNER", type = "User") => ({
      ...repo, action: "created", issue: { number: 5, pull_request: {} }, comment: { id: 9, body, author_association, user: { login: "a", type } },
    });
    expect(routeEvent("issue_comment", comment("@approvabot refresh summaries stack"), opts)).toMatchObject({summaries:"stack"});
    expect(routeEvent("issue_comment", comment("@approvabot refresh summaries"), opts)).toMatchObject({summaries:"pull"});
    expect(routeEvent("issue_comment", comment("@approvabot refresh summaries", "NONE"), opts)).toBeNull();
    expect(routeEvent("issue_comment", comment("@someone refresh summaries stack"), opts)).toBeNull();
    expect(routeEvent("issue_comment", comment("@approvabot review please"), opts)).toMatchObject({ commentId: 9 });
    expect(routeEvent("issue_comment", comment("hey\n@ApprovaBot re-review"), opts)).not.toBeNull();
    expect(routeEvent("issue_comment", comment("@approvabot review", "NONE"), opts)).toBeNull();
    expect(routeEvent("issue_comment", comment("@approvabot review", "OWNER", "Bot"), opts)).toBeNull();
    expect(routeEvent("issue_comment", comment("email@approvabot review"), opts)).toBeNull();
  });
  it("re-runs on check re-requests for our own app only", () => {
    const run = (appId: number) => ({ ...repo, action: "rerequested", check_run: { app: { id: appId }, pull_requests: [{ number: 5 }] } });
    expect(routeEvent("check_run", run(42), opts)).toMatchObject({ pull: 5 });
    expect(routeEvent("check_run", run(1), opts)).toBeNull();
    expect(routeEvent("check_suite", { ...repo, action: "rerequested", check_suite: { app: { id: 42 }, pull_requests: [{ number: 5 }] } }, opts)).toMatchObject({ pull: 5 });
  });
});

import {selected} from "../src/policy.js";
it("applies installation defaults and respects explicit exclusions",()=>{
 expect(selected("*","o","r")).toBe(true);
 expect(selected("O/*, !o/private","o","r")).toBe(true);
 expect(selected("*, !o/private","O","Private")).toBe(false);
 expect(selected(undefined,"o","r")).toBe(false);
});
it("rechecks base changes but ignores ordinary edits",()=>{
 const edit={...repo,action:"edited",pull_request:pr()};
 expect(routeEvent("pull_request",edit,opts)).toBeNull();
 expect(routeEvent("pull_request",{...edit,changes:{base:{ref:{from:"dev"}}}},opts)).toMatchObject({pull:5});
});
it("only intercepts opted-in owner auto-merge",()=>{
 const event=(login:string)=>routeEvent("pull_request",{...repo,action:"auto_merge_enabled",pull_request:pr({auto_merge:{enabled_by:{login}}})},opts);
 expect(event("o")).toBeNull();
 vi.stubEnv("APPROVABOT_APP_ONLY_OWNER","o");
 try {
  expect(event("o")).toMatchObject({trigger:"personal auto-merge"});
  expect(event("approvabot[bot]")).toBeNull();
  expect(event("someone")).toBeNull();
 } finally { vi.unstubAllEnvs(); }
});

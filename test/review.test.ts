import { describe, expect, it } from "vitest";
import { cleanBody, commentBody, header, isImportant, reviewBody, sortFindings, titleOf } from "../src/render.js";
import { parseResult, type Finding } from "../src/sandbox.js";

const f = (over: Partial<Finding> = {}): Finding => ({ path: "src/a.ts", line: 3, severity: "important", title: "Off-by-one in loop", body: "Skips the last item.", ...over });
const stats = { headSha: "abcdef1234", files: 2, additions: 10, deletions: 1 };

describe("parseResult", () => {
  it("reads Claude Code's structured output", () => {
    const out = JSON.stringify({ type: "result", is_error: false, structured_output: { summary: "ok", findings: [f()], earlier: [] } });
    expect(parseResult(out, 0)).toEqual({ summary: "ok", findings: [f()], still_open: [], withdrawn: [] });
  });
  const parse = (earlier: unknown, findings: unknown[] = []) =>
    parseResult(JSON.stringify({ structured_output: { summary: "Reviewed all files", findings, earlier } }), 0, "", 2);
  const fixed = (n: unknown) => ({ n, status: "fixed" });
  const open = (n: unknown) => ({ n, status: "still_open" });
  it("requires one answer for every earlier comment", () => {
    expect(parse([open(2), fixed(1)]).still_open).toEqual([2]);
    expect(parse([{ n: 1, status: "withdrawn" }, open(2)])).toMatchObject({ still_open: [2], withdrawn: [1] });
    const bad = [undefined, "1", [], [fixed(1)], [fixed(1), fixed(1)], [fixed(1), fixed(3)], [fixed(1), fixed("2")], [fixed(1), { n: 2, status: "maybe" }], [fixed(1), null], [fixed(1), fixed(2), open(2)]];
    for (const earlier of bad) expect(() => parse(earlier)).toThrow(/did not answer each/);
  });
  it("rejects absent, malformed and incomplete findings",()=>{
    for (const findings of [null, undefined, {}, [null], [f({line:0})], [f({body:""})]]) {
      expect(()=>parseResult(JSON.stringify({structured_output:{summary:"ok",findings,earlier:[]}}),0)).toThrow();
    }
  });
  it("rejects unknown severities", () => {
    for (const severity of ["critical", "Important", undefined]) {
      expect(() => parse([fixed(1), fixed(2)], [{ ...f(), severity }])).toThrow(/unknown severity/);
    }
  });
  it("explains failures instead of returning an empty review", () => {
    expect(() => parseResult("not json", 1, "boom")).toThrow(/exited 1 without a result: boom/);
    expect(() => parseResult(JSON.stringify({ is_error: true, result: "401 Unauthorized" }), 1)).toThrow(/did not finish the review: 401/);
    expect(() => parseResult(JSON.stringify({ is_error: false, result: "prose only" }), 0)).toThrow(/did not finish/);
  });
});

describe("rendering", () => {
  it("orders by severity and round-trips titles for re-runs", () => {
    expect(sortFindings([f({ severity: "nit" }), f(), f({ severity: "pre-existing" })]).map((x) => x.severity)).toEqual(["important", "pre-existing", "nit"]);
    expect(titleOf(commentBody(f()))).toBe("Off-by-one in loop");
    expect(isImportant(commentBody(f()))).toBe(true);
    expect(isImportant(commentBody(f({ severity: "nit" })))).toBe(false);
  });
  it("renders the header, body findings and clean review", () => {
    expect(header(stats, 1)).toBe("**ApprovaBot** · 1 issue · reviewed 2 files (+10/−1) at `abcdef1`");
    const body = reviewBody({ summary: "Adds a loop.", findings: [], still_open: [] }, [f(), f({ line: 99 })], [f({ line: 99 })], stats);
    expect(body).toContain("Adds a loop.");
    expect(body).toContain("`src/a.ts:99` — Off-by-one in loop: Skips the last item.");
    expect(cleanBody(stats)).toMatch(/^\*\*ApprovaBot\*\* · no new issues/);
  });
});

import { restatePrompt } from "../src/sandbox.js";
describe("restatePrompt", () => {
  it("lists still-open comments so a re-run doesn't repeat them", () => {
    expect(restatePrompt([])).toContain("empty earlier list");
    expect(restatePrompt(["src/a.py:20 `x` is never called"])).toContain("1. src/a.py:20 `x` is never called");
  });
  it("asks the model to weigh maintainer replies", () => {
    expect(restatePrompt(["x"])).toMatch(/withdrawn if a reply shows the comment was wrong/);
  });
});

import { describeThread, type OpenThread } from "../src/review.js";
describe("describeThread", () => {
  it("includes the comment and maintainer replies, on one line each", () => {
    const t: OpenThread = {
      id: "T", commentId: 1, path: ".github/workflows/a.yml", line: 12, title: "permissions can't raise the token", important: true,
      comment: "**🔴 Important** — permissions can't raise the token\n\nDependabot runs are read-only.",
      replies: [{ author: "alliecatowo", body: "Not a defect.\nThe docs say `permissions` can increase access." }],
    };
    expect(describeThread(t)).toBe(
      ".github/workflows/a.yml:12 permissions can't raise the token\n" +
        "   Comment: **🔴 Important** — permissions can't raise the token Dependabot runs are read-only.\n" +
        "   Reply from @alliecatowo: Not a defect. The docs say `permissions` can increase access.",
    );
  });
});

import { verdict } from "../src/review.js";
describe("verdict", () => {
  it("approves only when nothing important was found, including issues still open from before", () => {
    expect(verdict([])).toBe("APPROVE");
    expect(verdict([f({ severity: "nit" }), f({ severity: "pre-existing" })])).toBe("APPROVE");
    expect(verdict([f({ severity: "nit" })], [{ important: true }])).toBe("REQUEST_CHANGES");
    expect(verdict([], [{ important: false }])).toBe("APPROVE");
  });
});

import { requiresChecks } from "../src/automerge.js";
describe("requiresChecks", () => {
  it("needs at least one required check from a ruleset or classic protection", () => {
    expect(requiresChecks([{ type: "required_status_checks", parameters: { required_status_checks: [{}] } }])).toBe(true);
    expect(requiresChecks([], { required_status_checks: { checks: [{}] } })).toBe(true);
    expect(requiresChecks([{ type: "pull_request" }, { type: "required_status_checks", parameters: { required_status_checks: [] } }])).toBe(false);
    expect(requiresChecks([], { required_status_checks: null })).toBe(false);
    expect(requiresChecks([], undefined)).toBe(false);
  });
});

it("blocks a denied diff read even when Claude restates it as no findings",()=>{
 for(const response of [
  {structured_output:{summary:"Bash was denied partway through, so I never read the diff and there is nothing to restate.",findings:[],earlier:[]}},
  {permission_denials:[{tool_name:"Bash"}],structured_output:{summary:"No findings",findings:[],earlier:[]}}
 ])expect(()=>parseResult(JSON.stringify(response),0)).toThrow(/Incomplete/)
})

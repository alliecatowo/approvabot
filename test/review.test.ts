import { describe, expect, it } from "vitest";
import { cleanBody, commentBody, header, isImportant, reviewBody, sortFindings, titleOf } from "../src/render.js";
import { parseResult, type Finding } from "../src/sandbox.js";

const f = (over: Partial<Finding> = {}): Finding => ({ path: "src/a.ts", line: 3, severity: "important", title: "Off-by-one in loop", body: "Skips the last item.", ...over });
const stats = { headSha: "abcdef1234", files: 2, additions: 10, deletions: 1 };

describe("parseResult", () => {
  it("reads Claude Code's structured output", () => {
    const out = JSON.stringify({ type: "result", is_error: false, structured_output: { summary: "ok", findings: [f()], still_open: [] } });
    expect(parseResult(out, 0)).toEqual({ summary: "ok", findings: [f()], still_open: [] });
  });
  it("rejects a missing, non-array or out-of-range still_open", () => {
    const parse = (still_open: unknown) => parseResult(JSON.stringify({ structured_output: { summary: "", findings: [], still_open } }), 0, "", 2);
    expect(parse([1, 2]).still_open).toEqual([1, 2]);
    for (const bad of [undefined, "1", ["1"], [0], [3], [1.5]]) expect(() => parse(bad)).toThrow(/invalid still_open/);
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
    expect(restatePrompt([])).not.toContain("still open");
    expect(restatePrompt(["src/a.py:20 `x` is never called"])).toContain("1. src/a.py:20 `x` is never called");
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

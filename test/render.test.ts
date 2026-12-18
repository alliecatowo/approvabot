import { describe, expect, it } from "vitest";
import type { Finding, ReviewOutput } from "../src/claude.js";
import { parsePatch } from "../src/diff.js";
import { checkSummary, cleanBody, commentBody, isCleanBody, nearest, extractFingerprints, extractTitle, fingerprint, prepareFindings, reviewBody } from "../src/render.js";

const f = (over: Partial<Finding>): Finding => ({
  path: "src/a.ts", line: 3, start_line: null, side: "RIGHT", severity: "medium",
  title: "Off-by-one in loop bound", body: "The loop skips the last item.", suggestion: null, ...over,
});
const anchors = new Map([["src/a.ts", parsePatch("@@ -1,2 +1,4 @@\n a\n+b\n+c\n d")]]);
const usage = { model: "claude-opus-5-5", inputTokens: 1000, outputTokens: 200, cacheReadTokens: 0, cacheWriteTokens: 0, costUsd: 0.008 };

describe("prepareFindings", () => {
  it("ranks by severity, dedupes, anchors and moves unanchorable findings to the body", () => {
    const output: ReviewOutput = {
      summary: "s",
      findings: [
        f({ severity: "low", title: "Low thing", line: 2 }),
        f({ severity: "critical", title: "SQL injection in query", line: 3 }),
        f({ severity: "critical", title: "SQL injection in query!", line: 3 }), // same fingerprint
        f({ severity: "high", title: "Outside diff", line: 99 }),
        f({ severity: "medium", title: "Just below the hunk", line: 7 }),
        f({ severity: "medium", title: "Already said", line: 2 }),
      ],
    };
    const prev = new Set([fingerprint({ path: "src/a.ts", title: "Already said" })]);
    const r = prepareFindings(output, anchors, prev, 10);
    expect(r.kept.map((k) => k.severity)).toEqual(["critical", "high", "medium", "low"]);
    expect(r.duplicates).toBe(2);
    expect(r.comments.map((c) => c.line)).toEqual([3, 4, 2]);
    expect(r.comments[1]!.body).toContain("about line 7");
    expect(r.unanchored.map((u) => u.title)).toEqual(["Outside diff"]);
  });
  it("keeps multi-line ranges within one hunk and drops range suggestions it cannot anchor", () => {
    const ok = prepareFindings({ summary: "", findings: [f({ start_line: 2, line: 4, suggestion: "x\ny\nz" })] }, anchors, new Set(), 5);
    expect(ok.comments[0]).toMatchObject({ start_line: 2, line: 4, start_side: "RIGHT" });
    const bad = prepareFindings({ summary: "", findings: [f({ start_line: 1, line: 0 + 3, suggestion: "x" }), ] }, new Map([["src/a.ts", parsePatch("@@ -1,1 +1,1 @@\n a\n@@ -5,1 +3,1 @@\n+c")]]), new Set(), 5);
    expect(bad.comments[0]!.start_line).toBeUndefined();
    expect(bad.comments[0]!.body).not.toContain("```suggestion");
  });
  it("caps the number of findings", () => {
    const many = Array.from({ length: 8 }, (_, i) => f({ title: `t${i}`, line: 2 }));
    expect(prepareFindings({ summary: "", findings: many }, anchors, new Set(), 3).kept).toHaveLength(3);
  });
});

describe("rendering", () => {
  it("round-trips fingerprints and titles from comment bodies", () => {
    const finding = f({ suggestion: "fixed()" });
    const body = commentBody(finding);
    expect(body).toContain("```suggestion\nfixed()\n```");
    expect(extractFingerprints(body)).toEqual([fingerprint(finding)]);
    expect(extractTitle(body)).toBe("Off-by-one in loop bound");
  });
  it("never renders suggestions on LEFT-side findings", () => {
    expect(commentBody(f({ side: "LEFT", suggestion: "x" }))).not.toContain("suggestion");
  });
  it("lists unanchored findings in the body with fingerprints", () => {
    const output = { summary: "Adds a parser.", findings: [] };
    const r = { comments: [], unanchored: [f({ line: 99 })], kept: [f({ line: 99 })], duplicates: 0 };
    const stats = { headSha: "abcdef1234", model: "claude-sonnet-5-5", reviewedFiles: 3, totalFiles: 5, additions: 40, deletions: 2 };
    const body = reviewBody({ output, rendered: r, stats });
    expect(body.split("\n")[0]).toBe("**ApprovaBot** · 1 issue · reviewed 3 of 5 files (+40/−2) at `abcdef1` with claude-sonnet-5-5");
    expect(body).toContain("partial review");
    expect(body).toContain("| 🟡 Medium | Off-by-one in loop bound | `src/a.ts:99` |");
    expect(body).toMatch(/^- \*\*🟡 Medium\*\* `src\/a.ts:99` — Off-by-one in loop bound: .*<!-- approvabot:fp=[0-9a-f]{12} -->$/m);
    const clean = cleanBody({ ...stats, reviewedFiles: 1, totalFiles: 1 });
    expect(clean.split("\n")[0]).toBe("**ApprovaBot** · no issues found · reviewed 1 file (+40/−2) at `abcdef1` with claude-sonnet-5-5");
    expect(isCleanBody(clean)).toBe(true);
    expect(isCleanBody(body)).toBe(false);
  });
  it("summarises the check run", () => {
    const r = { comments: [], unanchored: [], kept: [f({ severity: "high" }), f({ title: "b" })], duplicates: 1 };
    const s = checkSummary({ rendered: r, output: { summary: "ok", findings: [] }, reviewedFiles: 2, skipped: [{ path: "yarn.lock", reason: "ignored" }], usage });
    expect(s.title).toBe("2 findings (1 high, 1 medium)");
    expect(s.summary).toContain("not repeated");
    expect(s.text).toContain("yarn.lock");
    expect(checkSummary({ rendered: { comments: [], unanchored: [], kept: [], duplicates: 0 }, output: { summary: "fine", findings: [] }, reviewedFiles: 1, skipped: [], usage }).title).toBe("No new issues found");
  });
});

describe("nearest", () => {
  it("finds the closest anchor within range", () => {
    expect(nearest(new Set([2, 10, 30]), 13, 15)).toBe(10);
    expect(nearest(new Set([2]), 40, 15)).toBeNull();
  });
});

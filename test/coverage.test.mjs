import { it, expect, vi } from "vitest";
import { assess, plan } from "../portable/review.mjs";
import { requireCoverage, completePatch } from "../portable/coverage.mjs";
import { generate } from "../portable/providers.mjs";
const summary =
  "The review I gave reported no findings. Bash was denied partway through, so I never read the diff and there is nothing to restate.";
const result = {
  summary: "Reviewed",
  complete: true,
  reviewedFiles: 1,
  findings: [],
  decisions: [],
};
const file = {
  filename: "a",
  additions: 1,
  deletions: 0,
  patch: "@@ -0,0 +1 @@\n+added",
};
it("rejects the PGArbor 130 false-clean narrative despite valid JSON", () => {
  expect(() =>
    plan(JSON.stringify({ ...result, summary }), [file], [], "a"),
  ).toThrow("Incomplete review");
  for (const r of [
    { complete: false },
    { reviewedFiles: 0 },
    { summary: "Unable to inspect the diff" },
  ])
    expect(() =>
      plan(JSON.stringify({ ...result, ...r }), [file], [], "a"),
    ).toThrow("Incomplete review");
});
it("accounts for metadata renames but rejects binary files, missing context and conflicting totals", () => {
  expect(
    completePatch({
      status: "renamed",
      previous_filename: "b",
      additions: 0,
      deletions: 0,
    }),
  ).toBe(true);
  expect(completePatch({ ...file, patch: "@@ -1 +1,2 @@\n+x" })).toBe(false);
  expect(() =>
    requireCoverage({ changed_files: 1, additions: 2 }, [file]),
  ).toThrow("1 of 2 additions");
  expect(() =>
    requireCoverage({ changed_files: 1 }, [{ ...file, patch: undefined }]),
  ).toThrow("incomplete patches");
});
it("batches a large text PR and refuses partial success", async () => {
  const files = Array.from({ length: 4 }, (_, i) => ({
    ...file,
    filename: "a" + i,
    patch: file.patch + "a".repeat(99000),
  }));
  const invoke = vi.fn(async () => JSON.stringify(result));
  const run = () =>
    assess(
      {},
      {},
      { head: { sha: "test" }, changed_files: 4 },
      files,
      [],
      "codex",
      invoke,
    );
  expect((await run()).result.summary).toContain("4 batches");
  expect(invoke).toHaveBeenCalledTimes(4);
  invoke.mockResolvedValueOnce(JSON.stringify({ ...result, complete: false }));
  await expect(run()).rejects.toThrow("Incomplete review");
});
it("supports named Gemini credentials and rejects truncated output", async () => {
  const send = vi
    .fn()
    .mockResolvedValueOnce(
      Response.json({
        candidates: [
          { finishReason: "STOP", content: { parts: [{ text: "OK" }] } },
        ],
      }),
    )
    .mockResolvedValueOnce(
      Response.json({ candidates: [{ finishReason: "MAX_TOKENS" }] }),
    );
  vi.stubGlobal("fetch", send);
  vi.stubEnv("GEMINI_API_KEY_TEAM", "dummy");
  try {
    expect(await generate("gemini:api:TEAM", "review")).toBe("OK");
    expect(send.mock.calls[0][1].headers["x-goog-api-key"]).toBe("dummy");
    await expect(generate("gemini:api:TEAM", "review")).rejects.toThrow(
      "Incomplete",
    );
  } finally {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  }
});
it("reports partial findings on a large mixed PR without producing a verdict", async () => {
  const { partialReport } = await import("../portable/review.mjs");
  const r = await partialReport(
    { changed_files: 2, head: { sha: "abc" } },
    [file, { filename: "binary" }],
    "codex",
    Date.now() + 90000,
    async () =>
      JSON.stringify({
        ...result,
        findings: [{ path: "a", line: 1, body: "bad branch" }],
      }),
  );
  expect(r.title).toContain("1 of 2");
  expect(r.summary).toContain("bad branch");
  expect(r.summary).toContain("binary");
  expect(r).not.toHaveProperty("decisions");
});
it("verifies fixes in other files against both diffs", () => {
  const thread = { id: "T", commit: "old", path: "binder", needsReply: true };
  const patch = { ...file, patch: "@@ -0,0 +1 @@\n+fix_executor()" };
  const output = JSON.stringify({
    ...result,
    decisions: [
      {
        id: "T",
        fixed: true,
        evidence: 0,
        reason: "fixed",
        fix: { path: "a", line: 1, text: "fix_executor()" },
      },
    ],
  });
  const run = (d) =>
    plan(output, [patch], [thread], "new", [], new Map([["old", [d]]]))
      .decisions[0];
  expect(run(patch).location).toBe("a:1");
  expect(run(file).resolve).toBe(false);
});
it("fits long discussions without duplicating source for each finding", async () => {
  const patch = { ...file, patch: file.patch + "x".repeat(92000) };
  const threads = ["T1", "T2"].map((id) => ({ id, path: "a", commit: "old" }));
  const client = {
    rest: {
      repos: {
        compareCommitsWithBasehead: async () => ({
          data: { status: "ahead", files: [patch] },
        }),
      },
    },
  };
  const invoke = async (_, prompt) => {
    const payload = JSON.parse(prompt.split("\n").at(-1));
    expect(payload.threads[1].evidencePairs).toEqual([[2, 1]]);
    return JSON.stringify({
      ...result,
      decisions: threads.map(({ id }, i) => ({
        id,
        fixed: true,
        evidence: i + 1,
        reason: "verified",
      })),
    });
  };
  const r = await assess(
    client,
    {},
    { head: { sha: "new" }, changed_files: 1 },
    [patch],
    threads,
    "codex",
    invoke,
  );
  expect(r.result.decisions.map((d) => d.resolve)).toEqual([true, true]);
});
it("keeps exclusions and all 57 findings from a report larger than 15k", async () => {
  const { partialReport } = await import("../portable/review.mjs");
  const findings = Array.from({ length: 57 }, (_, i) => ({
    path: "a",
    line: 1,
    body: "finding " + i + " " + "x".repeat(430),
  }));
  const report = await partialReport(
    { changed_files: 2, head: { sha: "abc" } },
    [file, { filename: "unread" }],
    "codex",
    Date.now() + 90000,
    async () => JSON.stringify({ ...result, findings }),
  );
  expect(report.summary).toContain("finding 56 ");
  expect(report.summary).toContain("unread");
  expect(report.summary).not.toContain("truncated");
});
it("allows an exact short control-flow fix but not punctuation alone", () => {
  const thread = { id: "T", commit: "old", path: "other", needsReply: true };
  for (const text of ["break;", "}"]) {
    const patch = { ...file, patch: "@@ -0,0 +1 @@\n+" + text };
    const output = JSON.stringify({
      ...result,
      decisions: [
        {
          id: "T",
          fixed: true,
          evidence: 0,
          reason: "fixed",
          fix: { path: "a", line: 1, text },
        },
      ],
    });
    const decision = plan(
      output,
      [patch],
      [thread],
      "new",
      [],
      new Map([["old", [patch]]]),
    ).decisions[0];
    expect(decision.resolve).toBe(text === "break;");
  }
});

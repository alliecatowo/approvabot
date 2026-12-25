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
it("reconstructs missing text and empty file changes from verified blobs", async () => {
  const { prepareFiles } = await import("../portable/coverage.mjs");
  const { createHash } = await import("node:crypto");
  const blobs = new Map();
  const listed = ["alpha\nbeta", "", "gamma\n"].map((text, i) => {
    const bytes = Buffer.from(text);
    const sha = createHash("sha1")
      .update("blob " + bytes.length + "\0")
      .update(bytes)
      .digest("hex");
    blobs.set(sha, {
      data: {
        sha,
        encoding: "base64",
        size: bytes.length,
        content: bytes.toString("base64"),
      },
    });
    return {
      filename: "file" + i,
      sha,
      status: i ? "removed" : "added",
      additions: i ? 0 : 2,
      deletions: i === 2 ? 1 : 0,
    };
  });
  const client = {
    rest: { git: { getBlob: async ({ file_sha }) => blobs.get(file_sha) } },
  };
  const run = () =>
    prepareFiles(
      client,
      {},
      { changed_files: 3, additions: 2, deletions: 1 },
      listed,
    );
  const recovered = await run();
  expect(recovered.every(completePatch)).toBe(true);
  expect(recovered[0].patch).toContain("No newline");
  expect(recovered[1].empty).toBe(true);
  expect(recovered[2].patch).toContain("-gamma");
  blobs.get(listed[0].sha).data.content =
    Buffer.from("other\nbeta").toString("base64");
  await expect(run()).rejects.toThrow("Incomplete diff");
});
it("inspects every segment before returning a single aggregate", async () => {
  const huge = {
    filename: "big",
    status: "added",
    additions: 3000,
    deletions: 0,
    patch:
      "@@ -0,0 +1,3000 @@\n" +
      Array.from({ length: 3000 }, (_, i) => "+" + i + "x".repeat(100)).join(
        "\n",
      ),
  };
  const pieces = [];
  const invoke = async (_, p) => {
    pieces.push(JSON.parse(p.split("\n").at(-1)).files[0]);
    return JSON.stringify(result);
  };
  await assess(
    {},
    {},
    { head: { sha: "abc" }, changed_files: 1 },
    [huge],
    [],
    "codex",
    invoke,
  );
  expect(pieces.length).toBe(2);
  expect(pieces.every(completePatch)).toBe(true);
  expect(pieces.flatMap((f) => f.patch.split("\n").slice(1))).toEqual(
    huge.patch.split("\n").slice(1),
  );
  expect(pieces[1].patch).toContain("+" + (pieces[0].additions + 1) + ",");
});
it("rejects a reviewer explicitly describing a partial review", () => {
  expect(() =>
    plan(
      JSON.stringify({
        ...result,
        summary: "Partial review of the available files.",
      }),
      [file],
      [],
      "head",
    ),
  ).toThrow("Incomplete review");
});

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

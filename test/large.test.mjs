import { it, expect, vi } from "vitest";
import { assess } from "../portable/review.mjs";
import {
  completePatch,
  partition,
  requireCoverage,
} from "../portable/coverage.mjs";
import { parseNative, nativeTotals } from "../portable/native.mjs";
const f = {
  filename: "a",
  patch: "@@ -0,0 +1 @@\n+new",
  additions: 1,
  deletions: 0,
};
const invoke = vi.fn(async (_, prompt) =>
  JSON.stringify({
    summary: "Checked",
    complete: true,
    reviewedFiles: JSON.parse(prompt.split("\n").at(-1)).files.length,
    findings: [],
    decisions: [],
  }),
);
it("resumes more than 32 batches without skipping or replaying a batch", async () => {
  const files = Array.from({ length: 37 }, (_, i) => ({
    ...f,
    filename: "a" + i,
    patch: f.patch + "x".repeat(94000),
  }));
  let saved = [],
    review;
  const run = () =>
    assess(
      {},
      {},
      { head: { sha: "a" }, changed_files: files.length },
      files,
      [],
      "codex",
      invoke,
      Date.now() + 500000,
      undefined,
      {
        limit: 6,
        results: saved,
        save: async (r) => {
          saved = JSON.parse(JSON.stringify(r));
        },
      },
    );
  for (let i = 0; i < 6; i++) expect(await run()).toBeNull();
  expect(saved).toHaveLength(36);
  const before = files[0];
  files[0] = { ...before, filename: "changed" };
  await expect(run()).rejects.toThrow("Invalid batch checkpoint");
  files[0] = before;
  review = await run();
  expect(review.result.summary).toContain("37 batches");
  expect(invoke).toHaveBeenCalledTimes(37);
});
it("keeps every character of huge lines and coordinates across modified hunks", () => {
  const row = "💡".repeat(120000);
  const file = {
    ...f,
    patch: "@@ -7 +7 @@\n-old\n+" + row + "\n@@ -12 +12 @@\n-x\n+y",
    additions: 2,
    deletions: 2,
  };
  const parts = partition([file]).flat();
  expect(parts.every(completePatch)).toBe(true);
  expect(
    parts
      .filter((x) => x.fragment)
      .map((x) => x.patch.split("\n")[1].slice(1))
      .join(""),
  ).toBe(row);
  expect(parts.at(-1).patch).toContain("@@ -12,1 +12,1");
});
it("accounts for a Git manifest over 3000 paths, including binary identity", () => {
  const old = "0".repeat(40),
    after = "a".repeat(40),
    names = Array.from({ length: 3100 }, (_, i) => "src/" + i);
  const changes = Buffer.from(
    names
      .map((n) => ":000000 100644 " + old + " " + after + " A\0" + n + "\0")
      .join("") +
      "\0" +
      names
        .map(
          (n) =>
            "diff --git a/" +
            n +
            " b/" +
            n +
            "\nBinary files /dev/null and b/" +
            n +
            " differ\n",
        )
        .join(""),
  );
  const counts = Buffer.from(names.map((n) => "-\t-\t" + n + "\0").join(""));
  const files = parseNative(changes, counts, Buffer.from(after + " 100\n"));
  expect(files.length).toBe(3100);
  requireCoverage(nativeTotals(files), files);
  expect(() =>
    parseNative(changes, counts.subarray(0, -2), Buffer.from(after + " 100\n")),
  ).toThrow();
});

it("consumes both patches of a type change before the next path", () => {
  const a = "a".repeat(40),
    b = "b".repeat(40);
  const raw = [
    `:120000 100644 ${a} ${b} T`,
    "link",
    `:100644 100644 ${a} ${b} M`,
    "next",
    "",
    "",
  ].join("\0");
  const deletion =
    "diff --git a/link b/link\ndeleted file mode 120000\n@@ -1 +0,0 @@\n-target\n";
  const creation =
    "diff --git a/link b/link\nnew file mode 100644\n@@ -0,0 +1 @@\n+regular\n";
  const next = "diff --git a/next b/next\n@@ -1 +1 @@\n-old\n+new\n";
  const parse = (middle) =>
    parseNative(
      Buffer.from(raw + deletion + middle + next),
      Buffer.from("1\t1\tlink\x001\t1\tnext\0"),
      Buffer.alloc(0),
    );
  const files = parse(creation);
  expect(files.every(completePatch)).toBe(true);
  expect(files[0].patch).toContain("+regular");
  expect(files[1].patch).toContain("+new");
  expect(() => parse("")).toThrow("Invalid Git type change");
});

it("pauses on quota, resumes the verified prefix and bounds retries", async () => {
  const files = Array.from({ length: 3 }, (_, i) => ({
    ...f,
    filename: "p" + i,
    patch: f.patch + "x".repeat(94000),
  }));
  const save = vi.fn();
  const provider = vi.fn(async (name, prompt) => {
    if (prompt.includes('"p1"')) throw { status: 429 };
    return invoke(name, prompt);
  });
  const run = (call, results = [], retry = 0) =>
    assess(
      {},
      {},
      { head: { sha: "h" }, changed_files: 3 },
      files,
      [],
      "codex",
      call,
      Date.now() + 600000,
      undefined,
      { limit: 6, results, retry, save },
    );
  expect(await run(provider)).toBeNull();
  const [prefix, retry] = save.mock.calls[0];
  expect(prefix).toHaveLength(1);
  expect(retry).toBe(1);
  const resumed = vi.fn((name, prompt) => invoke(name, prompt));
  expect((await run(resumed, [...prefix], retry)).result.summary).toContain(
    "3 batches",
  );
  expect(resumed).toHaveBeenCalledTimes(2);
  await expect(run(provider, [...prefix], 2)).rejects.toThrow(
    "All configured providers exhausted",
  );
});

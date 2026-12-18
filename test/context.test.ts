import { describe, expect, it } from "vitest";
import { planContext, type PrFile } from "../src/context.js";

const file = (filename: string, size: number, changes = 1): PrFile => ({
  filename, status: "modified", additions: changes, deletions: 0, changes, patch: `@@ -1 +1 @@\n+${"x".repeat(size)}`,
});

describe("planContext", () => {
  it("ignores lockfiles and generated files, puts code first and adds full content", async () => {
    const plan = await planContext([file("README.md", 10, 50), file("package-lock.json", 10), file("src/a.ts", 10), file("dist/a.js", 10)], {
      budgetTokens: 20_000, ignore: [], fetchContent: async (p) => `content of ${p}`,
    });
    expect(plan.files.map((f) => f.path)).toEqual(["src/a.ts", "README.md"]);
    expect(plan.files[0]!.content).toBe("content of src/a.ts");
    expect(plan.skipped.map((s) => s.path)).toEqual(["package-lock.json", "dist/a.js"]);
  });
  it("reviews part of a large PR instead of skipping it", async () => {
    const files = Array.from({ length: 30 }, (_, i) => file(`src/f${i}.ts`, 9_000, 30 - i));
    const plan = await planContext(files, { budgetTokens: 20_000, ignore: ["src/f29.ts"], fetchContent: async () => "y".repeat(30_000) });
    expect(plan.files.length).toBeGreaterThan(0);
    expect(plan.files[0]!.path).toBe("src/f0.ts");
    expect(plan.skipped.some((s) => s.reason === "over the review budget")).toBe(true);
    expect(plan.estimatedTokens).toBeLessThanOrEqual(20_000);
  });
  it("respects repository ignore globs", async () => {
    const plan = await planContext([file("docs/x.md", 5), file("src/y.py", 5)], { budgetTokens: 20_000, ignore: ["docs/**"], fetchContent: async () => null });
    expect(plan.files.map((f) => f.path)).toEqual(["src/y.py"]);
  });
});

describe("chunking", () => {
  it("keeps small PRs in one chunk and splits big ones by directory", async () => {
    const small = await planContext([file("src/a.ts", 10)], { budgetTokens: 20_000, ignore: [], fetchContent: async () => null });
    expect(small.chunks).toHaveLength(1);
    const files = Array.from({ length: 100 }, (_, i) => file(`${i % 2 ? "api" : "web"}/f${i}.ts`, 1_500));
    const big = await planContext(files, { budgetTokens: 20_000, maxChunks: 4, ignore: [], fetchContent: async () => null });
    expect(big.chunks.length).toBeGreaterThan(1);
    expect(big.chunks.length).toBeLessThanOrEqual(5);
    expect(big.totalFiles).toBe(100);
    for (const chunk of big.chunks) expect(new Set(chunk.map((f) => f.path.split("/")[0])).size).toBeLessThanOrEqual(2);
  });
});

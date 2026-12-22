import { expect, it, vi } from "vitest";
import { publishPartial } from "../src/partial.js";

const source = {
  owner: "o",
  repo: "r",
  pull: 130,
  slug: "approvabot",
  head: "head",
  base: "base",
  ref: "main",
};
const report = {
  title: "Incomplete review · 619 of 664 files inspected",
  summary:
    "Incomplete diff for 664 files.\n\n619 files inspected, 45 excluded, 55 potential findings.\n\n### Unreviewed files (1)\n- `binary`\n\n### Potential findings (1)\n- `src/a.rs:32 RIGHT` — Check the return value.",
};
it("posts a non-voting PR review once with findings, source links and exclusions", async () => {
  const reviews: unknown[] = [];
  const live = {
    state: "open",
    draft: false,
    head: { sha: "head", repo: { full_name: "o/r" } },
    base: { sha: "base", ref: "main", repo: { full_name: "o/r" } },
  };
  const createReview = vi.fn(async (r: object) =>
    reviews.push({ ...r, user: { login: "approvabot[bot]" } }),
  );
  const client = {
    paginate: async () => reviews,
    rest: {
      pulls: {
        listReviews: vi.fn(),
        get: async () => ({ data: live }),
        createReview,
      },
    },
  };
  const run = () => publishPartial(client as never, source, report, 99);
  live.base.sha = "other";
  expect(await run()).toBe("superseded");
  live.base.sha = "base";
  expect(await run()).toBe("posted");
  expect(await run()).toBe("duplicate");
  expect(createReview).toHaveBeenCalledOnce();
  expect(createReview).toHaveBeenCalledWith(
    expect.objectContaining({
      event: "COMMENT",
      commit_id: "head",
      body: expect.stringContaining("Check the return value."),
    }),
  );
  expect(reviews[0]).toMatchObject({
    body: expect.stringContaining("blob/head/src/a.rs#L32"),
  });
  expect(reviews[0]).toMatchObject({ body: expect.stringContaining("binary") });
});

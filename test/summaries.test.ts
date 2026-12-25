import { expect, it, vi } from "vitest";
import { archiveSummary, archiveReviews } from "../src/summaries.js";
import { reviewBody } from "../src/render.js";

const row = "- [`src/a.ts:3`](#discussion_r45) — A claim";
const old =
  "**ApprovaBot** · 1 issue\n\nStill unresolved from an earlier review, and still blocking:\n" +
  row;
const tail =
  "\n\n- **🔴 Important** outside the diff\n\nStack 4\n\n<!-- approvabot:body-block -->";
it("marks earlier blockers as historical and retains direct thread links", () => {
  const body = reviewBody(
    { summary: "Checked", findings: [], still_open: [1] },
    [],
    [],
    { headSha: "abcdef1", files: 1, additions: 1, deletions: 0 },
    [{ path: "src/a.ts", line: 3, title: "A claim", commentId: 45 }],
  );
  expect(body).toContain("when submitted (1)");
  expect(body).toContain(row);
  expect(body).not.toContain("Still unresolved");
});
it("archives old generated lists once without changing other findings or markers", () => {
  const body = archiveSummary(old + tail);
  expect(body).toContain("historical");
  expect(body).toContain(row);
  expect(body.endsWith(tail)).toBe(true);
  expect(archiveSummary(body)).toBe(body);
  expect(archiveSummary(old + "\nunknown" + tail)).toBe(
    old + "\nunknown" + tail,
  );
});
it("only edits this app's matching reviews", async () => {
  const review = {
    id: 1,
    user: { login: "cat[bot]" },
    state: "CHANGES_REQUESTED",
    body: old + tail,
  };
  const updateReview = vi.fn();
  const client = {
    paginate: async () => [
      review,
      { ...review, user: { login: "human" } },
      { ...review, state: "DISMISSED" },
      { ...review, body: "other" },
    ],
    rest: { pulls: { updateReview } },
  };
  expect(await archiveReviews(client as never, "o", "r", 2, "cat")).toEqual({
    updated: 1,
    failed: 0,
  });
  expect(updateReview).toHaveBeenCalledExactlyOnceWith({
    owner: "o",
    repo: "r",
    pull_number: 2,
    review_id: 1,
    body: archiveSummary(old + tail),
  });
});

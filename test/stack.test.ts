import { expect, it } from "vitest";
import { childrenOf } from "../src/stack.js";
it("refreshes only direct same-repository children when a lower layer changes", () => {
  const repo = { full_name: "o/r" };
  const layer = (number: number, base: string, head: string) => ({
    number,
    state: "open",
    head: { ref: head, repo },
    base: { ref: base, repo },
  });
  const parent = layer(1, "main", "layer-a"),
    child = layer(2, "layer-a", "layer-b"),
    other = layer(3, "layer-b", "layer-c");
  expect(
    childrenOf(parent, [
      parent,
      child,
      other,
      { ...child, number: 4, draft: true },
      {
        ...child,
        number: 5,
        head: { ref: "fork", repo: { full_name: "fork/r" } },
      },
    ]),
  ).toEqual([2]);
  expect(childrenOf(child, [parent, child, other])).toEqual([3]);
});
import {
  eligibleLayer,
  stackKey,
  stackConfig,
  readStack,
  lowerApprovals,
  type Stack,
} from "../src/stack.js";
import { vi } from "vitest";
function chain(index: number): Stack {
  return {
    number: 35,
    index,
    trunk: "release",
    layers: ["a", "b", "c"].map((ref, i) => ({
      number: 21 + i,
      title: ref,
      state: "OPEN",
      isDraft: false,
      baseRefName: ["release", "a", "b"][i]!,
      baseRefOid: "rev" + i,
      headRefOid: "rev" + (i + 1),
      headRefName: ref,
      reviewDecision: "APPROVED",
    })),
  };
}
it("holds upper layers by default and requires an approved prefix to merge through the middle", () => {
  const stack = chain(1);
  expect(eligibleLayer(stack, "bottom")).toBe(false);
  expect(eligibleLayer(stack, "through")).toBe(true);
  expect(eligibleLayer(stack, "all")).toBe(false);
  expect(eligibleLayer(chain(2), "all")).toBe(true);
  expect(eligibleLayer(chain(0), "manual")).toBe(false);
  stack.layers[0]!.reviewDecision = "CHANGES_REQUESTED";
  expect(eligibleLayer(stack, "through")).toBe(false);
});
it("invalidates a changed lower branch and accepts a restacked child on the release trunk", () => {
  const stack = chain(2),
    prior = stackKey(stack);
  stack.layers[1]!.headRefOid = "new";
  expect(stackKey(stack)).not.toBe(prior);
  expect(eligibleLayer(stack, "all")).toBe(false);
  const next = {
    ...stack,
    layers: [
      { ...stack.layers[2]!, baseRefName: "release", baseRefOid: "merged" },
    ],
    index: 0,
  };
  expect(eligibleLayer(next, "bottom")).toBe(true);
  expect(stackKey(next)).not.toBe(prior);
});
it("does not authorize a prefix from a human or outdated approval", async () => {
  const stack = chain(1);
  const review = {
    user: { login: "person" },
    state: "APPROVED",
    commit_id: "rev1",
    body: "<!-- approvabot:base:cmVsZWFzZQ:rev0 -->",
  };
  const client = { rest: { pulls: {} }, paginate: async () => [review] };
  const run = () =>
    lowerApprovals(client as never, "owner", "repo", "approvabot", stack);
  expect(await run()).toBe(false);
  review.user.login = "approvabot[bot]";
  expect(await run()).toBe(true);
  review.commit_id = "old";
  expect(await run()).toBe(false);
});
it("reads native positions and per-repo overrides", async () => {
  const stack = chain(1);
  const client = {
    graphql: async () => ({
      repository: {
        pullRequest: {
          stack: {
            number: 35,
            baseRefName: "release",
            size: 3,
            entries: {
              pageInfo: { hasNextPage: false },
              nodes: stack.layers.map((pullRequest, i) => ({
                position: i + 1,
                pullRequest,
              })),
            },
          },
        },
      },
    }),
  };
  expect(await readStack(client as never, "o", "r", 22)).toEqual(stack);
  vi.stubEnv(
    "APPROVABOT_STACK_OVERRIDES",
    '{"o/r":{"review":"layer","merge":"manual"}}',
  );
  try {
    expect(stackConfig("o", "r")).toEqual({ review: "layer", merge: "manual" });
  } finally {
    vi.unstubAllEnvs();
  }
});
it("treats a merged prefix as landed but never skips a closed middle layer", () => {
  const stack = chain(2);
  stack.layers[0]!.state = "MERGED";
  stack.layers[1]!.state = "CLOSED";
  stack.layers[2]!.baseRefName = stack.trunk;
  expect(eligibleLayer(stack, "through")).toBe(false);
  stack.layers[1]!.state = "MERGED";
  expect(eligibleLayer(stack, "bottom")).toBe(true);
  stack.layers[2]!.baseRefName = "b";
  expect(eligibleLayer(stack, "through")).toBe(false);
});

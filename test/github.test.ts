import { describe, expect, it } from "vitest";
import { RATE_LIMIT_RETRIES, retryRateLimited } from "../src/github.js";

describe("retryRateLimited", () => {
  it("waits out GitHub's rate limits a few times instead of dropping the review", () => {
    for (let n = 0; n < RATE_LIMIT_RETRIES; n++) expect(retryRateLimited(60, n)).toBe(true);
    expect(retryRateLimited(60, RATE_LIMIT_RETRIES)).toBe(false);
  });
  it("does not wait longer than the function can afford", () => {
    expect(retryRateLimited(120, 0)).toBe(true);
    expect(retryRateLimited(3600, 0)).toBe(false);
  });
});

import { ThrottledOctokit } from "../src/github.js";
describe("ThrottledOctokit", () => {
  it("retries a review submission blocked by the secondary rate limit", async () => {
    let calls = 0;
    const fetch = async () => {
      calls++;
      if (calls <= 2) {
        return new Response(JSON.stringify({ message: "You have exceeded a secondary rate limit and have been temporarily blocked from content creation." }), {
          status: 403, headers: { "content-type": "application/json", "retry-after": "1" },
        });
      }
      return new Response(JSON.stringify({ id: 1 }), { status: 200, headers: { "content-type": "application/json" } });
    };
    const octokit = new ThrottledOctokit({ auth: "token", request: { fetch } });
    const { data } = await octokit.rest.pulls.createReview({ owner: "o", repo: "r", pull_number: 1, event: "APPROVE" });
    expect(data).toEqual({ id: 1 });
    expect(calls).toBe(3);
  }, 20_000);
});

import { describe, expect, it } from "vitest";
import { leaderOf } from "../src/lock.js";

const now = Date.parse("2026-12-19T04:21:30Z");
const run = (id: number, over: Record<string, unknown> = {}) => ({
  id, status: "in_progress", started_at: "2026-12-19T04:21:20Z", app: { slug: "approvabot" }, ...over,
});
const STALE = 15 * 60 * 1000;

describe("leaderOf", () => {
  it("picks the oldest in-progress run, so concurrent runs agree on one", () => {
    const runs = [run(12), run(10), run(11)];
    expect(leaderOf(runs, "approvabot", now, STALE)).toBe(10);
    expect(leaderOf([...runs].reverse(), "approvabot", now, STALE)).toBe(10);
  });
  it("ignores finished runs, other apps' runs and runs that died", () => {
    const runs = [
      run(5, { status: "completed" }),
      run(6, { app: { slug: "someone-else" } }),
      run(7, { started_at: "2026-12-19T03:00:00Z" }),
      run(9),
    ];
    expect(leaderOf(runs, "approvabot", now, STALE)).toBe(9);
  });
  it("returns null when nothing is in progress", () => {
    expect(leaderOf([run(1, { status: "completed" })], "approvabot", now, STALE)).toBeNull();
  });
});

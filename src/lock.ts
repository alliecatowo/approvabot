/**
 * One review per commit at a time.
 *
 * A push and an `@approvabot review` comment (or a re-run click) often arrive
 * within seconds of each other. Each delivery runs in its own function
 * instance, so without coordination both review the same commit and both
 * submit a verdict, which can disagree because the model is not deterministic.
 *
 * Every run first creates its in-progress check run on the head commit, then
 * lists this app's in-progress check runs on that commit. The oldest one (the
 * lowest id) does the review; any other run stops. Creating before listing
 * means two concurrent runs see each other's check run, and the check is
 * repeated just before submitting in case a listing lagged. A check run left
 * in progress by a run that crashed stops counting after `staleMs`.
 */

export interface CheckRunLike {
  id: number | bigint;
  status: string;
  started_at?: string | null;
  app?: { slug?: string | null } | null;
}

/** The id of the check run that should do the review, or null if none qualifies. */
export function leaderOf(runs: CheckRunLike[], slug: string, nowMs: number, staleMs: number): number | null {
  const live = runs.filter(
    (r) =>
      r.status !== "completed" &&
      r.app?.slug === slug &&
      (!r.started_at || nowMs - Date.parse(r.started_at) < staleMs),
  );
  if (!live.length) return null;
  return Math.min(...live.map((r) => Number(r.id)));
}

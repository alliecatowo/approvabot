import type { Octokit } from "octokit";
import { earlierBlockers } from "./render.js";

const legacyHeading =
  "Still unresolved from an earlier review, and still blocking:";

// A review is a dated verdict. Keep historical links, findings outside the
// diff, stack context and approval/base markers byte-for-byte intact.
export function archiveSummary(body: string): string {
  if (!body.startsWith("**ApprovaBot** · ")) return body;
  const start = body.indexOf("\n\n" + legacyHeading + "\n");
  if (start === -1) return body;
  const first = start + legacyHeading.length + 3;
  const end = body.indexOf("\n\n", first);
  if (end === -1) return body;
  const rows = body.slice(first, end).split("\n");
  if (
    !rows.every((line) => /^- \[\x60.*\x60\]\(#discussion_r\d+\) — /.test(line))
  )
    return body;
  const updated =
    body.slice(0, start) + "\n\n" + earlierBlockers(rows) + body.slice(end);
  return updated.length <= 65536 ? updated : body;
}

export async function archiveReviews(
  client: Octokit,
  owner: string,
  repo: string,
  pull_number: number,
  slug: string,
) {
  const target = { owner, repo, pull_number };
  const reviews = await client.paginate(client.rest.pulls.listReviews, {
    ...target,
    per_page: 100,
  });
  let updated = 0,
    failed = 0;
  for (const review of reviews) {
    if (
      review.user?.login !== slug.replace(/\[bot\]$/, "") + "[bot]" ||
      review.state !== "CHANGES_REQUESTED" ||
      !review.body
    )
      continue;
    const body = archiveSummary(review.body);
    if (body === review.body) continue;
    try {
      await client.rest.pulls.updateReview({
        ...target,
        review_id: Number(review.id),
        body,
      });
      updated++;
    } catch (err) {
      failed++;
      console.warn(
        "Review summary update failed",
        pull_number,
        review.id,
        (err as { status?: number }).status,
      );
    }
  }
  return { updated, failed };
}

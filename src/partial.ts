import type { Octokit } from "octokit";

type Source = {
  owner: string;
  repo: string;
  pull: number;
  slug: string;
  head: string;
  base: string;
  ref: string;
};

export async function publishPartial(
  client: Octokit,
  source: Source,
  report: { title: string; summary: string },
  checkId: number,
) {
  const { owner, repo, pull, slug, head, base, ref } = source;
  const target = { owner, repo, pull_number: pull };
  const marker = `<!-- approvabot:partial:${head}:${base}:${Buffer.from(ref).toString("base64url")} -->`;
  const reviews = await client.paginate(client.rest.pulls.listReviews, {
    ...target,
    per_page: 100,
  });
  if (
    reviews.some(
      (r) =>
        r.user?.login === slug + "[bot]" &&
        r.commit_id === head &&
        r.body?.startsWith(marker),
    )
  )
    return "duplicate";

  const { data: live } = await client.rest.pulls.get(target);
  if (
    live.state !== "open" ||
    live.draft ||
    live.head.sha !== head ||
    live.base.sha !== base ||
    live.base.ref !== ref ||
    live.head.repo?.full_name !== live.base.repo.full_name
  )
    return "superseded";

  const url = `https://github.com/${owner}/${repo}`;
  const [overview, excluded = "", findings = ""] = report.summary.split(
    /\n\n### (?:Unreviewed files|Potential findings) \(\d+\)\n/,
  );
  const lines = report.summary.includes("### Unreviewed files")
    ? findings
    : excluded;
  const skipped = report.summary.includes("### Unreviewed files")
    ? excluded
    : "";
  const linked = lines.replace(
    /^- `([a-zA-Z0-9_./-]+):(\d+) RIGHT`/gm,
    (_, path, line) =>
      `- [\`${path}:${line}\`](${url}/blob/${head}/${path}#L${line})`,
  );
  const body = [
    marker,
    `**ApprovaBot · ${report.title}** at \`${head.slice(0, 7)}\``,
    "**No verdict.** The required check remains blocked. These observations need verification.",
    overview.split("\n\n").slice(1).join("\n\n") || overview,
    lines && "### Potential findings\n\n" + linked,
    skipped &&
      "<details><summary>Unreviewed files</summary>\n\n" +
        skipped +
        "\n\n</details>",
    `[Coverage and check details](${url}/runs/${checkId})`,
  ]
    .filter(Boolean)
    .join("\n\n");
  const compact =
    body.length > 64000
      ? [
          marker,
          "**ApprovaBot · " + report.title + "**",
          "No verdict. The required check remains blocked.",
          overview,
          `[Read the partial findings and coverage report](${url}/runs/${checkId})`,
        ].join("\n\n")
      : body;
  await client.rest.pulls.createReview({
    ...target,
    commit_id: head,
    event: "COMMENT",
    body: compact,
  });
  return "posted";
}

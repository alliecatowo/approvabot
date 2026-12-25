import type { Finding, ReviewResult } from "./sandbox.js";

const LABEL = { bug:"🟠 Nonblocking bug", recommendation:"🟡 Recommendation",info:"🔵 Information", important: "🔴 Important", "pre-existing": "🟣 Pre-existing", nit: "🟡 Nit" } as const;
const ORDER = { bug:1, recommendation:1,info:3, important: 0, "pre-existing": 1, nit: 2 } as const;
const FOOTER = "<sub>Review by Claude Code. ApprovaBot approves when it finds nothing important and requests changes otherwise; every push is reviewed again. Comment `@approvabot review` to re-run.</sub>";

export interface Stats {
  headSha: string;
  files: number;
  additions: number;
  deletions: number;
}

export const sortFindings = (f: Finding[]) => [...f].sort((a, b) => ORDER[a.severity] - ORDER[b.severity]);

export function findingTitle(text: string) {
  const sentence = text.trim().split(/\n|(?<=[.!?])\s/)[0] || "Change requested";
  return sentence.length > 120 ? sentence.slice(0,117).trimEnd() + "…" : sentence;
}

export function commentBody(f: Finding): string {
  const detail = f.body.trim().startsWith(f.title) ? f.body.trim().slice(f.title.length).trim() : f.body.trim();
  return `**${LABEL[f.severity] ?? f.severity}** — ${f.title}` + (detail ? "\n\n" + detail : "");
}

/** The first line of a comment we posted, used to avoid repeating a finding that is still open. */
export const isImportant = (body: string) => body.startsWith(`**${LABEL.important}**`);

export const titleOf = (body: string) => /^\*\*[^*]+\*\* — (.+)$/m.exec(body)?.[1]?.trim() ?? null;

export function header(stats: Stats, issues: number, noun = "issue"): string {
  const what = issues === 0 ? (noun === "blocker" ? "no blockers" : "no new issues") : `${issues} ${noun}${issues === 1 ? "" : "s"}`;
  return `**ApprovaBot** · ${what} · reviewed ${stats.files} file${stats.files === 1 ? "" : "s"} (+${stats.additions}/−${stats.deletions}) at \`${stats.headSha.slice(0, 7)}\``;
}

export function earlierBlockers(rows: string[]): string {
  return [
    "<details>",
    "<summary>Earlier findings that blocked this review when submitted (" + rows.length + ")</summary>",
    "",
    "This list is historical. Follow each link for the current conversation status.",
    "",
    ...rows,
    "",
    "</details>",
  ].join("\n");
}

export function reviewBody(result: ReviewResult, findings: Finding[], inBody: Finding[], stats: Stats, stillOpen: Array<{ path: string; line: number | string; title: string; commentId?:number }> = []): string {
  const blockers = findings.filter(f => f.severity === "important");
  const count = blockers.length + stillOpen.length;
  const lines = [
    header(stats, count, "blocker"),
    "", result.summary.trim()
  ];
  const inline = blockers.filter(f => !inBody.includes(f));
  if (inline.length) {
    lines.push("", "**Fix before merge**", "");
    for (const f of inline) lines.push(`- \`${f.path}:${f.line}\` — ${f.title}`);
  }
  if (stillOpen.length) {
    const rows: string[] = [];
    for (const f of stillOpen) {
      const label = "\`" + f.path + ":" + f.line + "\`";
      rows.push("- " + (f.commentId ? "[" + label + "](#discussion_r" + f.commentId + ")" : label) + " — " + f.title);
    }
    lines.push("", earlierBlockers(rows));
  }
  const notes = inBody.filter(f => f.severity !== "important" && f.severity !== "bug");
  const row = (f: Finding) => {
    const text = f.body.trim().replace(/\n+/g, " ");
    const detail = text.startsWith(f.title) ? text : f.title + ": " + text;
    return `- **${LABEL[f.severity]}** \`${f.path}:${f.line}\` — ${detail}`;
  };
  for (const f of inBody) if (f.severity === "important") lines.push("", row(f));
  const bugs = inBody.filter(f => f.severity === "bug");
  const appendFeedback = (items: Finding[]) => {
    let remaining = 60000 - lines.join("\n").length;
    for (const [i, f] of items.entries()) {
      const line = row(f);
      remaining -= line.length + 1;
      if (remaining < 0) {
        lines.push(`${items.length - i} additional notes omitted for length.`);
        break;
      }
      lines.push(line);
    }
  };
  if (bugs.length) {
    lines.push("", "**Bugs to follow up after merge**", "");
    appendFeedback(bugs);
  }
  if (notes.length) {
    lines.push("", "<details>", `<summary>Optional feedback (${notes.length}) · no action required for approval</summary>`, "");
    appendFeedback(notes);
    lines.push("", "</details>");
  }
  lines.push("", FOOTER);
  return lines.join("\n");
}

export const cleanBody = (stats: Stats) => `${header(stats, 0)}\n\n${FOOTER}`;

import type { Finding, ReviewResult } from "./sandbox.js";

const LABEL = { recommendation:"🟡 Recommendation",info:"🔵 Information", important: "🔴 Important", "pre-existing": "🟣 Pre-existing", nit: "🟡 Nit" } as const;
const ORDER = { recommendation:1,info:3, important: 0, "pre-existing": 1, nit: 2 } as const;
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

export function header(stats: Stats, issues: number): string {
  const what = issues === 0 ? "no new issues" : `${issues} issue${issues === 1 ? "" : "s"}`;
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
  const lines = [header(stats, findings.length + stillOpen.length), "", result.summary.trim()];
  if (stillOpen.length) {
    const rows: string[] = [];
    for (const f of stillOpen) {
      const label = "\`" + f.path + ":" + f.line + "\`";
      rows.push("- " + (f.commentId ? "[" + label + "](#discussion_r" + f.commentId + ")" : label) + " — " + f.title);
    }
    lines.push("", earlierBlockers(rows));
  }
  if (inBody.length) {
    lines.push("");
    for (const f of inBody) lines.push(`- **${LABEL[f.severity] ?? f.severity}** \`${f.path}:${f.line}\` — ${f.title}: ${f.body.trim().replace(/\n+/g, " ")}`);
  }
  lines.push("", FOOTER);
  return lines.join("\n");
}

export const cleanBody = (stats: Stats) => `${header(stats, 0)}\n\n${FOOTER}`;

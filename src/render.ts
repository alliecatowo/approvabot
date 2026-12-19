import type { Finding, ReviewResult } from "./sandbox.js";

const LABEL = { important: "🔴 Important", "pre-existing": "🟣 Pre-existing", nit: "🟡 Nit" } as const;
const ORDER = { important: 0, "pre-existing": 1, nit: 2 } as const;
const FOOTER = "<sub>Advisory review by Claude Code: it never blocks merging. Comment `@approvabot review` to run it again.</sub>";

export interface Stats {
  headSha: string;
  files: number;
  additions: number;
  deletions: number;
}

export const sortFindings = (f: Finding[]) => [...f].sort((a, b) => ORDER[a.severity] - ORDER[b.severity]);

export function commentBody(f: Finding): string {
  return `**${LABEL[f.severity] ?? f.severity}** — ${f.title}\n\n${f.body.trim()}`;
}

/** The first line of a comment we posted, used to avoid repeating a finding that is still open. */
export const titleOf = (body: string) => /^\*\*[^*]+\*\* — (.+)$/m.exec(body)?.[1]?.trim() ?? null;

export function header(stats: Stats, issues: number): string {
  const what = issues === 0 ? "no issues found" : `${issues} issue${issues === 1 ? "" : "s"}`;
  return `**ApprovaBot** · ${what} · reviewed ${stats.files} file${stats.files === 1 ? "" : "s"} (+${stats.additions}/−${stats.deletions}) at \`${stats.headSha.slice(0, 7)}\``;
}

export function reviewBody(result: ReviewResult, findings: Finding[], inBody: Finding[], stats: Stats): string {
  const lines = [header(stats, findings.length), "", result.summary.trim()];
  if (inBody.length) {
    lines.push("");
    for (const f of inBody) lines.push(`- **${LABEL[f.severity] ?? f.severity}** \`${f.path}:${f.line}\` — ${f.title}: ${f.body.trim().replace(/\n+/g, " ")}`);
  }
  lines.push("", FOOTER);
  return lines.join("\n");
}

export const cleanBody = (stats: Stats) => `${header(stats, 0)}\n\n${FOOTER}`;

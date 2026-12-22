import type { Finding, ReviewResult } from "./sandbox.js";

const LABEL = { important: "🔴 Important", "pre-existing": "🟣 Pre-existing", nit: "🟡 Nit" } as const;
const ORDER = { important: 0, "pre-existing": 1, nit: 2 } as const;
const FOOTER = "<sub>Review by Claude Code. ApprovaBot approves when it finds nothing important and requests changes otherwise; every push is reviewed again. Comment `@approvabot review` to re-run.</sub>";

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
export const isImportant = (body: string) => body.startsWith(`**${LABEL.important}**`);

export const titleOf = (body: string) => /^\*\*[^*]+\*\* — (.+)$/m.exec(body)?.[1]?.trim() ?? null;

export function header(stats: Stats, issues: number): string {
  const what = issues === 0 ? "no new issues" : `${issues} issue${issues === 1 ? "" : "s"}`;
  return `**ApprovaBot** · ${what} · reviewed ${stats.files} file${stats.files === 1 ? "" : "s"} (+${stats.additions}/−${stats.deletions}) at \`${stats.headSha.slice(0, 7)}\``;
}

export function reviewBody(result: ReviewResult, findings: Finding[], inBody: Finding[], stats: Stats, stillOpen: Array<{ path: string; line: number | string; title: string }> = []): string {
  const lines = [header(stats, findings.length + stillOpen.length), "", result.summary.trim()];
  if (stillOpen.length) {
    lines.push("", `Still unresolved from an earlier review, and still blocking:`);
    for (const f of stillOpen) lines.push(`- \`${f.path}:${f.line}\` — ${f.title}`);
  }
  if (inBody.length) {
    lines.push("");
    for (const f of inBody) lines.push(`- **${LABEL[f.severity] ?? f.severity}** \`${f.path}:${f.line}\` — ${f.title}: ${f.body.trim().replace(/\n+/g, " ")}`);
  }
  lines.push("", FOOTER);
  return lines.join("\n");
}

export const cleanBody = (stats: Stats) => `${header(stats, 0)}\n\n${FOOTER}`;

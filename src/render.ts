import { createHash } from "node:crypto";
import type { Finding, ReviewOutput, Usage } from "./claude.js";
import { type Anchors, sameHunk } from "./diff.js";

export const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 } as const;
const SEVERITY_LABEL = { critical: "🔴 Critical", high: "🟠 High", medium: "🟡 Medium", low: "⚪ Low" } as const;

const FP_RE = /<!-- approvabot:fp=([0-9a-f]{12}) -->/g;

export function fingerprint(f: Pick<Finding, "path" | "title">): string {
  const norm = f.title.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
  return createHash("sha256").update(`${f.path}\n${norm}`).digest("hex").slice(0, 12);
}

export function extractFingerprints(text: string | null | undefined): string[] {
  if (!text) return [];
  return [...text.matchAll(FP_RE)].map((m) => m[1]!);
}

/** First line of a rendered comment, used to tell Claude what it already said. */
export function extractTitle(text: string): string | null {
  const m = /^\*\*[^*]+\*\* — (.+)$/m.exec(text);
  return m ? m[1]!.trim() : null;
}

export interface InlineComment {
  path: string;
  line: number;
  side: "RIGHT" | "LEFT";
  start_line?: number;
  start_side?: "RIGHT";
  body: string;
}

export interface RenderedReview {
  comments: InlineComment[];
  unanchored: Finding[];
  kept: Finding[];
  duplicates: number;
}

/** Rank, dedupe against earlier reviews, and anchor findings to lines GitHub will accept. */
export function prepareFindings(
  output: ReviewOutput,
  anchorsByPath: Map<string, Anchors>,
  previous: Set<string>,
  maxFindings: number,
): RenderedReview {
  const seen = new Set<string>();
  let duplicates = 0;
  const kept: Finding[] = [];
  for (const f of [...output.findings].sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity])) {
    const fp = fingerprint(f);
    if (previous.has(fp) || seen.has(fp)) {
      duplicates++;
      continue;
    }
    seen.add(fp);
    kept.push(f);
  }
  const limited = kept.slice(0, maxFindings);

  const comments: InlineComment[] = [];
  const unanchored: Finding[] = [];
  for (const f of limited) {
    const anchors = anchorsByPath.get(f.path);
    const lineSet = f.side === "LEFT" ? anchors?.left : anchors?.right;
    if (!anchors || !lineSet?.has(f.line)) {
      unanchored.push(f);
      continue;
    }
    const c: InlineComment = { path: f.path, line: f.line, side: f.side, body: commentBody(f) };
    if (
      f.side === "RIGHT" &&
      f.start_line !== null &&
      f.start_line < f.line &&
      anchors.right.has(f.start_line) &&
      sameHunk(anchors, f.start_line, f.line)
    ) {
      c.start_line = f.start_line;
      c.start_side = "RIGHT";
    } else if (f.start_line !== null && f.suggestion) {
      // Suggestion was written for a range we can't anchor; don't apply it to a single line.
      f.suggestion = null;
      c.body = commentBody(f);
    }
    comments.push(c);
  }
  return { comments, unanchored, kept: limited, duplicates };
}

export function commentBody(f: Finding): string {
  const parts = [`**${SEVERITY_LABEL[f.severity]}** — ${f.title}`, "", f.body.trim()];
  if (f.suggestion !== null && f.side === "RIGHT") {
    parts.push("", "```suggestion", f.suggestion.replace(/\n$/, ""), "```");
  }
  parts.push("", `<!-- approvabot:fp=${fingerprint(f)} -->`);
  return parts.join("\n");
}

export function reviewBody(args: {
  output: ReviewOutput;
  rendered: RenderedReview;
  headSha: string;
  usage: Usage;
}): string {
  const { output, rendered } = args;
  const lines = [output.summary.trim()];
  if (rendered.unanchored.length) {
    lines.push("", "**Findings outside the changed lines**", "");
    for (const f of rendered.unanchored) {
      lines.push(`- **${SEVERITY_LABEL[f.severity]}** \`${f.path}:${f.line}\` — ${f.title}: ${f.body.trim()} <!-- approvabot:fp=${fingerprint(f)} -->`);
    }
  }
  lines.push(
    "",
    `<sub>Advisory review of ${args.headSha.slice(0, 7)} by ${args.usage.model}. It never blocks merging. Comment \`@approvabot review\` to run it again.</sub>`,
  );
  return lines.join("\n");
}

export function checkSummary(args: {
  rendered: RenderedReview;
  output: ReviewOutput;
  reviewedFiles: number;
  skipped: Array<{ path: string; reason: string }>;
  usage: Usage;
  configWarning?: string;
}): { title: string; summary: string; text: string } {
  const { rendered } = args;
  const n = rendered.kept.length;
  const counts = (Object.keys(SEVERITY_ORDER) as Array<keyof typeof SEVERITY_ORDER>)
    .map((s) => [s, rendered.kept.filter((f) => f.severity === s).length] as const)
    .filter(([, c]) => c > 0)
    .map(([s, c]) => `${c} ${s}`);
  const title = n === 0 ? "No new issues found" : `${n} finding${n === 1 ? "" : "s"} (${counts.join(", ")})`;
  const summary: string[] = [args.output.summary.trim()];
  if (args.configWarning) summary.push("", `⚠️ ${args.configWarning}`);
  if (n) {
    summary.push("", "| Severity | Location | Finding |", "| --- | --- | --- |");
    for (const f of rendered.kept) {
      summary.push(`| ${SEVERITY_LABEL[f.severity]} | \`${f.path}:${f.line}\` | ${f.title.replace(/\|/g, "\\|")} |`);
    }
  }
  if (rendered.duplicates) summary.push("", `${rendered.duplicates} finding(s) already reported on this PR were not repeated.`);
  const text: string[] = [
    `Reviewed ${args.reviewedFiles} file(s) with ${args.usage.model}.`,
    `Tokens: ${args.usage.inputTokens} input, ${args.usage.cacheReadTokens} cached, ${args.usage.cacheWriteTokens} cache write, ${args.usage.outputTokens} output (about $${args.usage.costUsd.toFixed(3)}).`,
  ];
  if (args.skipped.length) {
    text.push("", "Not reviewed:", ...args.skipped.slice(0, 50).map((s) => `- \`${s.path}\`: ${s.reason}`));
    if (args.skipped.length > 50) text.push(`- and ${args.skipped.length - 50} more`);
  }
  return { title, summary: summary.join("\n").slice(0, 65_000), text: text.join("\n").slice(0, 65_000) };
}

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
    if (!anchors || !lineSet) {
      unanchored.push(f);
      continue;
    }
    if (!lineSet.has(f.line)) {
      const near = nearest(lineSet, f.line, SNAP_DISTANCE);
      if (near === null) {
        unanchored.push(f);
        continue;
      }
      // Snap to the closest line GitHub accepts; say where the problem really is.
      comments.push({ path: f.path, line: near, side: f.side, body: commentBody({ ...f, suggestion: null }, f.line) });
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

const SNAP_DISTANCE = 15;

export function nearest(lines: Set<number>, target: number, maxDistance: number): number | null {
  let best: number | null = null;
  for (const l of lines) {
    const d = Math.abs(l - target);
    if (d <= maxDistance && (best === null || d < Math.abs(best - target))) best = l;
  }
  return best;
}

export function commentBody(f: Finding, actualLine?: number): string {
  const parts = [`**${SEVERITY_LABEL[f.severity]}** — ${f.title}`, "", f.body.trim()];
  if (actualLine !== undefined) parts.push("", `<sub>This is about line ${actualLine}, which is outside the diff.</sub>`);
  if (f.suggestion !== null && f.side === "RIGHT") {
    parts.push("", "```suggestion", f.suggestion.replace(/\n$/, ""), "```");
  }
  parts.push("", `<!-- approvabot:fp=${fingerprint(f)} -->`);
  return parts.join("\n");
}

export interface ReviewStats {
  headSha: string;
  model: string;
  reviewedFiles: number;
  totalFiles: number;
  additions: number;
  deletions: number;
}

export function header(stats: ReviewStats, issues: number): string {
  const what = issues === 0 ? "no issues found" : `${issues} issue${issues === 1 ? "" : "s"}`;
  const files =
    stats.reviewedFiles === stats.totalFiles ? `${stats.totalFiles} file${stats.totalFiles === 1 ? "" : "s"}` : `${stats.reviewedFiles} of ${stats.totalFiles} files`;
  return `**ApprovaBot** · ${what} · reviewed ${files} (+${stats.additions}/−${stats.deletions}) at \`${stats.headSha.slice(0, 7)}\` with ${stats.model}`;
}

const FOOTER = "<sub>Advisory review: it never blocks merging. Comment `@approvabot review` or re-run the ApprovaBot check to review again.</sub>";

export function reviewBody(args: { output: ReviewOutput; rendered: RenderedReview; stats: ReviewStats; allInBody?: boolean }): string {
  const { output, rendered } = args;
  const lines = [header(args.stats, rendered.kept.length), "", output.summary.trim()];
  if (args.stats.reviewedFiles < args.stats.totalFiles) {
    lines.push("", `This PR is larger than the review budget, so this is a partial review. The check run lists the files that were not reviewed.`);
  }
  lines.push("", "| | Issue | Where |", "|---|---|---|");
  for (const f of rendered.kept) lines.push(`| ${SEVERITY_LABEL[f.severity]} | ${f.title.replace(/\|/g, "\\|")} | \`${f.path}:${f.line}\` |`);
  const inBody = args.allInBody ? rendered.kept : rendered.unanchored;
  if (inBody.length) {
    lines.push("", args.allInBody ? "**Details**" : "**Outside the changed lines**", "");
    for (const f of inBody) {
      lines.push(`- **${SEVERITY_LABEL[f.severity]}** \`${f.path}:${f.line}\` — ${f.title}: ${f.body.trim().replace(/\n+/g, " ")} <!-- approvabot:fp=${fingerprint(f)} -->`);
    }
  }
  lines.push("", FOOTER);
  return lines.join("\n");
}

export function cleanBody(stats: ReviewStats): string {
  return `${header(stats, 0)}\n\n${FOOTER}`;
}

export const isCleanBody = (body: string | null | undefined) => !!body?.startsWith("**ApprovaBot** · no issues found");

export function checkSummary(args: {
  rendered: RenderedReview;
  output: ReviewOutput;
  reviewedFiles: number;
  totalFiles?: number;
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
    args.totalFiles && args.totalFiles > args.reviewedFiles
      ? `Partial review: reviewed ${args.reviewedFiles} of ${args.totalFiles} files with ${args.usage.model}.`
      : `Reviewed ${args.reviewedFiles} file(s) with ${args.usage.model}.`,
    `Tokens: ${args.usage.inputTokens} input, ${args.usage.cacheReadTokens} cached, ${args.usage.cacheWriteTokens} cache write, ${args.usage.outputTokens} output (about $${args.usage.costUsd.toFixed(3)}).`,
  ];
  if (args.skipped.length) {
    text.push("", "Not reviewed:", ...args.skipped.slice(0, 50).map((s) => `- \`${s.path}\`: ${s.reason}`));
    if (args.skipped.length > 50) text.push(`- and ${args.skipped.length - 50} more`);
  }
  return { title, summary: summary.join("\n").slice(0, 65_000), text: text.join("\n").slice(0, 65_000) };
}

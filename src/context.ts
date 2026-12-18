import picomatch from "picomatch";
import { numberPatch } from "./diff.js";

export interface PrFile {
  filename: string;
  status: string;
  additions: number;
  deletions: number;
  changes: number;
  patch?: string;
  previous_filename?: string;
}

export interface FileContext {
  path: string;
  status: string;
  patch: string | null;
  content: string | null;
  note?: string;
}

export interface ContextPlan {
  files: FileContext[];
  /** Files grouped into reviewer-sized chunks (one chunk for most PRs). */
  chunks: FileContext[][];
  totalFiles: number;
  /** Files skipped entirely, with the reason (shown in the check run). */
  skipped: Array<{ path: string; reason: string }>;
  estimatedTokens: number;
}

const DEFAULT_IGNORE = [
  "**/package-lock.json", "**/yarn.lock", "**/pnpm-lock.yaml", "**/bun.lock", "**/bun.lockb",
  "**/Cargo.lock", "**/poetry.lock", "**/uv.lock", "**/Pipfile.lock", "**/go.sum",
  "**/Gemfile.lock", "**/composer.lock", "**/flake.lock", "**/*.lock",
  "**/*.min.js", "**/*.min.css", "**/*.map", "**/*.snap",
  "**/dist/**", "**/build/**", "**/vendor/**", "**/node_modules/**", "**/__generated__/**",
  "**/*.generated.*", "**/*.pb.go", "**/*_pb2.py", "**/*.g.dart",
  "**/*.{png,jpg,jpeg,gif,webp,ico,pdf,zip,gz,tgz,woff,woff2,ttf,otf,mp4,mov,wasm,jar,bin,exe,dll,so,dylib}",
];

const CODE = /\.(ts|tsx|js|jsx|mjs|cjs|py|rb|go|rs|java|kt|kts|scala|swift|c|cc|cpp|h|hpp|cs|php|sh|bash|zsh|sql|ex|exs|erl|hs|ml|lua|dart|vue|svelte|zig|nix|tf)$/i;
const TEST = /(^|\/)(tests?|__tests__|spec)\/|[._-](test|spec)\.[a-z]+$/i;
const CONFIG = /(^|\/)(\.github\/workflows\/.*\.ya?ml|Dockerfile|Makefile|.*\.(toml|ya?ml|json))$/i;

export function priority(path: string): number {
  if (TEST.test(path)) return 2;
  if (CODE.test(path)) return 3;
  if (CONFIG.test(path)) return 2.5; // workflows and build config carry real risk
  return 1;
}

/** ~3 chars per token is conservative for code. */
export const estimateTokens = (text: string) => Math.ceil(text.length / 3);

const MAX_PATCH_CHARS = 60_000;
const MAX_FILE_CHARS = 120_000;

/**
 * Choose what Claude sees, within a token budget. Every reviewable patch goes in first
 * (highest-priority files first); full head contents of the most important files fill
 * the remaining budget. Large PRs are reviewed in part, never skipped.
 */
export async function planContext(
  files: PrFile[],
  opts: {
    /** Budget per reviewer call. */
    budgetTokens: number;
    /** How many reviewer calls a big PR may be split across. */
    maxChunks?: number;
    ignore: string[];
    fetchContent: (path: string) => Promise<string | null>;
  },
): Promise<ContextPlan> {
  const isIgnored = picomatch([...DEFAULT_IGNORE, ...opts.ignore], { dot: true });
  const skipped: ContextPlan["skipped"] = [];
  const candidates: PrFile[] = [];
  for (const f of files) {
    if (isIgnored(f.filename)) skipped.push({ path: f.filename, reason: "ignored (generated, vendored, lockfile or binary)" });
    else candidates.push(f);
  }
  candidates.sort((a, b) => priority(b.filename) - priority(a.filename) || b.changes - a.changes);

  const total = opts.budgetTokens * (opts.maxChunks ?? 1);
  let used = 0;
  const patchBudget = Math.floor(total * 0.6);
  const chosen: FileContext[] = [];
  for (const f of candidates) {
    if (!f.patch) {
      chosen.push({ path: f.filename, status: f.status, patch: null, content: null, note: f.status === "renamed" ? `renamed from ${f.previous_filename}` : "no textual diff (binary or too large for the GitHub API)" });
      continue;
    }
    let patch = numberPatch(f.patch);
    let note: string | undefined;
    if (patch.length > MAX_PATCH_CHARS) {
      patch = patch.slice(0, MAX_PATCH_CHARS);
      note = "patch truncated";
    }
    const cost = estimateTokens(patch);
    if (used + cost > patchBudget) {
      skipped.push({ path: f.filename, reason: "over the review budget" });
      continue;
    }
    used += cost;
    chosen.push({ path: f.filename, status: f.status, patch, content: null, note });
  }

  // Full-file context for the most important changed files, fetched in parallel, added in priority order.
  const wantContent = chosen.filter((c) => c.status !== "removed").slice(0, 40 * (opts.maxChunks ?? 1));
  const contents = await mapLimit(wantContent, 8, (c) => opts.fetchContent(c.path).catch(() => null));
  wantContent.forEach((c, i) => {
    const text = contents[i];
    if (!text || text.length > MAX_FILE_CHARS || text.includes("\u0000")) return;
    const cost = estimateTokens(text);
    if (used + cost > total || fileCost(c) + cost > opts.budgetTokens) return;
    used += cost;
    c.content = text;
  });

  return { files: chosen, chunks: chunkFiles(chosen, opts.budgetTokens), skipped, totalFiles: files.length, estimatedTokens: used };
}

const fileCost = (f: FileContext) => estimateTokens(f.patch ?? "") + estimateTokens(f.content ?? "") + 50;

/**
 * Split files into chunks that each fit one reviewer call. Files from the same directory
 * stay together where possible so each reviewer sees related code side by side.
 */
export function chunkFiles(files: FileContext[], budgetTokens: number): FileContext[][] {
  const total = files.reduce((n, f) => n + fileCost(f), 0);
  if (total <= budgetTokens) return files.length ? [files] : [];
  const dir = (p: string) => p.slice(0, p.lastIndexOf("/") + 1);
  const ordered = [...files].sort((a, b) => dir(a.path).localeCompare(dir(b.path)) || a.path.localeCompare(b.path));
  const chunks: FileContext[][] = [];
  let current: FileContext[] = [];
  let size = 0;
  for (const f of ordered) {
    const c = fileCost(f);
    if (current.length && size + c > budgetTokens) {
      chunks.push(current);
      current = [];
      size = 0;
    }
    current.push(f);
    size += c;
  }
  if (current.length) chunks.push(current);
  return chunks;
}

async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]!);
    }
  });
  await Promise.all(workers);
  return out;
}

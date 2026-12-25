import type { Octokit } from "octokit";
import { get, put } from "@vercel/blob";
import { durable, type FileChange } from "./jobs.js";
import { fingerprint, followUp } from "../portable/quality.mjs";
import type { OpenThread } from "./review.js";

interface Conclusion {
  path: string;
  title: string;
  action: string;
  reason: string;
}
interface Memory {
  hunks?: Record<string, string[]>;
  hashes: Record<string, string>;
  history: Conclusion[];
  head: string;
  base: string;
}
interface Lookup {
  path: string;
  match?: string;
  line?: number;
  base?: boolean;
  layer?: number;
}
const permitted = (p: string) =>
  typeof p === "string" &&
  p.length < 260 &&
  /^[\w./-]+\.(?:[cm]?[jt]sx?|py|rs|go|java|kt|swift|rb|c|cpp|h|md|sql|toml|yaml|yml|sh|css|html|vue|cs|php|scala|ex|exs|zig|svelte|proto|graphql)$/i.test(
    p,
  ) &&
  !p.split("/").some((v) => !v || v.startsWith("."));
export function repositoryContext(
  owner: string,
  repo: string,
  json = process.env.APPROVABOT_CONTEXT_OVERRIDES ?? "{}",
) {
  const config = JSON.parse(json)[(owner + "/" + repo).toLowerCase()] ?? {};
  const upstream = config.upstream;
  if (
    upstream &&
    (!/^[a-zA-Z0-9_-]+\/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*$/.test(
      upstream.repository,
    ) ||
      !/^[0-9a-f]{40}$/.test(upstream.sha))
  )
    throw Error("Expected a pinned public upstream repository");
  const docs: string[] = Array.isArray(config.docs)
    ? config.docs.filter(permitted).slice(0, 5)
    : [];
  return { upstream, docs };
}

// Search all changed files, including tests and batches that are not in
// this verifier's prompt. A missing match never proves absence.
export function relatedCode(files: FileChange[], path: string, claim: string) {
  const terms = [
    ...new Set(
      Array.from(claim.matchAll(/`([^`\n]{4,120})`/g))
        .flatMap(
          (m) => m[1].match(/[a-zA-Z_]\w*(?:(?:::|\.)[a-zA-Z_]\w*)*/g) ?? [],
        )
        .filter((t) => t.length >= 5),
    ),
  ]
    .sort((a, b) => b.length - a.length)
    .slice(0, 6);
  const hits = new Map<
    string,
    { path: string; term: string; text: string; score: number }
  >();
  for (const term of terms) {
    for (const file of files) {
      if (file.filename === path || !file.patch) continue;
      const patch = file.patch;
      let at = patch.indexOf(term);
      while (at >= 0) {
        const start = patch.lastIndexOf("\n", at) + 1;
        if (patch[start] === "+" || patch[start] === " ") {
          // Score executable call sites before prose and spread the budget
          // across symbols, even if documentation sorts before the caller.
          const score =
            (/\.mdx?$/i.test(file.filename) ? 0 : 8) +
            (/^\s*\(/.test(patch.slice(at + term.length, at + term.length + 12))
              ? 4
              : 0) +
            (term.includes("::") || term.includes(".") ? 2 : 0) +
            (patch[start] === "+" ? 1 : 0);
          if (score > (hits.get(term)?.score ?? -1)) {
            hits.set(term, {
              path: file.filename,
              term,
              score,
              text: patch.slice(Math.max(start - 160, at - 280), at + 390),
            });
          }
        }
        at = patch.indexOf(term, at + term.length);
      }
    }
  }
  return [...hits.values()].sort((a, b) => b.score - a.score).slice(0, 4);
}

// Ignore hunk coordinates so edits above a reviewed change don't reopen it.
// Keep only hashes between reviews. A changed hunk can introduce new behavior
// even when the line being commented on was already present.
export function reviewDelta(files: FileChange[], memory?: Pick<Memory, "hashes" | "hunks">) {
  const hashes = Object.fromEntries(files.map(f => [f.filename, fingerprint(f)]));
  const same = new Set(files.filter(f => memory?.hashes[f.filename] === hashes[f.filename]).map(f => f.filename));
  const hunks: Record<string, string[]> = Object.create(null);
  const fresh = new Map<string, string[]>();
  for (const f of files) {
    const prior = memory?.hunks?.[f.filename];
    const previous = new Set(Array.isArray(prior) ? prior : []);
    const changes: string[] = [];
    hunks[f.filename] = (f.patch ?? "").split(/^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@.*$/m)
      .slice(1).map(hunk => {
        const key = fingerprint(hunk.replace(/\n$/, ""));
        if (!same.has(f.filename) && !previous.has(key))
          for (const line of hunk.split("\n")) if (/^[+-]/.test(line)) changes.push(line.slice(1));
        return key;
      });
    if (!f.patch && !same.has(f.filename)) changes.push(JSON.stringify(f));
    fresh.set(f.filename, changes);
  }
  return { hashes, hunks, same, fresh };
}

export async function buildContext(
  client: Octokit,
  owner: string,
  repo: string,
  pull: number,
  head: string,
  base: string,
  files: FileChange[],
  open: OpenThread[],
  installation: number,
  description: string,
  closed: { path: string; title: string }[] = [],
  layers: { pull: number; head: string }[] = [],
) {
  const target = { owner, repo };
  const memoryPath =
    "decisions/v1/" + fingerprint([installation, owner, repo, pull]) + ".json";
  const prior = durable()
    ? await get(memoryPath, { access: "private", useCache: false })
    : null;
  const memory: Memory | undefined =
    prior?.statusCode === 200
      ? ((await new Response(prior.stream).json()) as Memory)
      : undefined;
  const { hashes, hunks, same, fresh } = reviewDelta(files, memory);
  const history = (memory?.history ?? []).filter((h) => same.has(h.path));
  const config = repositoryContext(owner, repo);
  const upstream = config.upstream;
  const cache = new Map<string, Promise<string>>();
  async function read(path: string, ref: string) {
    if (!permitted(path)) return "";
    try {
      if (upstream && path.startsWith("upstream/")) {
        const response = await fetch(
          "https://raw.githubusercontent.com/" +
            upstream.repository +
            "/" +
            upstream.sha +
            "/" +
            path.slice(9),
          { redirect: "error", signal: AbortSignal.timeout(6000) },
        );
        return response.ok ? (await response.text()).slice(0, 1000000) : "";
      }
      const { data } = await client.rest.repos.getContent({
        ...target,
        path,
        ref,
      });
      return !Array.isArray(data) &&
        data.type === "file" &&
        data.encoding === "base64" &&
        data.size <= 1000000
        ? Buffer.from(data.content, "base64").toString("utf8")
        : "";
    } catch {
      return "";
    }
  }
  const source = (path: string, ref = head) => {
    const key = ref + ":" + path;
    if (!cache.has(key)) cache.set(key, read(path, ref));
    return cache.get(key)!;
  };
  const docs = await Promise.all(
    ["AGENTS.md", "README.md", "CONTRIBUTING.md", ...config.docs].map(
      async (path) => ({
        path,
        text: (await source(path, base)).slice(0, 1350),
      }),
    ),
  );
  const writers = new Map<string, Promise<boolean>>();
  for (const t of open) {
    const last = t.replies.at(-1);
    if (!last || !followUp(last.body)) continue;
    if (!writers.has(last.author))
      writers.set(
        last.author,
        client.rest.repos
          .getCollaboratorPermissionLevel({ ...target, username: last.author })
          .then(({ data }) =>
            ["admin", "write", "maintain"].includes(data.permission),
          )
          .catch(() => false),
      );
    if (await writers.get(last.author)) t.followUp = true;
  }
  const project = {
    description: description.slice(0, 1000),
    docs: docs.filter((d) => d.text),
    upstream: upstream
      ? upstream.repository +
        " at " +
        upstream.sha +
        ". Request public reference files as upstream/<path> with a function name in match."
      : "",
    baseChanged: memory?.base !== base,
  };
  return {
    same,
    fresh,
    project,
    // No ancestor assumption after a force push. Read the exact old blob.
    original: (path: string, sha: string) =>
      permitted(path) &&
      !path.startsWith("upstream/") &&
      /^[a-f0-9]{40}$/.test(sha)
        ? source(path, sha)
        : Promise.resolve(""),
    hints(group: FileChange[]) {
      const paths = new Set(group.map((f) => f.filename));
      return {
        project,
        sameRevision: memory?.head === head && memory?.base === base,
        resolved: closed.filter((c) => paths.has(c.path)).slice(-60),
        previouslyReviewed: [...paths].filter((p) => same.has(p)),
        prior: history.filter((h) => paths.has(h.path)).slice(-24),
        related: files
          .filter((f) => !paths.has(f.filename) && /test|spec/.test(f.filename))
          .map((f) => f.filename)
          .slice(0, 50),
      };
    },
    async context(
      items: Array<{
        thread?: OpenThread;
        comment?: Lookup & { body?: string };
      }>,
      requests: Lookup[],
    ) {
      const lookups: Lookup[] = [
        ...(Array.isArray(requests)
          ? requests.filter((r) => r && permitted(r.path)).slice(0, 8)
          : []),
      ];
      for (const item of items) {
        const t = item.thread ?? item.comment!;
        if (typeof t.line === "number")
          lookups.push({ path: t.path, line: t.line });
      }
      const out = [];
      for (let i = 0; i < lookups.length; i += 4) {
        const rows = await Promise.all(
          lookups.slice(i, i + 4).map(async (l) => {
            const ref =
              layers.find((layer) => layer.pull === l.layer)?.head ??
              (l.base ? base : head);
            const s = await source(l.path, ref);
            const at =
              typeof l.match === "string" && l.match
                ? s.indexOf(l.match)
                : s
                    .split("\n")
                    .slice(0, Math.max(0, Number(l.line || 1) - 1))
                    .join("\n").length;
            return {
              path: l.path,
              ref:
                upstream && l.path.startsWith("upstream/") ? upstream.sha : ref,
              text: at < 0 ? "" : s.slice(Math.max(0, at - 600), at + 1050),
            };
          }),
        );
        out.push(...rows.filter((r) => r.text));
      }
      return [
        ...out,
        ...items.flatMap(({ thread, comment }, id) => {
          const path = thread?.path ?? comment?.path ?? "";
          const claim = thread?.comment ?? comment?.body ?? "";
          return relatedCode(files, path, claim).map((hit) => ({
            ...hit,
            relatedTo: id,
          }));
        }),
      ];
    },
    async remember(entries: Conclusion[]) {
      if (!durable()) return;
      const snapshot: Memory = {
        head,
        base,
        hashes,
        hunks,
        history: [
          ...new Map(
            [...history, ...entries].map((h) => [h.path + "\n" + h.title, h]),
          ).values(),
        ].slice(-1500),
      };
      await put(memoryPath, JSON.stringify(snapshot), {
        access: "private",
        allowOverwrite: true,
        addRandomSuffix: false,
        contentType: "application/json",
      });
    },
  };
}

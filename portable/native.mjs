// Read only Git objects. Never check out the PR or run its scripts or filters.
// The two immutable commits are the merge base and the exact PR head.
export const collectScript = String.raw`
set -eu
export GIT_TERMINAL_PROMPT=0 GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 LC_ALL=C
git init -q --bare repo.git
cd repo.git
git -c credential.helper= -c http.followRedirects=false fetch -q --depth=1 --no-tags "$1" "$2" "$3"
git diff --no-textconv --no-ext-diff --no-color --full-index --abbrev=40 -M -z --raw --patch "$2" "$3" >../changes
git diff --no-textconv --no-ext-diff --no-color -M -z --numstat "$2" "$3" >../counts
git diff --raw -z --abbrev=40 -M "$2" "$3" | tr '\000' '\n' | awk '/^:[0-7]+ [0-7]+ [0-9a-f]+ [0-9a-f]+ / {print $3;print $4}' | grep -E '^[0-9a-f]{40}$' | sort -u | git cat-file --batch-check='%(objectname) %(objectsize)' >../sizes
`;

export function revisions(owner, repo, base, head) {
  if (
    ![owner, repo].every(
      (v) => /^[a-zA-Z0-9_.-]+$/.test(v) && v !== "." && v !== "..",
    ) ||
    ![base, head].every((v) => /^[a-f0-9]{40}$/.test(v))
  )
    throw new Error("Invalid Git comparison");
  return ["https://github.com/" + owner + "/" + repo + ".git", base, head];
}

const decode = (b) =>
  new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(b);
export function parseNative(changes, counts, sizes) {
  const split = changes.indexOf(Buffer.from([0, 0]));
  if (split < 0) throw new Error("Git comparison did not return a manifest");
  const raw = decode(changes.subarray(0, split)).split("\0");
  const stats = decode(counts).split("\0");
  const blocks = decode(changes.subarray(split + 2)).split(/^diff --git /m);
  if (blocks.shift() !== "") throw new Error("Invalid Git patch header");
  const byteSize = new Map(
    decode(sizes)
      .split("\n")
      .map((row) => row.split(" ")),
  );
  const files = [];
  let i = 0,
    j = 0,
    cursor = 0;
  while (i < raw.length) {
    const [oldMode, newMode, before, after, kind] = raw[i++]
      .slice(1)
      .split(" ");
    const previous_filename = kind.startsWith("R") ? raw[i++] : undefined;
    const filename = raw[i++];
    const entry = /^([^\t]+)\t([^\t]+)\t([\s\S]*)$/.exec(stats[j++]);
    if (!entry) throw new Error("Git file statistics missing");
    const old = entry[3] ? undefined : stats[j++];
    const path = entry[3] || stats[j++];
    if (!filename || path !== filename || previous_filename !== old)
      throw new Error("Git manifests disagree");
    const status = {
      A: "added",
      D: "removed",
      M: "modified",
      R: "renamed",
      T: "changed",
    }[kind[0]];
    if (!status) throw new Error("Unknown Git change type");
    const file = {
      filename,
      previous_filename,
      status,
      oldMode,
      newMode,
      before,
      after,
      additions: 0,
      deletions: 0,
    };
    // Git emits one raw T record but separate delete and create patches.
    const parts = [blocks[cursor++]];
    if (kind === "T") {
      parts.push(blocks[cursor++]);
      if (
        !parts[0]?.split("\n")[1]?.startsWith("deleted file mode " + oldMode) ||
        !parts[1]?.split("\n")[1]?.startsWith("new file mode " + newMode)
      )
        throw new Error("Invalid Git type change");
    }
    const block = parts.join("");
    if (!block) throw new Error("Missing Git patch");
    if (entry[1] === "-" && entry[2] === "-") {
      const size = (sha) => (/^0+$/.test(sha) ? 0 : Number(byteSize.get(sha)));
      file.binary = { beforeBytes: size(before), afterBytes: size(after) };
      if (
        !Object.values(file.binary).every(Number.isSafeInteger) ||
        !/^Binary files .* differ$/m.test(block)
      )
        throw new Error("Unverified binary change");
    } else {
      file.additions = Number(entry[1]);
      file.deletions = Number(entry[2]);
      const patch = parts
        .map((part) => {
          const start = part.search(/^@@ /m);
          return start < 0 ? "" : part.slice(start);
        })
        .join("");
      if (patch) file.patch = patch.replace(/\n$/, "");
      else if (before === after) file.metadataOnly = true;
      else if (
        [before, after].includes("e69de29bb2d1d6434b8b29ae775ad8c2e48c5391")
      )
        file.empty = true;
    }
    files.push(file);
  }
  if (blocks.length !== cursor || j !== stats.length - 1 || stats[j] !== "")
    throw new Error("Unmatched Git changes");
  return files;
}

export function nativeTotals(files) {
  return {
    changed_files: files.length,
    additions: files.reduce((n, f) => n + f.additions, 0),
    deletions: files.reduce((n, f) => n + f.deletions, 0),
  };
}

export async function localComparison(client, target, pr) {
  const { execFile } = await import("node:child_process");
  const { promisify } = await import("node:util");
  const { mkdtemp, readFile, rm } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { owner, repo } = target;
  const { data } = await client.rest.repos.compareCommitsWithBasehead({
    owner,
    repo,
    basehead: pr.base.sha + "..." + pr.head.sha,
    per_page: 1,
  });
  const args = revisions(owner, repo, data.merge_base_commit.sha, pr.head.sha);
  const auth = await client.auth();
  const cwd = await mkdtemp(tmpdir() + "/approvabot-");
  try {
    await promisify(execFile)("sh", ["-c", collectScript, "review", ...args], {
      cwd,
      timeout: 600000,
      env: {
        PATH: process.env.PATH,
        GIT_CONFIG_COUNT: "1",
        GIT_CONFIG_KEY_0: "http.https://github.com/.extraheader",
        GIT_CONFIG_VALUE_0:
          "Authorization: Basic " +
          Buffer.from("x-access-token:" + auth.token).toString("base64"),
      },
    }).catch(() => {
      throw new Error("Could not fetch the exact Git comparison");
    });
    return parseNative(
      ...(await Promise.all(
        ["changes", "counts", "sizes"].map((f) => readFile(cwd + "/" + f)),
      )),
    );
  } finally {
    await rm(cwd, { recursive: true, force: true });
  }
}

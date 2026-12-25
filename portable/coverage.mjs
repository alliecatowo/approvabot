import { createHash } from "node:crypto";
import { isUtf8 } from "node:buffer";

// GitHub identifies an added file by its head blob and a removed file by
// its old blob. A single blob cannot reconstruct both sides of a modification.
export async function prepareFiles(client, target, pr, listed) {
  const files = listed.map(
    ({ filename, status, previous_filename, additions, deletions, patch }) => ({
      filename,
      status,
      previous_filename,
      additions,
      deletions,
      patch,
    }),
  );
  const missing = files.flatMap((file, i) => (completePatch(file) ? [] : [i]));
  if (!missing.length) {
    requireCoverage(pr, files);
    return files;
  }
  const possible = missing.every(
    (i) =>
      ["added", "removed"].includes(files[i].status) &&
      /^[0-9a-f]{40}$/.test(listed[i].sha),
  );
  if (!possible || !client.rest.git?.getBlob) requireCoverage(pr, files);
  let next = 0,
    stopped = false;
  async function recover() {
    while (!stopped && next < missing.length) {
      const i = missing[next++],
        file = files[i],
        sha = listed[i].sha;
      const { data } = await client.rest.git.getBlob({
        owner: target.owner,
        repo: target.repo,
        file_sha: sha,
      });
      if (
        data.sha !== sha ||
        data.encoding !== "base64" ||
        typeof data.content !== "string"
      ) {
        stopped = true;
        return;
      }
      const raw = Buffer.from(data.content, "base64");

      if (
        raw.length !== data.size ||
        raw.includes(0) ||
        !isUtf8(raw) ||
        createHash("sha1")
          .update("blob " + raw.length + "\0")
          .update(raw)
          .digest("hex") !== sha
      ) {
        stopped = true;
        return;
      }
      const added = file.status === "added";
      const lines = raw.length
        ? raw.toString("utf8").replace(/\n$/, "").split("\n")
        : [];
      const n = lines.length;
      if (
        file.additions !== (added ? n : 0) ||
        file.deletions !== (added ? 0 : n)
      ) {
        stopped = true;
        return;
      }
      if (!n) {
        file.empty = true;
        file.patch = undefined;
        continue;
      }
      file.patch =
        (added ? "@@ -0,0 +1," + n : "@@ -1," + n + " +0,0") +
        " @@\n" +
        lines.map((line) => (added ? "+" : "-") + line).join("\n") +
        (raw.at(-1) === 10 ? "" : "\n\\ No newline at end of file");
    }
  }
  await Promise.all(
    Array.from({ length: Math.min(3, missing.length) }, recover),
  );
  requireCoverage(pr, files);
  return files;
}

// Validate the supplied patches before the provider sees them. Even matching
// totals cannot prove a context line wasn't cut off in the final hunk.
export function completePatch(file) {
  if (!file.patch)
    return (
      ((file.status === "renamed" &&
        !!file.previous_filename &&
        (!file.before || file.before === file.after)) ||
        (file.metadataOnly === true &&
          file.before &&
          file.before === file.after) ||
        (file.binary &&
          /^[0-9a-f]{40}$/.test(file.before) &&
          /^[0-9a-f]{40}$/.test(file.after) &&
          Number.isSafeInteger(file.binary.beforeBytes) &&
          Number.isSafeInteger(file.binary.afterBytes)) ||
        (file.empty === true && ["added", "removed"].includes(file.status))) &&
      file.additions === 0 &&
      file.deletions === 0
    );
  let left = 0,
    right = 0,
    added = 0,
    removed = 0,
    hunks = 0;
  for (const line of file.patch.replace(/\n$/, "").split("\n")) {
    const h = /^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@/.exec(line);
    if (h) {
      if (left || right) return false;
      left = Number(h[1] ?? 1);
      right = Number(h[2] ?? 1);
      hunks++;
    } else if (line.startsWith("+")) {
      right--;
      added++;
    } else if (line.startsWith("-")) {
      left--;
      removed++;
    } else if (line.startsWith(" ")) {
      left--;
      right--;
    } else if (!line.startsWith("\\ No newline at end of file")) return false;
    if (left < 0 || right < 0) return false;
  }
  return (
    hunks > 0 &&
    !left &&
    !right &&
    added === file.additions &&
    removed === file.deletions
  );
}

export function requireCoverage(pr, files) {
  const missing = files.filter((f) => !completePatch(f));
  const reasons = [];
  const count = new Set(files.map((f) => f.filename)).size;
  if (!count || count !== files.length || count !== pr.changed_files)
    reasons.push(count + " distinct files of " + pr.changed_files);
  for (const key of ["additions", "deletions"]) {
    const sum = files.reduce((s, f) => s + f[key], 0);
    if (pr[key] !== undefined && pr[key] !== sum)
      reasons.push(sum + " of " + pr[key] + " " + key);
  }
  if (missing.length)
    reasons.push(
      missing.length +
        " missing, binary or incomplete patches (including " +
        missing
          .slice(0, 3)
          .map((f) => f.filename.replace(/[^a-zA-Z0-9._/-]/g, "_"))
          .join(", ") +
        ")",
    );
  if (reasons.length)
    throw new Error(
      "Incomplete diff for " +
        pr.changed_files +
        " files. " +
        reasons.join(". ") +
        ". No review was posted. Supply the missing text or separate unverifiable files before retrying.",
    );
}

export function requireReadable(text) {
  if (
    typeof text !== "string" ||
    !text.trim() ||
    /\bpartial review\b|\b(?:reviewed|inspected) only\b|\b(?:did not|could not|unable to) (?:review|inspect|read) (?:all|every)\b|(?:bash|tool|access|permission|diff|checkout|command).{0,48}(?:denied|blocked|not permitted|unavailable)|(?:could not|couldn't|cannot|can't|unable to|never|did not|didn't|failed to).{0,45}(?:read|review|inspect|access|retrieve|load|obtain|see).{0,30}(?:diff|patch|changes|pull request)|nothing to restate|(?:review|diff|patch) (?:was |is )?(?:truncated|incomplete)/i.test(
      text.replace(/\s+/g, " "),
    )
  )
    throw new Error(
      "Incomplete review. The reviewer could not confirm reading the diff.",
    );
}

// Segment hunks without changing source coordinates. A very long single line
// occupies several segments at the same line number with explicit offsets.
function splitFile(file, limit) {
  const parts = [];
  const overhead =
    Buffer.byteLength(JSON.stringify({ ...file, patch: "" })) + 320;
  const budget = limit - overhead;
  if (!file.patch || budget < 128)
    throw new Error("Cannot fit file metadata in one prompt");
  let old = 0,
    current = 0,
    startOld,
    startNew,
    rows = [],
    bytes = 0,
    fragment;
  function flush() {
    if (!rows.length) return;
    const additions = rows.filter((row) => row.startsWith("+")).length;
    const deletions = rows.filter((row) => row.startsWith("-")).length;
    const context = rows.filter((row) => row.startsWith(" ")).length;
    const patch =
      "@@ -" +
      startOld +
      "," +
      (deletions + context) +
      " +" +
      startNew +
      "," +
      (additions + context) +
      " @@\n" +
      rows.join("\n");
    const part = {
      ...file,
      patch,
      additions,
      deletions,
      segment: parts.length + 1,
      fragment,
    };
    if (
      !completePatch(part) ||
      Buffer.byteLength(JSON.stringify(part)) + 1 > limit
    )
      throw new Error("Could not validate split patch");
    parts.push([part]);
    rows = [];
    bytes = 0;
    fragment = undefined;
  }
  function append(row, size) {
    if (bytes + size > budget) flush();
    if (!rows.length) {
      startOld = old;
      startNew = current;
    }
    rows.push(row);
    bytes += size;
  }
  const lines = file.patch.replace(/\n$/, "").split("\n");
  for (let i = 0; i < lines.length; i++) {
    const row = lines[i];
    const h = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(row);
    if (h) {
      flush();
      old = Number(h[1]);
      current = Number(h[2]);
      continue;
    }
    if (row.startsWith("\\ No newline")) {
      rows.push(row);
      continue;
    }
    const size = Buffer.byteLength(JSON.stringify(row));
    if (size <= budget) append(row, size);
    else {
      flush();
      let offset = 1;
      while (offset < row.length) {
        let end = Math.min(row.length, offset + Math.floor(budget / 6) - 2);
        if (end < row.length && /[\uD800-\uDBFF]/.test(row[end - 1])) end--;
        const piece = row[0] + row.slice(offset, end);
        fragment = { offset: offset - 1, total: row.length - 1 };
        append(piece, Buffer.byteLength(JSON.stringify(piece)));
        if (end < row.length) flush();
        offset = end;
      }
    }
    if (row[0] !== "+") old++;
    if (row[0] !== "-") current++;
    if (fragment && !lines[i + 1]?.startsWith("\\ No newline")) flush();
  }
  flush();
  if (!parts.length) throw new Error("Empty split patch");
  for (const [part] of parts) part.segments = parts.length;
  return parts;
}

export function partition(files, limit = 180000) {
  const groups = [];
  let size = 0;
  for (const f of files) {
    const n = Buffer.byteLength(JSON.stringify(f)) + 1;
    if (n > limit) {
      for (const piece of splitFile(f, limit)) groups.push(piece);
      size = 0;
      continue;
    }
    if (!size || size + n > limit) {
      groups.push([]);
      size = 0;
    }
    groups.at(-1).push(f);
    size += n;
  }
  return groups;
}

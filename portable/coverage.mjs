// Validate the supplied patches before the provider sees them. Even matching
// totals cannot prove a context line wasn't cut off in the final hunk.
export function completePatch(file) {
  if (!file.patch)
    return (
      file.status === "renamed" &&
      !!file.previous_filename &&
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
        ". No verdict. Split out generated or binary changes for separate review.",
    );
}

export function requireReadable(text) {
  if (
    typeof text !== "string" ||
    !text.trim() ||
    /(?:bash|tool|access|permission|diff|checkout|command).{0,48}(?:denied|blocked|not permitted|unavailable)|(?:could not|couldn't|cannot|can't|unable to|never|did not|didn't|failed to).{0,45}(?:read|review|inspect|access|retrieve|load|obtain|see).{0,30}(?:diff|patch|changes|pull request)|nothing to restate|(?:review|diff|patch) (?:was |is )?(?:truncated|incomplete)/i.test(
      text.replace(/\s+/g, " "),
    )
  )
    throw new Error(
      "Incomplete review. The reviewer could not confirm reading the diff.",
    );
}

export function partition(files, limit = 180000) {
  const groups = [];
  let size = 0;
  for (const f of files) {
    const n = Buffer.byteLength(JSON.stringify(f)) + 1;
    if (n > limit)
      throw new Error(
        "Incomplete review. A single patch exceeds the per-batch limit.",
      );
    if (!size || size + n > limit) {
      groups.push([]);
      size = 0;
    }
    groups.at(-1).push(f);
    size += n;
  }
  if (groups.length > 32)
    throw new Error("Incomplete review. More than 32 review batches required.");
  return groups;
}

/** Lines a review comment can anchor to, per GitHub's rules: changed or context lines inside a hunk. */
export interface Anchors {
  right: Set<number>;
  left: Set<number>;
  /** [start, end] ranges of new-file lines per hunk, for multi-line comments. */
  rightHunks: Array<[number, number]>;
}

export function parsePatch(patch: string | undefined | null): Anchors {
  const anchors: Anchors = { right: new Set(), left: new Set(), rightHunks: [] };
  if (!patch) return anchors;
  let oldLine = 0;
  let newLine = 0;
  let hunk: [number, number] | null = null;
  for (const raw of patch.split("\n")) {
    const line = raw.endsWith("\r") ? raw.slice(0, -1) : raw;
    const header = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
    if (header) {
      oldLine = Number(header[1]);
      newLine = Number(header[2]);
      hunk = [newLine, newLine - 1];
      anchors.rightHunks.push(hunk);
      continue;
    }
    if (!hunk) continue;
    const kind = line[0];
    if (kind === "+") {
      anchors.right.add(newLine);
      hunk[1] = newLine;
      newLine++;
    } else if (kind === "-") {
      anchors.left.add(oldLine);
      oldLine++;
    } else if (kind === " " || line === "") {
      anchors.right.add(newLine);
      hunk[1] = newLine;
      oldLine++;
      newLine++;
    }
    // "\ No newline at end of file" and anything else: ignore
  }
  return anchors;
}

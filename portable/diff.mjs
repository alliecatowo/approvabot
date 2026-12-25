export function parsePatch(patch) {
  const anchors = {
    added: new Map(),
    right: new Set(),
    left: new Set(),
    rightHunks: [],
  };
  if (!patch) return anchors;
  let oldLine = 0;
  let newLine = 0;
  let hunk = null;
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
      anchors.added.set(newLine, line);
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

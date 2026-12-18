import { describe, expect, it } from "vitest";
import { numberPatch, parsePatch, sameHunk } from "../src/diff.js";

const patch = `@@ -1,4 +1,5 @@
 import a
-old()
+new()
+extra()
 keep
 tail
@@ -20,2 +21,2 @@ def f():
-    return 1
+    return 2
 end`;

describe("parsePatch", () => {
  it("collects RIGHT lines for additions and context, LEFT for deletions", () => {
    const a = parsePatch(patch);
    expect([...a.right]).toEqual([1, 2, 3, 4, 5, 21, 22]);
    expect([...a.left]).toEqual([2, 20]);
    expect(a.rightHunks).toEqual([[1, 5], [21, 22]]);
    expect(sameHunk(a, 2, 4)).toBe(true);
    expect(sameHunk(a, 4, 21)).toBe(false);
  });
  it("handles CRLF and no-newline markers", () => {
    const a = parsePatch("@@ -1 +1 @@\r\n-a\r\n+b\r\n\\ No newline at end of file");
    expect([...a.right]).toEqual([1]);
    expect([...a.left]).toEqual([1]);
  });
  it("is empty for missing patches", () => {
    expect(parsePatch(undefined).right.size).toBe(0);
  });
});

describe("numberPatch", () => {
  it("prefixes new line numbers and L-prefixed old numbers", () => {
    const out = numberPatch(patch).split("\n");
    expect(out[2]).toBe("   L2 -old()");
    expect(out[3]).toBe("    2 +new()");
    expect(out.at(-1)).toBe("   22  end");
  });
});

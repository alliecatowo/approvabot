import { parsePatch as parse } from "../portable/diff.mjs";

/** Lines a review comment can anchor to, per GitHub's rules: changed or context lines inside a hunk. */
export interface Anchors {
  right: Set<number>;
  left: Set<number>;
  /** [start, end] ranges of new-file lines per hunk, for multi-line comments. */
  rightHunks: Array<[number, number]>;
}

export function parsePatch(patch: string | undefined | null): Anchors {
  return parse(patch) as Anchors;
}

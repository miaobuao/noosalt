import assert from "node:assert/strict";
import { test } from "node:test";
import { collapseUnchangedDiff, computeLineDiff } from "../src/diff.ts";

test("computeLineDiff reports identical documents cleanly", () => {
  const res = computeLineDiff("alpha\nbeta\ngamma", "alpha\r\nbeta\r\ngamma");
  assert.equal(res.identical, true);
  assert.equal(res.added, 0);
  assert.equal(res.removed, 0);
  assert.equal(res.truncated, false);
  assert.equal(res.lines.length, 3);
  assert.deepEqual(
    res.lines.map((l) => l.kind),
    ["equal", "equal", "equal"],
  );
});

test("computeLineDiff produces minimal LCS edits with line numbers", () => {
  const oldText = ["one", "two", "three", "four"].join("\n");
  const newText = ["one", "TWO", "three", "three-half", "four"].join("\n");
  const res = computeLineDiff(oldText, newText);
  assert.equal(res.identical, false);
  assert.equal(res.removed, 1);
  assert.equal(res.added, 2);
  assert.deepEqual(
    res.lines.map((l) => [l.kind, l.text, l.oldLine, l.newLine]),
    [
      ["equal", "one", 1, 1],
      ["remove", "two", 2, null],
      ["add", "TWO", null, 2],
      ["equal", "three", 3, 3],
      ["add", "three-half", null, 4],
      ["equal", "four", 4, 5],
    ],
  );
});

test("computeLineDiff falls back cleanly when middle slice exceeds cell budget", () => {
  const a = Array.from({ length: 40 }, (_, i) => `old-${i}`).join("\n");
  const b = Array.from({ length: 40 }, (_, i) => `new-${i}`).join("\n");
  const res = computeLineDiff(a, b, 100);
  assert.equal(res.truncated, true);
  assert.equal(res.removed, 40);
  assert.equal(res.added, 40);
});

test("collapseUnchangedDiff folds long unchanged spans around changes", () => {
  const base = Array.from({ length: 20 }, (_, i) => `line ${i + 1}`);
  const next = base.slice();
  next[10] = "line 11 EDITED";
  const diff = computeLineDiff(base.join("\n"), next.join("\n"));
  const collapsed = collapseUnchangedDiff(diff.lines, 2);
  assert.equal(collapsed[0].kind, "fold");
  assert.equal(collapsed[0].skippedCount, 8);
  assert.equal(collapsed.at(-1).kind, "fold");
  assert.equal(collapsed.at(-1).skippedCount, 7);
  assert.equal(
    collapsed.some((e) => e.kind === "add" && e.text === "line 11 EDITED"),
    true,
  );
});

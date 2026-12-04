import test from "node:test";
import assert from "node:assert/strict";
import {
  collapseUnchangedDiff,
  computeInlineLineHighlights,
  computeLineDiff,
  findCommonAncestorVersionHex,
  formatConflictMarkedText,
  mergeThreeWay,
  resolveMergeRegions,
} from "../src/diff.ts";
import {
  autoMergeLocalConflictCrdt,
  autoMergeMultiTipCrdt,
} from "../src/conflictSession.ts";

test("computeLineDiff reports identical documents without changes", () => {
  const res = computeLineDiff("alpha\nbeta\ngamma", "alpha\r\nbeta\r\ngamma");
  assert.equal(res.identical, true);
  assert.equal(res.added, 0);
  assert.equal(res.removed, 0);
  assert.equal(res.truncated, false);
  assert.equal(res.lines.length, 3);
  assert.deepEqual(
    res.lines.map((l) => [l.kind, l.oldLine, l.newLine, l.text]),
    [
      ["equal", 1, 1, "alpha"],
      ["equal", 2, 2, "beta"],
      ["equal", 3, 3, "gamma"],
    ],
  );
});

test("computeLineDiff computes additions, removals, and inline character highlights", () => {
  const res = computeLineDiff(
    "# Title\nconst count = 10;\nkeep\nremove-me",
    "# Title\nconst total = 20;\nkeep\nadded-tail",
  );
  assert.equal(res.identical, false);
  assert.equal(res.added, 2);
  assert.equal(res.removed, 2);
  assert.equal(res.truncated, false);

  const remModified = res.lines.find((l) => l.kind === "remove" && l.text === "const count = 10;");
  const addModified = res.lines.find((l) => l.kind === "add" && l.text === "const total = 20;");
  assert.ok(remModified?.segments, "modified removed line should carry inline segments");
  assert.ok(addModified?.segments, "modified added line should carry inline segments");
  assert.equal(remModified.segments.map((s) => s.text).join(""), remModified.text);
  assert.equal(addModified.segments.map((s) => s.text).join(""), addModified.text);
  assert.ok(remModified.segments.some((s) => s.changed && s.text.includes("count")));
  assert.ok(addModified.segments.some((s) => s.changed && s.text.includes("total")));

  // Completely unrelated lines skip noisy confetti inline highlights
  const remUnrelated = res.lines.find((l) => l.kind === "remove" && l.text === "remove-me");
  const addUnrelated = res.lines.find((l) => l.kind === "add" && l.text === "added-tail");
  assert.equal(remUnrelated?.segments, undefined);
  assert.equal(addUnrelated?.segments, undefined);
});

test("computeInlineLineHighlights handles CJK single-character edits accurately", () => {
  const res = computeInlineLineHighlights(
    "我们实现 CRDT 了吗？",
    "我们已经实现 CRDT 了吗？",
  );
  assert.ok(res);
  assert.equal(res.oldSegments.map((s) => s.text).join(""), "我们实现 CRDT 了吗？");
  assert.equal(res.newSegments.map((s) => s.text).join(""), "我们已经实现 CRDT 了吗？");
  const changedNew = res.newSegments.filter((s) => s.changed).map((s) => s.text);
  assert.deepEqual(changedNew, ["已经"]);
});

test("computeLineDiff truncates safely when edit distance exceeds bound", () => {
  const oldText = Array.from({ length: 40 }, (_, i) => `old-${i}`).join("\n");
  const newText = Array.from({ length: 40 }, (_, i) => `new-${i}`).join("\n");
  const res = computeLineDiff(oldText, newText, 10);
  assert.equal(res.truncated, true);
  assert.equal(res.removed, 40);
  assert.equal(res.added, 40);
});

test("collapseUnchangedDiff folds large unchanged runs around context", () => {
  const oldLines = Array.from({ length: 30 }, (_, i) => `line ${i + 1}`);
  const newLines = oldLines.slice();
  newLines[15] = "line 16 EDITED";
  const diff = computeLineDiff(oldLines.join("\n"), newLines.join("\n"));
  const collapsed = collapseUnchangedDiff(diff.lines, 2);
  const folds = collapsed.filter((e) => e.kind === "fold");
  assert.equal(folds.length, 2);
  assert.equal(folds[0].skippedCount, 13);
  assert.equal(folds[1].skippedCount, 12);
});

test("findCommonAncestorVersionHex finds exact DAG LCA across diamond and merge graphs", () => {
  const versions = [
    { versionHex: "v0", parentVersionHexes: [] },
    { versionHex: "v1", parentVersionHexes: ["v0"] },
    { versionHex: "v2a", parentVersionHexes: ["v1"] },
    { versionHex: "v2b", parentVersionHexes: ["v1"] },
    { versionHex: "v3-merge", parentVersionHexes: ["v2a", "v2b"] },
    { versionHex: "v4a", parentVersionHexes: ["v3-merge"] },
    { versionHex: "v4b", parentVersionHexes: ["v3-merge"] },
  ];
  assert.equal(findCommonAncestorVersionHex(versions, "v2a", "v2b"), "v1");
  assert.equal(findCommonAncestorVersionHex(versions, "v4a", "v4b"), "v3-merge");
  assert.equal(findCommonAncestorVersionHex(versions, "v4a", "v2b"), "v2b");
  assert.equal(findCommonAncestorVersionHex(versions, "v1", "v1"), "v1");
  assert.equal(findCommonAncestorVersionHex(versions, "v4a", "unknown"), null);
});

test("findCommonAncestorVersionHex guards against malformed cycles and missing parents", () => {
  const cyclic = [
    { versionHex: "a", parentVersionHexes: ["b"] },
    { versionHex: "b", parentVersionHexes: ["a"] },
  ];
  assert.equal(findCommonAncestorVersionHex(cyclic, "a", "b"), "b");

  const disconnected = [
    { versionHex: "a", parentVersionHexes: [] },
    { versionHex: "b", parentVersionHexes: [] },
  ];
  assert.equal(findCommonAncestorVersionHex(disconnected, "a", "b"), null);
});

test("mergeThreeWay cleanly auto-merges non-overlapping edits including adjacent lines", () => {
  const base = "line 1\nline 2\nline 3\nline 4\n";
  const ours = "line 1 (mine)\nline 2\nline 3\nline 4\n";
  const theirs = "line 1\nline 2 (remote)\nline 3\nline 4\nline 5 (appended)\n";
  const res = mergeThreeWay(base, ours, theirs);
  assert.equal(res.clean, true);
  assert.equal(res.conflictCount, 0);
  assert.equal(res.truncated, false);
  assert.equal(
    res.mergedText,
    "line 1 (mine)\nline 2 (remote)\nline 3\nline 4\nline 5 (appended)\n",
  );
});

test("mergeThreeWay converges cleanly when both sides make identical edits", () => {
  const base = "alpha\nbeta\ngamma";
  const ours = "alpha\nBETA\ngamma";
  const theirs = "alpha\nBETA\ngamma\ndelta";
  const res = mergeThreeWay(base, ours, theirs);
  assert.equal(res.clean, true);
  assert.equal(res.conflictCount, 0);
  assert.equal(res.mergedText, "alpha\nBETA\ngamma\ndelta");
});

test("mergeThreeWay isolates overlapping conflicts while auto-merging clean hunks", () => {
  const base = "# Doc\n\nSection A: v1\n\nSection B: v1\n\nSection C: v1\n";
  const ours = "# Doc\n\nSection A: mine\n\nSection B: mine\n\nSection C: v1\n";
  const theirs = "# Doc\n\nSection A: v1\n\nSection B: remote\n\nSection C: remote\n";

  const res = mergeThreeWay(base, ours, theirs, {
    labels: { ours: "Local", theirs: "Remote" },
  });
  assert.equal(res.clean, false);
  assert.equal(res.conflictCount, 1);
  assert.ok(res.mergedText.includes("Section A: mine"));
  assert.ok(res.mergedText.includes("Section C: remote"));
  assert.ok(res.mergedText.includes("<<<<<<< Local\nSection B: mine\n=======\nSection B: remote\n>>>>>>> Remote"));

  const conflict = res.regions.find((r) => r.kind === "conflict");
  assert.ok(conflict);
  assert.deepEqual(conflict.baseLines, ["Section B: v1"]);
  assert.deepEqual(conflict.oursLines, ["Section B: mine"]);
  assert.deepEqual(conflict.theirsLines, ["Section B: remote"]);

  assert.equal(
    resolveMergeRegions(res.regions, { [conflict.id]: "ours" }, res.trailingNewline),
    "# Doc\n\nSection A: mine\n\nSection B: mine\n\nSection C: remote\n",
  );
  assert.equal(
    resolveMergeRegions(res.regions, { [conflict.id]: "theirs" }, res.trailingNewline),
    "# Doc\n\nSection A: mine\n\nSection B: remote\n\nSection C: remote\n",
  );
  assert.equal(
    resolveMergeRegions(res.regions, { [conflict.id]: "both" }, res.trailingNewline),
    "# Doc\n\nSection A: mine\n\nSection B: mine\nSection B: remote\n\nSection C: remote\n",
  );
  assert.equal(
    resolveMergeRegions(res.regions, { [conflict.id]: { custom: "Section B: combined" } }, res.trailingNewline),
    "# Doc\n\nSection A: mine\n\nSection B: combined\n\nSection C: remote\n",
  );
});

test("mergeThreeWay detects conflicting pure insertions at the exact same anchor", () => {
  const base = "top\nbottom";
  const ours = "top\nmine-mid\nbottom";
  const theirs = "top\nremote-mid\nbottom";
  const res = mergeThreeWay(base, ours, theirs);
  assert.equal(res.clean, false);
  assert.equal(res.conflictCount, 1);
  const formatted = formatConflictMarkedText(res.regions, res.trailingNewline, {
    ours: "Mine",
    theirs: "Theirs",
  });
  assert.ok(formatted.includes("<<<<<<< Mine\nmine-mid\n=======\nremote-mid\n>>>>>>> Theirs"));
});

test("autoMergeLocalConflictCrdt auto-merges same-line edits and commits via writeCas", async () => {
  const contents = new Map([
    ["v1", "我们实现 CRDT 了吗？\nfooter\n"],
    ["v2", "我们实现 Markdown CRDT 了吗？\nfooter (remote)\n"],
  ]);
  const calls = [];
  const mockFs = {
    readText: async () => contents.get("v2"),
    versions: {
      list: async () => [
        { versionHex: "v1", authorUserHex: "aa", authorDeviceHex: "11", totalLength: 18, parentCount: 0, parentVersionHexes: [] },
        { versionHex: "v2", authorUserHex: "bb", authorDeviceHex: "22", totalLength: 27, parentCount: 1, parentVersionHexes: ["v1"] },
      ],
      tips: async () => [{ versionHex: "v2", size: 27 }],
      readText: async (_path, hex) => contents.get(hex),
      writeCas: async (_path, content, expected) => {
        calls.push({ kind: "writeCas", content, expected });
        return "v3";
      },
      merge: async (_path, parents, content) => {
        calls.push({ kind: "merge", parents, content });
        return "v3-merge";
      },
    },
  };

  const result = await autoMergeLocalConflictCrdt(mockFs, "/doc.md", {
    baseText: "我们实现 CRDT 了吗？\nfooter\n",
    baseVersionHex: "v1",
    oursText: "我们实现了 CRDT 了吗？\nfooter\n",
  });
  assert.equal(result.versionHex, "v3");
  assert.equal(
    result.mergedText,
    "我们实现了 Markdown CRDT 了吗？\nfooter (remote)\n",
  );
  assert.deepEqual(calls, [
    {
      kind: "writeCas",
      content: "我们实现了 Markdown CRDT 了吗？\nfooter (remote)\n",
      expected: "v2",
    },
  ]);
});

test("autoMergeMultiTipCrdt uses DAG LCA to auto-merge offline forks (including same-line edits) and commits via versions.merge", async () => {
  const contents = new Map([
    ["v1", "const count = 1;\nA\nB\nC\n"],
    ["v2a", "const total = 1;\nA-left\nB\nC\n"],
    ["v2b", "const count = 2;\nA\nB\nC-right\n"],
  ]);
  const calls = [];
  const mockFs = {
    readText: async () => contents.get("v2a"),
    versions: {
      list: async () => [
        { versionHex: "v1", authorUserHex: "aa", authorDeviceHex: "11", totalLength: 23, parentCount: 0, parentVersionHexes: [] },
        { versionHex: "v2a", authorUserHex: "aa", authorDeviceHex: "11", totalLength: 28, parentCount: 1, parentVersionHexes: ["v1"] },
        { versionHex: "v2b", authorUserHex: "bb", authorDeviceHex: "22", totalLength: 29, parentCount: 1, parentVersionHexes: ["v1"] },
      ],
      tips: async () => [
        { versionHex: "v2a", size: 28 },
        { versionHex: "v2b", size: 29 },
      ],
      readText: async (_path, hex) => contents.get(hex),
      writeCas: async () => {
        throw new Error("should use versions.merge for multi-tip collapse");
      },
      merge: async (_path, parents, content) => {
        calls.push({ kind: "merge", parents, content });
        return "v3-merged";
      },
    },
  };

  const result = await autoMergeMultiTipCrdt(mockFs, "/notes.md");
  assert.ok(result);
  assert.equal(result.baseVersionHex, "v1");
  assert.deepEqual(result.parentVersionHexes, ["v2a", "v2b"]);
  assert.equal(result.versionHex, "v3-merged");
  assert.equal(result.mergedText, "const total = 2;\nA-left\nB\nC-right\n");
  assert.deepEqual(calls, [
    {
      kind: "merge",
      parents: ["v2a", "v2b"],
      content: "const total = 2;\nA-left\nB\nC-right\n",
    },
  ]);
});

test("autoMergeLocalConflictCrdt is deterministic and commutative for same-position edits with canonical keys", async () => {
  const runMerge = async (oursText, theirsText, oursKey, theirsKey) => {
    const mockFs = {
      readText: async () => theirsText,
      versions: {
        list: async () => [],
        tips: async () => [{ versionHex: theirsKey, size: theirsText.length }],
        readText: async () => theirsText,
        writeCas: async () => "v-merged",
        merge: async () => "v-merged",
      },
    };
    return autoMergeLocalConflictCrdt(mockFs, "/same-anchor.md", {
      baseText: "Hello world",
      baseVersionHex: "v0",
      oursText,
      oursKey,
    });
  };

  const ab = await runMerge("Hello Alice world", "Hello Bob world", "key-a", "key-b");
  const ba = await runMerge("Hello Bob world", "Hello Alice world", "key-b", "key-a");
  assert.equal(ab.mergedText, ba.mergedText);
  assert.ok(ab.mergedText.includes("Alice") && ab.mergedText.includes("Bob"));
});

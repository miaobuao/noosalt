import assert from "node:assert/strict";
import test from "node:test";
import {
  computeMarkdownStats,
  extractOutline,
  parseMarkdownTable,
} from "../src/editor/markdownUtils.ts";

test("extractOutline skips frontmatter and fenced code comments", () => {
  const md = [
    "---",
    "title: Architecture Notes",
    "---",
    "",
    "# Noosalt **Kernel**",
    "",
    "```bash",
    "# not a heading",
    "echo hi",
    "```",
    "",
    "## [Sync Pipeline](https://noosalt.dev)",
    "### `Loro` CRDT",
  ].join("\n");

  assert.deepEqual(extractOutline(md), [
    { level: 1, text: "Noosalt Kernel", line: 5 },
    { level: 2, text: "Sync Pipeline", line: 12 },
    { level: 3, text: "Loro CRDT", line: 13 },
  ]);
});

test("computeMarkdownStats counts CJK characters and Latin words accurately", () => {
  const stats = computeMarkdownStats("---\ntags: [a]\n---\n\n你好世界 Hello world 2026");
  // 4 CJK chars + 3 Latin/numeric tokens = 7 words
  assert.equal(stats.words, 7);
  assert.equal(stats.readingMinutes, 1);
  assert.equal(stats.lines, 5);
});

test("parseMarkdownTable parses headers, alignments, and escaped pipes", () => {
  const raw = [
    "| Feature | Status | Notes |",
    "| :--- | :---: | ---: |",
    "| Live Preview | **Ready** | `a \\| b` |",
    "| Code Mode | Ready | Instant |",
  ].join("\n");

  const parsed = parseMarkdownTable(raw);
  assert.ok(parsed);
  assert.deepEqual(parsed.headers, ["Feature", "Status", "Notes"]);
  assert.deepEqual(parsed.alignments, ["left", "center", "right"]);
  assert.deepEqual(parsed.rows, [
    ["Live Preview", "**Ready**", "`a | b`"],
    ["Code Mode", "Ready", "Instant"],
  ]);
});

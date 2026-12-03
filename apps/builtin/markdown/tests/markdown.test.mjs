import assert from "node:assert/strict";
import test from "node:test";
import {
  computeMarkdownStats,
  extractOutline,
  findHeadingLineBySlug,
  inferSafeRasterMime,
  isExternalHref,
  isSafeRasterDataUri,
  parseMarkdownTable,
  resolveMarkdownImagePath,
} from "../src/editor/markdownUtils.ts";

test("extractOutline skips frontmatter and fenced code comments", () => {
  const md = [
    "---",
    "title: Architecture Notes",
    "---",
    "",
    "# Space **Kernel**",
    "",
    "```bash",
    "# not a heading",
    "echo hi",
    "```",
    "",
    "## [Sync Pipeline](https://spacekernel.dev)",
    "### `Loro` CRDT",
  ].join("\n");

  assert.deepEqual(extractOutline(md), [
    { level: 1, text: "Space Kernel", line: 5 },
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

test("resolveMarkdownImagePath resolves safe raster paths and rejects traversal/svg/external", () => {
  assert.equal(
    resolveMarkdownImagePath("/data/notes/guide.md", "./images/chart.png"),
    "/data/notes/images/chart.png",
  );
  assert.equal(
    resolveMarkdownImagePath("/data/notes/guide.md", "../shared/pic.webp?v=2"),
    "/data/shared/pic.webp",
  );
  assert.equal(
    resolveMarkdownImagePath("/data/notes/guide.md", "/data/assets/logo.jpg"),
    "/data/assets/logo.jpg",
  );
  assert.equal(resolveMarkdownImagePath("/data/notes/guide.md", "../../../../etc/passwd.png"), null);
  assert.equal(resolveMarkdownImagePath("/data/notes/guide.md", "./diagram.svg"), null);
  assert.equal(resolveMarkdownImagePath("/data/notes/guide.md", "https://example.com/a.png"), null);
  assert.equal(isSafeRasterDataUri("data:image/png;base64,iVBORw0KGgo="), true);
  assert.equal(isSafeRasterDataUri("data:image/svg+xml;base64,PHN2Zz4="), false);
  assert.equal(inferSafeRasterMime("photo.JPG"), "image/jpeg");
  assert.equal(inferSafeRasterMime("icon.svg"), null);
  assert.equal(isExternalHref("https://example.com"), true);
  assert.equal(isExternalHref("mailto:a@b.com"), true);
  assert.equal(isExternalHref(["javascript", "alert(1)"].join(":")), false);
});

test("findHeadingLineBySlug resolves heading anchors", () => {
  const outline = extractOutline("# Intro\n\n## Sync Pipeline\n\n### 中文标题");
  assert.equal(findHeadingLineBySlug(outline, "#sync-pipeline"), 3);
  assert.equal(findHeadingLineBySlug(outline, "#中文标题"), 5);
  assert.equal(findHeadingLineBySlug(outline, "#missing"), null);
});

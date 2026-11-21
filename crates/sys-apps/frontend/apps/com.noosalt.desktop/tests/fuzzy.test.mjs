import assert from "node:assert/strict";
import { test } from "node:test";
import { fuzzyMatchToken, matchFuzzyFields } from "../src/search/fuzzy.ts";

test("subsequence matching supports initials and skipped chars", () => {
  const asMatch = fuzzyMatchToken("as", "App Store");
  assert.ok(asMatch);
  assert.deepEqual(asMatch.indices, [0, 4]);

  const tedMatch = fuzzyMatchToken("ted", "Text Editor");
  assert.ok(tedMatch);
  assert.deepEqual(tedMatch.indices, [0, 5, 6]);

  const notesMatch = fuzzyMatchToken("nmd", "notes.md");
  assert.ok(notesMatch);
  assert.deepEqual(notesMatch.indices, [0, 6, 7]);

  const readmeMatch = fuzzyMatchToken("rmd", "README.md");
  assert.ok(readmeMatch);
  assert.deepEqual(readmeMatch.indices, [0, 7, 8]);

  const zhMatch = fuzzyMatchToken("文编", "文本编辑器");
  assert.ok(zhMatch);
  assert.deepEqual(zhMatch.indices, [0, 2]);
});

test("scoring prefers boundary and contiguous segments over scattered matches", () => {
  const md = fuzzyMatchToken("md", "README.md");
  assert.ok(md);
  assert.deepEqual(md.indices, [7, 8]);

  const st = fuzzyMatchToken("st", "Space Store");
  assert.ok(st);
  assert.deepEqual(st.indices, [6, 7]);

  const exact = fuzzyMatchToken("files", "Files");
  const partial = fuzzyMatchToken("files", "Files Archive");
  assert.ok(exact && partial);
  assert.ok(exact.score > partial.score);
});

test("rejects non-subsequence queries", () => {
  assert.equal(fuzzyMatchToken("ba", "abc"), null);
  assert.equal(fuzzyMatchToken("xyz", "Files"), null);
  assert.equal(fuzzyMatchToken("abc", "ab"), null);
});

test("matchFuzzyFields handles multi-token queries and bilingual fields", () => {
  const multi = matchFuzzyFields("text md", [
    { text: "notes.md", weight: 10 },
    { text: "Text Editor", weight: 4 },
    { text: "text-editor", weight: 2 },
  ]);
  assert.ok(multi);
  assert.deepEqual(multi.primaryIndices, [6, 7]);

  const zhEn = matchFuzzyFields("as", [
    { text: "应用商店", weight: 8 },
    { text: "App Store", weight: 4 },
    { text: "app-store", weight: 2 },
  ]);
  assert.ok(zhEn);
  assert.deepEqual(zhEn.primaryIndices, []);

  assert.equal(
    matchFuzzyFields("as files", [
      { text: "App Store", weight: 8 },
      { text: "app-store", weight: 2 },
    ]),
    null,
  );
});

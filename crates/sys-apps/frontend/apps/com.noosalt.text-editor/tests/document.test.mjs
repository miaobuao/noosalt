import assert from "node:assert/strict";
import test from "node:test";
import {
  decodeDocumentBytes,
  encodeDocumentText,
  formatByteSize,
  parseGotoInput,
} from "../../../packages/editor-core/src/document.ts";
import {
  detectLanguageId,
  resolveLanguageAlias,
} from "../../../packages/editor-core/src/languageRegistry.ts";

test("decodeDocumentBytes handles UTF-8 LF, CRLF, BOM, and round-trip encoding", () => {
  const lfBytes = new TextEncoder().encode("alpha\nbeta\n");
  const lfDoc = decodeDocumentBytes(lfBytes);
  assert.equal(lfDoc.isBinary, false);
  assert.equal(lfDoc.eol, "LF");
  assert.equal(lfDoc.hasBom, false);
  assert.equal(lfDoc.text, "alpha\nbeta\n");
  assert.deepEqual(
    encodeDocumentText(lfDoc.text, lfDoc.eol, lfDoc.hasBom),
    lfBytes,
  );

  const crlfBytes = new TextEncoder().encode("one\r\ntwo\r\nthree");
  const crlfDoc = decodeDocumentBytes(crlfBytes);
  assert.equal(crlfDoc.isBinary, false);
  assert.equal(crlfDoc.eol, "CRLF");
  assert.equal(crlfDoc.text, "one\ntwo\nthree");
  assert.deepEqual(
    encodeDocumentText(crlfDoc.text, crlfDoc.eol, crlfDoc.hasBom),
    crlfBytes,
  );

  const bomBody = new TextEncoder().encode("你好\r\n世界");
  const bomBytes = new Uint8Array(bomBody.length + 3);
  bomBytes.set([0xef, 0xbb, 0xbf], 0);
  bomBytes.set(bomBody, 3);
  const bomDoc = decodeDocumentBytes(bomBytes);
  assert.equal(bomDoc.isBinary, false);
  assert.equal(bomDoc.hasBom, true);
  assert.equal(bomDoc.eol, "CRLF");
  assert.equal(bomDoc.text, "你好\n世界");
  assert.deepEqual(
    encodeDocumentText(bomDoc.text, bomDoc.eol, bomDoc.hasBom),
    bomBytes,
  );
});

test("decodeDocumentBytes flags NUL bytes and invalid UTF-8 as binary", () => {
  const nulBytes = new Uint8Array([0x61, 0x00, 0x62]);
  assert.equal(decodeDocumentBytes(nulBytes).isBinary, true);

  const invalidUtf8 = new Uint8Array([0xff, 0xfe, 0xfd]);
  assert.equal(decodeDocumentBytes(invalidUtf8).isBinary, true);
});

test("parseGotoInput and formatByteSize handle edge cases", () => {
  assert.deepEqual(parseGotoInput("42", 100), { line: 42, col: 1 });
  assert.deepEqual(parseGotoInput("12:8", 100), { line: 12, col: 8 });
  assert.deepEqual(parseGotoInput("999:0", 25), { line: 25, col: 1 });
  assert.equal(parseGotoInput("abc", 25), null);
  assert.equal(formatByteSize(512), "512 B");
  assert.equal(formatByteSize(2048), "2.0 KB");
  assert.equal(formatByteSize(1024 * 1024 * 1.5), "1.50 MB");
});

test("detectLanguageId resolves extensions, basenames, and MIME fallbacks", () => {
  assert.equal(detectLanguageId("src/main.rs"), "rust");
  assert.equal(detectLanguageId("App.tsx"), "tsx");
  assert.equal(detectLanguageId("Dockerfile"), "dockerfile");
  assert.equal(detectLanguageId("Dockerfile.prod"), "dockerfile");
  assert.equal(detectLanguageId(".env.local"), "ini");
  assert.equal(detectLanguageId("Cargo.toml"), "toml");
  assert.equal(detectLanguageId("notes.md"), "markdown");
  assert.equal(detectLanguageId("unknown", "application/json; charset=utf-8"), "json");
  assert.equal(detectLanguageId("README", "text/plain"), "plain");
  assert.equal(resolveLanguageAlias("rust"), "rust");
  assert.equal(resolveLanguageAlias("tsx title=App.tsx"), "tsx");
  assert.equal(resolveLanguageAlias("unknown-lang"), null);
});

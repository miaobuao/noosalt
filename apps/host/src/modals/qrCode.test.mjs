import assert from "node:assert/strict";
import { test } from "node:test";
import { encodeQrMatrix, qrMatrixToSvgPath } from "./qrCode.ts";

test("encodeQrMatrix encodes short text into Version 1 (21x21) with valid finder patterns", () => {
  const m = encodeQrMatrix("hello");
  assert.ok(m);
  assert.equal(m.version, 1);
  assert.equal(m.size, 21);
  assert.equal(m.modules.length, 21 * 21);
  const at = (x, y) => m.modules[y * m.size + x];
  // Top-left finder corners (0,0), (6,0), (0,6), (6,6) and center (3,3) must be dark (1)
  assert.equal(at(0, 0), 1);
  assert.equal(at(6, 0), 1);
  assert.equal(at(0, 6), 1);
  assert.equal(at(3, 3), 1);
  // Separator ring at (7,0) must be light (0)
  assert.equal(at(7, 0), 0);
  // Always-dark module at (8, size - 8)
  assert.equal(at(8, m.size - 8), 1);
});

test("encodeQrMatrix handles realistic 400-byte hex pairing bundle and produces valid SVG path", () => {
  const bundle = "a1b2c3d4".repeat(50);
  const m = encodeQrMatrix(bundle);
  assert.ok(m);
  assert.ok(m.version >= 10 && m.version <= 20);
  const svg = qrMatrixToSvgPath(m, 4);
  assert.equal(svg.viewBox, `0 0 ${m.size + 8} ${m.size + 8}`);
  assert.ok(svg.path.startsWith("M"));
});

test("encodeQrMatrix returns null cleanly when payload exceeds V20 capacity", () => {
  assert.equal(encodeQrMatrix("x".repeat(950)), null);
});

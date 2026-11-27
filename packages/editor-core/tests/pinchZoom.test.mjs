import assert from "node:assert/strict";
import test from "node:test";
import {
  computePinchedFontSize,
  computeWheelZoomFontSize,
} from "../src/pinchZoom.ts";

test("computePinchedFontSize scales proportionally and clamps to bounds", () => {
  assert.equal(computePinchedFontSize(14, 100, 150, 10, 32), 21);
  assert.equal(computePinchedFontSize(14, 100, 70, 10, 32), 10);
  assert.equal(computePinchedFontSize(14, 100, 400, 10, 32), 32);
  assert.equal(computePinchedFontSize(14, 100, 20, 10, 32), 10);
});

test("computePinchedFontSize guards degenerate touch distances", () => {
  assert.equal(computePinchedFontSize(15, 0, 120, 10, 32), 15);
  assert.equal(computePinchedFontSize(15, 100, 0, 10, 32), 15);
  assert.equal(computePinchedFontSize(15, Number.NaN, 120, 10, 32), 15);
});

test("computeWheelZoomFontSize accumulates trackpad ctrl+wheel pinch smoothly", () => {
  let acc = 0;
  let size = 14;
  // Small pinch-out deltas accumulate until threshold (48px)
  ({ nextSize: size, nextAccumulator: acc } = computeWheelZoomFontSize(size, -20, 10, 32, acc));
  assert.equal(size, 14);
  ({ nextSize: size, nextAccumulator: acc } = computeWheelZoomFontSize(size, -30, 10, 32, acc));
  assert.equal(size, 15);
  // Pinch-in shrinks font size and clamps at min
  ({ nextSize: size, nextAccumulator: acc } = computeWheelZoomFontSize(size, 500, 10, 32, acc));
  assert.equal(size, 10);
});

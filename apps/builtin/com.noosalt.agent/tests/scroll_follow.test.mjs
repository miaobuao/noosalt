import test from "node:test";
import assert from "node:assert/strict";
import {
  computeNextStickState,
  STICK_BREAKOUT_THRESHOLD_PX,
  STICK_REENGAGE_THRESHOLD_PX,
} from "../src/components/scrollFollow.ts";

test("stays pinned to bottom during large streaming content growth without upward scroll", () => {
  const next = computeNextStickState({
    scrollTop: 500,
    lastScrollTop: 500,
    clientHeight: 500,
    // A large streaming code block grew scrollHeight by 400px before chase ran.
    scrollHeight: 1400,
    wasSticking: true,
  });
  assert.equal(next, true);
});

test("immediately detaches when user scrolls upward past breakout threshold", () => {
  const next = computeNextStickState({
    scrollTop: 460,
    lastScrollTop: 500,
    clientHeight: 500,
    scrollHeight: 1000,
    wasSticking: true,
  });
  assert.ok(1000 - 460 - 500 > STICK_BREAKOUT_THRESHOLD_PX);
  assert.equal(next, false);
});

test("stays detached while scrolled up even as streaming keeps growing scrollHeight", () => {
  const next = computeNextStickState({
    scrollTop: 300,
    lastScrollTop: 300,
    clientHeight: 500,
    scrollHeight: 1600,
    wasSticking: false,
  });
  assert.equal(next, false);
});

test("stays detached when transient height shrink clamps scrollTop down without user scrolling down", () => {
  const next = computeNextStickState({
    scrollTop: 0,
    lastScrollTop: 60,
    clientHeight: 700,
    scrollHeight: 700,
    wasSticking: false,
  });
  assert.equal(next, false);
});

test("stays detached when user scrolls down only partially (still far from bottom)", () => {
  const next = computeNextStickState({
    scrollTop: 420,
    lastScrollTop: 300,
    clientHeight: 500,
    scrollHeight: 1200,
    wasSticking: false,
  });
  assert.equal(next, false);
});

test("re-engages auto-follow when user scrolls down back within bottom threshold", () => {
  const next = computeNextStickState({
    scrollTop: 680,
    lastScrollTop: 600,
    clientHeight: 500,
    scrollHeight: 1200,
    wasSticking: false,
  });
  assert.ok(1200 - 680 - 500 <= STICK_REENGAGE_THRESHOLD_PX);
  assert.equal(next, true);
});

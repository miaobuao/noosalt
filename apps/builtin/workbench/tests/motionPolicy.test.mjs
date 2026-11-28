import test from "node:test";
import assert from "node:assert/strict";
import {
  planCloseTransition,
  planOpenTransition,
  planRelayoutTransition,
} from "../src/layout/motionPolicy.ts";

test("planOpenTransition selects desktop arc, compact arc, fade_scale fallback, and none on session restore", () => {
  const targetDesktop = { x: 64, y: 36, width: 1376, height: 864 };
  const dockOrigin = { x: 10, y: 120, width: 38, height: 38 };
  const desktopOpen = planOpenTransition(dockOrigin, targetDesktop, {
    width: 1440,
    height: 900,
  });
  assert.equal(desktopOpen.kind, "arc");
  assert.equal(desktopOpen.durationMs, 380);
  assert.ok(desktopOpen.arcLiftPx >= 28 && desktopOpen.arcLiftPx <= 130);
  assert.equal(desktopOpen.elevation, true);

  const targetMobile = { x: 0, y: 44, width: 390, height: 800 };
  const tileOrigin = { x: 24, y: 360, width: 56, height: 56 };
  const mobileOpen = planOpenTransition(tileOrigin, targetMobile, {
    width: 390,
    height: 844,
  });
  assert.equal(mobileOpen.kind, "arc");
  assert.equal(mobileOpen.durationMs, 350);
  assert.ok(mobileOpen.arcLiftPx <= 36);

  const fallback = planOpenTransition(undefined, targetDesktop, {
    width: 1440,
    height: 900,
  });
  assert.equal(fallback.kind, "fade_scale");
  assert.equal(fallback.durationMs, 200);

  const restored = planOpenTransition(dockOrigin, targetDesktop, {
    width: 1440,
    height: 900,
  }, { restoring: true });
  assert.equal(restored.kind, "none");
});

test("planCloseTransition selects reverse arc when origin exists and fade_scale fallback otherwise", () => {
  const fromDesktop = { x: 64, y: 36, width: 1376, height: 864 };
  const dockOrigin = { x: 10, y: 120, width: 38, height: 38 };
  const desktopClose = planCloseTransition(dockOrigin, fromDesktop, {
    width: 1440,
    height: 900,
  });
  assert.equal(desktopClose.kind, "arc");
  assert.equal(desktopClose.durationMs, 290);

  const fallback = planCloseTransition(undefined, fromDesktop, {
    width: 1440,
    height: 900,
  });
  assert.equal(fallback.kind, "fade_scale");
  assert.equal(fallback.durationMs, 165);

  const hiddenWithoutPriorRect = planCloseTransition(dockOrigin, undefined, {
    width: 1440,
    height: 900,
  });
  assert.equal(hiddenWithoutPriorRect.kind, "none");
});

test("planRelayoutTransition suppresses FLIP during interactive drag and enables FLIP otherwise", () => {
  assert.deepEqual(planRelayoutTransition(true), { kind: "none" });
  const flip = planRelayoutTransition(false);
  assert.equal(flip.kind, "flip");
  assert.equal(flip.durationMs, 230);
});

import assert from "node:assert/strict";
import { test } from "node:test";
import { CompositorStateMachine } from "./compositorState.ts";
import {
  WM_OVERLAY_Z_INDEX,
  clampBorderRadiusPx,
  clampOpacity,
  clampSurfaceZOrder,
  clampTransitionDurationMs,
  computeSurfaceZIndex,
  sanitizeCssEasing,
} from "./stageSceneRuntime.ts";
import { HostClientError } from "../transport/types.ts";

function setupMachineWithApps() {
  const sm = new CompositorStateMachine();
  sm.activateNewWm();
  sm.registerSurface("surf-a");
  sm.registerSurface("surf-b");
  return sm;
}

test("CompositorStateMachine rejects focus stealing without grant when an app holds Seat", () => {
  const sm = setupMachineWithApps();
  sm.observeExternalFocus("surf-a");
  assert.equal(sm.getSeatTarget(), "surf-a");

  assert.throws(
    () =>
      sm.commitFrame({
        controlEpoch: sm.getControlEpoch(),
        revision: 1,
        viewportRevision: sm.getViewportRevision(),
        shellLayer: "bottom",
        focusPolicy: "on_demand",
        overlaySession: null,
        focusIntent: { kind: "activate", target: "surf-b" },
        visibleSurfaceIds: new Set(["surf-a", "surf-b"]),
      }),
    (err) => err instanceof HostClientError && err.code === "PermissionDenied",
  );
  assert.equal(sm.getSeatTarget(), "surf-a");
});

test("CompositorStateMachine enforces single-use, target-bound, epoch-checked, non-expired focus grants", () => {
  const sm = setupMachineWithApps();
  sm.observeExternalFocus("surf-a");
  const now = 1_000_000;
  const grant = sm.issueTargetedGrant("surf-b", now);

  // Wrong target must fail with PermissionDenied without consuming the grant.
  assert.throws(
    () =>
      sm.commitFrame(
        {
          controlEpoch: sm.getControlEpoch(),
          revision: 1,
          viewportRevision: sm.getViewportRevision(),
          shellLayer: "bottom",
          focusPolicy: "on_demand",
          overlaySession: null,
          focusIntent: { kind: "activate", target: "surf-a", grantId: grant.id },
          visibleSurfaceIds: new Set(["surf-a", "surf-b"]),
        },
        now + 10,
      ),
    (err) => err instanceof HostClientError && err.code === "PermissionDenied",
  );

  // Valid activation consumes the grant and moves Seat to surf-b.
  const res = sm.commitFrame(
    {
      controlEpoch: sm.getControlEpoch(),
      revision: 1,
      viewportRevision: sm.getViewportRevision(),
      shellLayer: "bottom",
      focusPolicy: "on_demand",
      overlaySession: null,
      focusIntent: { kind: "activate", target: "surf-b", grantId: grant.id },
      visibleSurfaceIds: new Set(["surf-a", "surf-b"]),
    },
    now + 20,
  );
  assert.equal(res.seatTarget, "surf-b");
  assert.equal(res.seatFocusChanged, true);

  // Replaying the consumed grant must fail with StaleFocusGrant.
  assert.throws(
    () =>
      sm.commitFrame(
        {
          controlEpoch: sm.getControlEpoch(),
          revision: 2,
          viewportRevision: sm.getViewportRevision(),
          shellLayer: "bottom",
          focusPolicy: "on_demand",
          overlaySession: null,
          focusIntent: { kind: "activate", target: "surf-b", grantId: grant.id },
          visibleSurfaceIds: new Set(["surf-a", "surf-b"]),
        },
        now + 30,
      ),
    (err) => err instanceof HostClientError && err.code === "StaleFocusGrant",
  );

  // Stale seat interaction epoch invalidates previously issued grants.
  const grant2 = sm.issueTargetedGrant("surf-a", now + 40);
  assert.equal(sm.observeExternalFocus("wm"), true);
  assert.throws(
    () =>
      sm.commitFrame(
        {
          controlEpoch: sm.getControlEpoch(),
          revision: 3,
          viewportRevision: sm.getViewportRevision(),
          shellLayer: "bottom",
          focusPolicy: "on_demand",
          overlaySession: null,
          focusIntent: { kind: "activate", target: "surf-a", grantId: grant2.id },
          visibleSurfaceIds: new Set(["surf-a", "surf-b"]),
        },
        now + 50,
      ),
    (err) => err instanceof HostClientError && err.code === "StaleFocusGrant",
  );

  // Expired grant fails with StaleFocusGrant.
  const grant3 = sm.issueTargetedGrant("surf-a", now + 60);
  assert.throws(
    () =>
      sm.commitFrame(
        {
          controlEpoch: sm.getControlEpoch(),
          revision: 4,
          viewportRevision: sm.getViewportRevision(),
          shellLayer: "bottom",
          focusPolicy: "on_demand",
          overlaySession: null,
          focusIntent: { kind: "activate", target: "surf-a", grantId: grant3.id },
          visibleSurfaceIds: new Set(["surf-a", "surf-b"]),
        },
        now + 20_000,
      ),
    (err) => err instanceof HostClientError && err.code === "StaleFocusGrant",
  );
});

test("CompositorStateMachine enforces overlaySession preconditions, locks sessionId/kind, and checks restore visibility", () => {
  const sm = setupMachineWithApps();
  sm.observeExternalFocus("surf-a");
  const now = 2_000_000;

  // Cannot seize overlay from bottom when an app owns Seat without a wmInteractive grant.
  assert.throws(
    () =>
      sm.commitFrame(
        {
          controlEpoch: sm.getControlEpoch(),
          revision: 1,
          viewportRevision: sm.getViewportRevision(),
          shellLayer: "overlay",
          focusPolicy: "exclusive",
          overlaySession: { sessionId: "ov-1", kind: "menu" },
          focusIntent: null,
          visibleSurfaceIds: new Set(["surf-a"]),
        },
        now,
      ),
    (err) => err instanceof HostClientError && err.code === "PermissionDenied",
  );

  // Entering overlay with a valid wmInteractive grant succeeds.
  const wmGrant = sm.issueWmInteractiveGrant(now);
  const entered = sm.commitFrame(
    {
      controlEpoch: sm.getControlEpoch(),
      revision: 1,
      viewportRevision: sm.getViewportRevision(),
      shellLayer: "overlay",
      focusPolicy: "exclusive",
      overlaySession: { sessionId: "ov-1", kind: "menu", grantId: wmGrant.id },
      focusIntent: null,
      visibleSurfaceIds: new Set(["surf-a"]),
    },
    now + 5,
  );
  assert.equal(entered.seatTarget, CompositorStateMachine.SEAT_WM);

  // Mutating sessionId or kind while overlay is active is rejected.
  assert.throws(
    () =>
      sm.commitFrame(
        {
          controlEpoch: sm.getControlEpoch(),
          revision: 2,
          viewportRevision: sm.getViewportRevision(),
          shellLayer: "overlay",
          focusPolicy: "exclusive",
          overlaySession: { sessionId: "ov-2", kind: "menu" },
          focusIntent: null,
          visibleSurfaceIds: new Set(["surf-a"]),
        },
        now + 10,
      ),
    (err) => err instanceof HostClientError && err.code === "PermissionDenied",
  );
  assert.throws(
    () =>
      sm.commitFrame(
        {
          controlEpoch: sm.getControlEpoch(),
          revision: 2,
          viewportRevision: sm.getViewportRevision(),
          shellLayer: "overlay",
          focusPolicy: "exclusive",
          overlaySession: { sessionId: "ov-1", kind: "drag" },
          focusIntent: null,
          visibleSurfaceIds: new Set(["surf-a"]),
        },
        now + 10,
      ),
    (err) => err instanceof HostClientError && err.code === "PermissionDenied",
  );

  // Exiting overlay when pre-overlay target surf-a is no longer visible falls back to WM Seat.
  const exited = sm.commitFrame(
    {
      controlEpoch: sm.getControlEpoch(),
      revision: 2,
      viewportRevision: sm.getViewportRevision(),
      shellLayer: "bottom",
      focusPolicy: "on_demand",
      overlaySession: null,
      focusIntent: { kind: "restore", target: "surf-a", concludingSessionId: "ov-1" },
      visibleSurfaceIds: new Set(["surf-b"]),
    },
    now + 20,
  );
  assert.equal(exited.seatTarget, CompositorStateMachine.SEAT_WM);
});

test("CompositorStateMachine drops Seat to WM when focused surface becomes hidden and bounds tracked grants", () => {
  const sm = setupMachineWithApps();
  sm.observeExternalFocus("surf-a");
  assert.equal(sm.getSeatTarget(), "surf-a");

  const res = sm.commitFrame({
    controlEpoch: sm.getControlEpoch(),
    revision: 1,
    viewportRevision: sm.getViewportRevision(),
    shellLayer: "bottom",
    focusPolicy: "on_demand",
    overlaySession: null,
    focusIntent: null,
    visibleSurfaceIds: new Set(["surf-b"]),
  });
  assert.equal(res.seatTarget, CompositorStateMachine.SEAT_WM);
  assert.equal(res.seatFocusChanged, true);

  for (let i = 0; i < 400; i++) {
    sm.issueTargetedGrant("surf-b", 3_000_000 + i);
  }
  assert.ok(sm.getTrackedGrantCount() <= 257);
});

test("stageSceneRuntime clamps zOrder, transition durations, borderRadius, opacity, and sanitizes CSS easing", () => {
  assert.equal(clampSurfaceZOrder(-50), 0);
  assert.equal(clampSurfaceZOrder(999_999), 400);
  assert.ok(computeSurfaceZIndex(999_999) + 1 < WM_OVERLAY_Z_INDEX);

  assert.equal(clampTransitionDurationMs(-10), 0);
  assert.equal(clampTransitionDurationMs(60_000), 1000);
  assert.equal(clampBorderRadiusPx(500), 64);
  assert.equal(clampOpacity(2.5), 1);
  assert.equal(clampOpacity(-1), 0);

  assert.equal(sanitizeCssEasing("ease-out", "linear"), "ease-out");
  assert.equal(sanitizeCssEasing("cubic-bezier(0.2, 0.8, 0.2, 1)", "linear"), "cubic-bezier(0.2, 0.8, 0.2, 1)");
  assert.equal(sanitizeCssEasing("cubic-bezier(2, 0, 0, 1)", "linear"), "linear");
  assert.equal(sanitizeCssEasing("url(javascript:alert(1))", "linear"), "linear");
  assert.equal(sanitizeCssEasing("ease; background:red", "linear"), "linear");
});

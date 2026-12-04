import assert from "node:assert/strict";
import { test } from "node:test";
import {
  assertSurfaceOwnsSeatForModal,
  assertWorkbenchCaller,
  buildFilteredProcessEnv,
  preparePortTransferables,
} from "./stageSecurity.ts";
import { HostOperationController } from "../modals/hostOperationController.ts";
import {
  decodeSpacekernelFrame,
  encodeSpacekernelFrame,
  extractBinaryFromUiReply,
} from "../transport/tauriBridge.ts";
import { HostClientError } from "../transport/types.ts";

test("assertWorkbenchCaller enforces workbench PID on every compositor.* and wm.* RPC", () => {
  for (const method of [
    "compositor.commitFrame",
    "compositor.registerGlobalShortcuts",
    "wm.snapshot",
    "wm.launch",
    "wm.close",
    "wm.resume",
  ]) {
    assert.throws(
      () => assertWorkbenchCaller(99, 1, method),
      (err) => err instanceof HostClientError && err.code === "PermissionDenied",
    );
    assert.throws(
      () => assertWorkbenchCaller(1, null, method),
      (err) => err instanceof HostClientError && err.code === "PermissionDenied",
    );
    assert.doesNotThrow(() => assertWorkbenchCaller(1, 1, method));
  }
  assert.doesNotThrow(() => assertWorkbenchCaller(99, 1, "nav.setCanGoBack"));
});

test("buildFilteredProcessEnv uses a strict capability allowlist for zero-cap vs authorized processes", () => {
  const fullEnv = {
    locale: "en",
    isDark: true,
    pointer: "fine",
    compactHost: false,
    uiScale: 1,
    uiScaleMode: "auto",
    uiScalePct: 100,
    viewportWidth: 1440,
    viewportHeight: 900,
    activeSpace: { spaceHex: "a".repeat(64), name: "Secret Team" },
    spaceHex: "a".repeat(64),
    spaceName: "Secret Team",
    spaceRole: "Owner",
    canWriteSpace: true,
    isPersonalSpace: false,
    userHex: "u".repeat(64),
    surfacePrefs: { theme: "dark" },
    hostAssets: { wallpaper: { slot: "wallpaper" } },
    storagePersistence: { persisted: true },
    unexpectedInternalField: "must-never-leak",
  };

  const zeroCapEnv = buildFilteredProcessEnv(fullEnv, {
    capabilities: [],
    mounts: [{ mountPoint: "/app" }],
    personalSpaceHex: "p".repeat(64),
  });
  assert.equal(zeroCapEnv.locale, "en");
  assert.equal(zeroCapEnv.isDark, true);
  assert.equal(zeroCapEnv.activeSpace, null);
  assert.deepEqual(zeroCapEnv.hostAssets, {});
  for (const forbidden of [
    "spaceHex",
    "spaceName",
    "spaceRole",
    "canWriteSpace",
    "isPersonalSpace",
    "userHex",
    "surfacePrefs",
    "personalSpaceHex",
    "storagePersistence",
    "unexpectedInternalField",
  ]) {
    assert.equal(forbidden in zeroCapEnv, false, `zero-cap env leaked ${forbidden}`);
  }

  const spaceReaderEnv = buildFilteredProcessEnv(fullEnv, {
    capabilities: [
      "srv:connect:kernel.spaces.read@1",
      "srv:connect:kernel.host.prefs.read@1",
      "srv:connect:kernel.host.assets.read@1",
    ],
    mounts: [{ mountPoint: "/spaces" }],
    personalSpaceHex: "p".repeat(64),
  });
  assert.equal(spaceReaderEnv.spaceHex, "a".repeat(64));
  assert.equal(spaceReaderEnv.spaceName, "Secret Team");
  assert.equal(spaceReaderEnv.userHex, "u".repeat(64));
  assert.equal(spaceReaderEnv.personalSpaceHex, "p".repeat(64));
  assert.deepEqual(spaceReaderEnv.surfacePrefs, { theme: "dark" });
  assert.deepEqual(spaceReaderEnv.hostAssets, { wallpaper: { slot: "wallpaper" } });
  assert.equal("unexpectedInternalField" in spaceReaderEnv, false);
});

test("assertSurfaceOwnsSeatForModal rejects workers, hidden/inert surfaces, unfocused surfaces, and active host modals", () => {
  assert.throws(
    () =>
      assertSurfaceOwnsSeatForModal({
        callerPid: 10,
        surface: null,
        surfaceVisible: false,
        seatTarget: "wm",
        hostModalActive: false,
      }),
    (err) => err instanceof HostClientError && err.code === "PermissionDenied",
  );
  assert.throws(
    () =>
      assertSurfaceOwnsSeatForModal({
        callerPid: 10,
        surface: { surfaceId: "s-1", inert: false },
        surfaceVisible: false,
        seatTarget: "s-1",
        hostModalActive: false,
      }),
    (err) => err instanceof HostClientError && err.code === "PermissionDenied",
  );
  assert.throws(
    () =>
      assertSurfaceOwnsSeatForModal({
        callerPid: 10,
        surface: { surfaceId: "s-1", inert: false },
        surfaceVisible: true,
        seatTarget: "s-2",
        hostModalActive: false,
      }),
    (err) => err instanceof HostClientError && err.code === "PermissionDenied",
  );
  assert.throws(
    () =>
      assertSurfaceOwnsSeatForModal({
        callerPid: 10,
        surface: { surfaceId: "s-1", inert: false },
        surfaceVisible: true,
        seatTarget: "s-1",
        hostModalActive: true,
      }),
    (err) => err instanceof HostClientError && err.code === "Conflict",
  );
  assert.doesNotThrow(() =>
    assertSurfaceOwnsSeatForModal({
      callerPid: 10,
      surface: { surfaceId: "s-1", inert: false },
      surfaceVisible: true,
      seatTarget: "s-1",
      hostModalActive: false,
    }),
  );
});

test("HostOperationController enforces single concurrency and cancels active modals on PID death or account switch", async () => {
  const ctrl = new HostOperationController();
  let closed = false;

  const first = ctrl.runModal({
    kind: "permission_prompt",
    owner: { nodeId: 7, pid: 42 },
    open: () => {},
    closeUi: () => {
      closed = true;
    },
    cancelValue: { decision: "deny" },
  });
  assert.equal(ctrl.hasActive(), true);

  await assert.rejects(
    () =>
      ctrl.runModal({
        kind: "external_url",
        owner: { nodeId: 7, pid: 43 },
        open: () => {},
        closeUi: () => {},
        cancelValue: false,
      }),
    (err) => err instanceof HostClientError && err.code === "Conflict",
  );

  // Unrelated PID cancellation is a no-op.
  assert.equal(ctrl.cancelForPid(7, 99), false);
  assert.equal(ctrl.hasActive(), true);

  // Originating PID death cancels the active modal and resolves to cancelValue.
  assert.equal(ctrl.cancelForPid(7, 42), true);
  assert.equal(closed, true);
  assert.deepEqual(await first, { decision: "deny" });
  assert.equal(ctrl.hasActive(), false);

  // Account switch cancels any remaining modal.
  const second = ctrl.runModal({
    kind: "trusted_invite",
    owner: { nodeId: 8, pid: 10 },
    open: () => {},
    closeUi: () => {},
    cancelValue: null,
  });
  assert.equal(ctrl.cancelAll(), true);
  assert.equal(await second, null);
});

test("preparePortTransferables transfers owned buffers and safely slices shared views", () => {
  const shared = new Uint8Array([1, 2, 3, 4, 5, 6]);
  const sub = shared.subarray(2, 5);
  const owned = new Uint8Array([9, 8, 7]);
  const reply = { id: 1, ok: true, result: { sub, owned } };

  const transfers = preparePortTransferables(reply);
  assert.equal(transfers.length, 2);
  assert.equal(transfers.includes(owned.buffer), true);
  assert.equal(transfers.includes(shared.buffer), false);
  assert.deepEqual(Array.from(reply.result.sub), [3, 4, 5]);
});

test("tauriBridge native framing encodes and decodes binary payloads without Base64 corruption", () => {
  const payload = new Uint8Array([0, 1, 2, 254, 255]);
  const frame = encodeSpacekernelFrame({ ok: true, result: { mime: "image/png" } }, payload);
  const decoded = decodeSpacekernelFrame(frame);
  assert.equal(decoded.header.ok, true);
  assert.deepEqual(decoded.header.result, { mime: "image/png" });
  assert.deepEqual(Array.from(decoded.binary ?? []), [0, 1, 2, 254, 255]);

  const extracted = extractBinaryFromUiReply({ mime: "image/png", bytes: payload });
  assert.deepEqual(extracted.sanitizedResult, { mime: "image/png" });
  assert.equal(extracted.binaryKey, "bytes");
  assert.deepEqual(Array.from(extracted.binary ?? []), [0, 1, 2, 254, 255]);
});

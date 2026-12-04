import assert from "node:assert/strict";
import { test } from "node:test";
import {
  boardCrdtCodec,
  computeBoardBounds,
  computeObjectBounds,
  createBoardHlcClock,
  decodeBoardPresence,
  encodeBoardPresence,
  getActiveBoardObjects,
  getBoardContributorIds,
  hitTestBoardObject,
  mergeBoardStates,
  sanitizeBoardObject,
  simplifyStrokePoints,
} from "../src/core/model.ts";
import { getCachedObjectBounds, renderBoardCanvas } from "../src/core/renderer.ts";
import {
  createMemoryBoardAdapter,
  createMemoryBoardHub,
} from "../src/adapters/memory.ts";
import { createSpaceKernelBoardAdapter } from "../src/adapters/spacekernel.ts";

test("boardCrdtCodec converges deterministically under out-of-order upserts, deletes, restores, and snapshot roundtrip", () => {
  const stroke = {
    kind: "stroke",
    id: "str_1",
    brush: "pen",
    color: "#2563eb",
    size: 5,
    opacity: 1,
    points: [
      [0, 0, 0.5],
      [40, 20, 0.7],
    ],
  };
  const sticker = {
    kind: "sticker",
    id: "stk_1",
    token: { kind: "unicode", value: "🚀" },
    x: 120,
    y: 80,
    scale: 1,
    rotation: 0,
  };
  const text = {
    kind: "text",
    id: "txt_1",
    text: "Architecture Plan",
    x: 10,
    y: 100,
    color: "#1e293b",
    fontSize: 22,
    fontStyle: "sans",
  };

  const ops = [
    { delta: { kind: "upsert", object: stroke, zIndex: 1, hlc: 100 }, meta: { recordHex: "01", authorUserHex: "aa".repeat(32) } },
    { delta: { kind: "upsert", object: sticker, zIndex: 2, hlc: 200 }, meta: { recordHex: "02", authorUserHex: "bb".repeat(32) } },
    { delta: { kind: "delete", objectId: "str_1", hlc: 300 }, meta: { recordHex: "03", authorUserHex: "bb".repeat(32) } },
    { delta: { kind: "restore", objectId: "str_1", hlc: 400 }, meta: { recordHex: "04", authorUserHex: "aa".repeat(32) } },
    { delta: { kind: "upsert", object: text, zIndex: 3, hlc: 250 }, meta: { recordHex: "05", authorUserHex: "aa".repeat(32) } },
  ];

  // Forward application
  let stateA = boardCrdtCodec.createInitialState();
  for (const op of ops) {
    const roundtripped = boardCrdtCodec.decodeDelta(boardCrdtCodec.encodeDelta(op.delta));
    stateA = boardCrdtCodec.applyDelta(stateA, roundtripped, op.meta);
  }

  // Out-of-order application (interleaving upserts + deletes/restores)
  const reordered = [ops[1], ops[4], ops[0], ops[3], ops[2]];
  let stateB = boardCrdtCodec.createInitialState();
  for (const op of reordered) {
    stateB = boardCrdtCodec.applyDelta(stateB, op.delta, op.meta);
  }

  assert.deepEqual(
    getActiveBoardObjects(stateA).map((o) => o.id),
    ["str_1", "stk_1", "txt_1"],
  );
  assert.deepEqual(
    getActiveBoardObjects(stateB).map((o) => o.id),
    ["str_1", "stk_1", "txt_1"],
  );
  assert.deepEqual(getBoardContributorIds(stateA), ["aa".repeat(32), "bb".repeat(32)]);

  const snap = boardCrdtCodec.exportSnapshot(stateA);
  const rehydrated = boardCrdtCodec.importSnapshot(JSON.parse(JSON.stringify(snap)));
  assert.deepEqual(getActiveBoardObjects(rehydrated), getActiveBoardObjects(stateA));

  // Merge states retains higher HLC
  const merged = mergeBoardStates(stateA, stateB);
  assert.equal(getActiveBoardObjects(merged).length, 3);
});

test("RDP simplifyStrokePoints, bounds, hitTestBoardObject, and presence codec behave safely", () => {
  // Collinear intermediate points collapse cleanly
  const dense = [
    [0, 0, 0.5],
    [10, 0.1, 0.5],
    [20, -0.1, 0.5],
    [30, 0.05, 0.5],
    [40, 0, 0.5],
    [40, 50, 0.8],
  ];
  const simplified = simplifyStrokePoints(dense, 1.0);
  assert.equal(simplified.length, 3);
  assert.deepEqual(simplified[0], [0, 0, 0.5]);
  assert.deepEqual(simplified[1], [40, 0, 0.5]);
  assert.deepEqual(simplified[2], [40, 50, 0.8]);

  const strokeObj = {
    kind: "stroke",
    id: "s1",
    brush: "calligraphy",
    color: "#ef4444",
    size: 6,
    opacity: 1,
    points: simplified,
  };
  const stickerObj = {
    kind: "sticker",
    id: "k1",
    token: { kind: "unicode", value: "⭐" },
    x: 200,
    y: 120,
    scale: 1,
    rotation: 0,
  };
  const b = computeBoardBounds([strokeObj, stickerObj]);
  assert.ok(b);
  assert.ok(b.maxX >= 224 && b.minX < 0);
  assert.ok(computeObjectBounds(stickerObj).width === 48);

  assert.equal(hitTestBoardObject([strokeObj, stickerObj], 20, 0, 6)?.id, "s1");
  assert.equal(hitTestBoardObject([strokeObj, stickerObj], 202, 122, 6)?.id, "k1");
  assert.equal(hitTestBoardObject([strokeObj, stickerObj], 500, 500, 6), null);

  // Reject unsafe keys and invalid colors/tokens
  assert.equal(sanitizeBoardObject({ kind: "text", id: "__proto__", text: "x", x: 0, y: 0 }), null);
  assert.equal(sanitizeBoardObject({ kind: "sticker", id: "ok", token: { kind: "custom", id: "../bad" }, x: 0, y: 0 }), null);

  const cursorBytes = encodeBoardPresence({ kind: "cursor", x: 12, y: 34, tool: "pen", color: "#2563eb" });
  assert.deepEqual(decodeBoardPresence(cursorBytes), { kind: "cursor", x: 12, y: 34, tool: "pen", color: "#2563eb" });
  assert.deepEqual(decodeBoardPresence(encodeBoardPresence({ kind: "leave" })), { kind: "leave" });
});

test("MemoryBoardHub + MemoryBoardAdapter synchronize multi-peer strokes, presence, and enforce read-only mode", async () => {
  const hub = createMemoryBoardHub();
  const alice = createMemoryBoardAdapter({ selfAuthorId: "alice", canWrite: true, hub });
  const bob = createMemoryBoardAdapter({ selfAuthorId: "bob", canWrite: true, hub });
  const viewer = createMemoryBoardAdapter({ selfAuthorId: "viewer", canWrite: false, hub });

  const bobPresence = [];
  bob.subscribePresence((ev) => bobPresence.push(ev));

  alice.publishPresence({ kind: "cursor", x: 50, y: 60, tool: "pen", color: "#2563eb" });
  assert.equal(bobPresence.length, 1);
  assert.equal(bobPresence[0].authorId, "alice");
  assert.equal(bobPresence[0].packet.kind, "cursor");

  await alice.applyDelta({
    kind: "upsert",
    object: {
      kind: "text",
      id: "t_alice",
      text: "Hello Bob",
      x: 10,
      y: 20,
      color: "#1e293b",
      fontSize: 20,
      fontStyle: "sans",
    },
    zIndex: 1,
    hlc: 100,
  });

  // Bob and Viewer both immediately converge
  assert.equal(getActiveBoardObjects(bob.getState()).length, 1);
  assert.equal(getActiveBoardObjects(viewer.getState()).length, 1);

  // Read-only viewer cannot mutate board state
  await viewer.applyDelta({ kind: "delete", objectId: "t_alice", hlc: 999 });
  assert.equal(getActiveBoardObjects(alice.getState()).length, 1);

  // Late-joining peer catches up from hub history
  const carol = createMemoryBoardAdapter({ selfAuthorId: "carol", canWrite: true, hub });
  assert.equal(getActiveBoardObjects(carol.getState()).length, 1);

  alice.dispose();
  bob.dispose();
  viewer.dispose();
  carol.dispose();
});

test("createSpaceKernelBoardAdapter persists immediate pre-open strokes optimistically and reloads across cold restarts", async () => {
  const files = new Map();
  const logs = new Map();
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  let seq = 0;

  // Simulate async latency on openCrdtBundle's initial readLog to verify zero early-stroke drops!
  const fs = {
    async mkdir() {},
    async stat(path) {
      const data = files.get(path);
      if (!data) {
        const err = new Error(`NotFound: ${path}`);
        err.code = "NotFound";
        throw err;
      }
      return { path, size: data.byteLength, kind: "File", versionHex: "v1" };
    },
    async readText(path) {
      await new Promise((r) => setTimeout(r, 15));
      const data = files.get(path);
      if (!data) {
        const err = new Error(`NotFound: ${path}`);
        err.code = "NotFound";
        throw err;
      }
      return decoder.decode(data);
    },
    versions: {
      async writeCas(path, content) {
        files.set(
          path,
          typeof content === "string" ? encoder.encode(content) : new Uint8Array(content),
        );
        return "v2";
      },
    },
    log: {
      async create(path) {
        if (!logs.has(path)) logs.set(path, []);
      },
      async append(path, content) {
        if (!logs.has(path)) logs.set(path, []);
        const id = String(++seq).padStart(64, "c");
        const body = typeof content === "string" ? encoder.encode(content) : new Uint8Array(content);
        const ev = {
          subkeyOwnerHex: "aa".repeat(32),
          subkeyNonceHex: String(seq).padStart(32, "0"),
          subkeyIdHex: id,
          authorUserHex: "aa".repeat(32),
          latestCausalHeight: seq,
          latestRecordHex: id,
          activeRecordHexes: [id],
          body,
          redacted: false,
          hasConflict: false,
        };
        logs.get(path).push(ev);
        return ev;
      },
      async read(path) {
        await new Promise((r) => setTimeout(r, 15));
        return { events: logs.get(path) ?? [], nextCursor: null };
      },
    },
  };

  let mutatedCount = 0;
  const adapter1 = createSpaceKernelBoardAdapter({
    fs,
    bundleDir: "/data/channels/general/boards/2026-11/b_early",
    channel: "board.b_early",
    selfUserHex: "aa".repeat(32),
    canWrite: true,
    compactThresholdOps: 2,
    onMutated: () => {
      mutatedCount += 1;
    },
  });

  // Immediately draw BEFORE initial async openCrdtBundle resolves!
  const p1 = adapter1.applyDelta({
    kind: "upsert",
    object: {
      kind: "stroke",
      id: "str_early_1",
      brush: "pen",
      color: "#2563eb",
      size: 5,
      opacity: 1,
      points: [
        [10, 10, 0.5],
        [60, 40, 0.6],
      ],
    },
    zIndex: 1,
    hlc: 1000,
  });

  // Optimistic local state updates synchronously!
  assert.equal(getActiveBoardObjects(adapter1.getState()).length, 1);

  const p2 = adapter1.applyDelta({
    kind: "upsert",
    object: {
      kind: "sticker",
      id: "stk_early_2",
      token: { kind: "unicode", value: "🔥" },
      x: 80,
      y: 80,
      scale: 1,
      rotation: 0,
    },
    zIndex: 2,
    hlc: 1001,
  });

  await Promise.all([p1, p2]);
  assert.equal(mutatedCount, 2);
  assert.equal(getActiveBoardObjects(adapter1.getState()).length, 2);
  // Wait briefly for threshold compaction (compactThresholdOps: 2) to write snapshot
  await new Promise((r) => setTimeout(r, 40));
  assert.ok(files.has("/data/channels/general/boards/2026-11/b_early/snapshot"));
  adapter1.dispose();

  // Cold restart with a brand new adapter instance reloads both persisted objects
  const adapter2 = createSpaceKernelBoardAdapter({
    fs,
    bundleDir: "/data/channels/general/boards/2026-11/b_early",
    channel: "board.b_early",
    selfUserHex: "aa".repeat(32),
    canWrite: true,
  });
  await adapter2.refresh();
  assert.deepEqual(
    getActiveBoardObjects(adapter2.getState()).map((o) => o.id),
    ["str_early_1", "stk_early_2"],
  );
  adapter2.dispose();
});

test("boardCrdtCodec retains tombstones when delete/restore arrives before upsert and merges zIndex commutatively", () => {
  const stroke = {
    kind: "stroke",
    id: "obj_ooo",
    brush: "pen",
    color: "#111111",
    size: 4,
    opacity: 1,
    points: [
      [0, 0, 0.5],
      [10, 10, 0.5],
    ],
  };

  const upsertDelta = {
    delta: { kind: "upsert", object: stroke, zIndex: 5, hlc: 10 },
    meta: { authorUserHex: "aa".repeat(32), recordHex: "01".repeat(32) },
  };
  const deleteDelta = {
    delta: { kind: "delete", objectId: "obj_ooo", hlc: 20 },
    meta: { authorUserHex: "bb".repeat(32), recordHex: "02".repeat(32) },
  };
  const restoreDelta = {
    delta: { kind: "restore", objectId: "obj_ooo", hlc: 30 },
    meta: { authorUserHex: "cc".repeat(32), recordHex: "03".repeat(32) },
  };

  // All 6 permutations of (upsert, delete, restore) MUST converge identically!
  const perms = [
    [upsertDelta, deleteDelta, restoreDelta],
    [upsertDelta, restoreDelta, deleteDelta],
    [deleteDelta, upsertDelta, restoreDelta],
    [deleteDelta, restoreDelta, upsertDelta],
    [restoreDelta, upsertDelta, deleteDelta],
    [restoreDelta, deleteDelta, upsertDelta],
  ];

  const states = perms.map((seq) => {
    let st = boardCrdtCodec.createInitialState();
    for (const item of seq) {
      st = boardCrdtCodec.applyDelta(st, item.delta, item.meta);
    }
    return st;
  });

  const baseline = states[0];
  assert.equal(getActiveBoardObjects(baseline).length, 1);
  assert.equal(baseline.objects.obj_ooo.deleted, false);
  assert.equal(baseline.objects.obj_ooo.hlc, 30);
  for (let i = 1; i < states.length; i += 1) {
    assert.deepEqual(states[i], baseline, `permutation ${i} diverged`);
  }

  // Delete (hlc=20) arriving BEFORE upsert (hlc=10) MUST stay deleted!
  let delFirst = boardCrdtCodec.createInitialState();
  delFirst = boardCrdtCodec.applyDelta(delFirst, deleteDelta.delta, deleteDelta.meta);
  delFirst = boardCrdtCodec.applyDelta(delFirst, upsertDelta.delta, upsertDelta.meta);
  let upsertFirst = boardCrdtCodec.createInitialState();
  upsertFirst = boardCrdtCodec.applyDelta(upsertFirst, upsertDelta.delta, upsertDelta.meta);
  upsertFirst = boardCrdtCodec.applyDelta(upsertFirst, deleteDelta.delta, deleteDelta.meta);
  assert.deepEqual(delFirst, upsertFirst);
  assert.equal(getActiveBoardObjects(delFirst).length, 0);
  assert.equal(delFirst.objects.obj_ooo.deleted, true);

  // Merge states where one side only saw delete and the other only saw upsert
  const onlyDel = boardCrdtCodec.applyDelta(
    boardCrdtCodec.createInitialState(),
    deleteDelta.delta,
    deleteDelta.meta,
  );
  const onlyUpsert = boardCrdtCodec.applyDelta(
    boardCrdtCodec.createInitialState(),
    upsertDelta.delta,
    upsertDelta.meta,
  );
  assert.deepEqual(mergeBoardStates(onlyDel, onlyUpsert), mergeBoardStates(onlyUpsert, onlyDel));
  assert.deepEqual(mergeBoardStates(onlyDel, onlyUpsert), upsertFirst);

  // Concurrent upserts with different zIndex MUST converge commutatively
  const uLow = {
    delta: { kind: "upsert", object: stroke, zIndex: 1, hlc: 100 },
    meta: { authorUserHex: "aa".repeat(32), recordHex: "10".repeat(32) },
  };
  const uHigh = {
    delta: {
      kind: "upsert",
      object: { ...stroke, color: "#ef4444" },
      zIndex: 42,
      hlc: 105,
    },
    meta: { authorUserHex: "bb".repeat(32), recordHex: "20".repeat(32) },
  };
  let ab = boardCrdtCodec.applyDelta(
    boardCrdtCodec.applyDelta(boardCrdtCodec.createInitialState(), uLow.delta, uLow.meta),
    uHigh.delta,
    uHigh.meta,
  );
  let ba = boardCrdtCodec.applyDelta(
    boardCrdtCodec.applyDelta(boardCrdtCodec.createInitialState(), uHigh.delta, uHigh.meta),
    uLow.delta,
    uLow.meta,
  );
  assert.deepEqual(ab, ba);
  assert.equal(ab.objects.obj_ooo.zIndex, 42);
  assert.equal(ab.objects.obj_ooo.object.color, "#ef4444");

  // Deltas & snapshots carry schema_version: 1 and reject schema_version: 2
  const encoded = boardCrdtCodec.encodeDelta(upsertDelta.delta);
  const parsedWire = JSON.parse(new TextDecoder().decode(encoded));
  assert.equal(parsedWire.schema_version, 1);
  assert.throws(() =>
    boardCrdtCodec.decodeDelta(
      new TextEncoder().encode(JSON.stringify({ ...parsedWire, schema_version: 2 })),
    ),
  );
  const snap = boardCrdtCodec.exportSnapshot(baseline);
  assert.equal(snap.schema_version, 1);
  assert.throws(() => boardCrdtCodec.importSnapshot({ ...snap, schema_version: 2 }));
});

test("createSpaceKernelBoardAdapter surfaces open/write persistence failures instead of silently dropping strokes", async () => {
  const failingFs = {
    async mkdir() {
      throw new Error("quota exceeded");
    },
    async stat() {
      throw new Error("quota exceeded");
    },
    async readBytes() {
      throw new Error("quota exceeded");
    },
    async readText() {
      throw new Error("quota exceeded");
    },
    async writeBytes() {
      throw new Error("quota exceeded");
    },
    async writeText() {
      throw new Error("quota exceeded");
    },
    async createLog() {
      throw new Error("quota exceeded");
    },
    async appendLog() {
      throw new Error("quota exceeded");
    },
    async readLog() {
      throw new Error("quota exceeded");
    },
    versions: {
      async writeCas() {
        throw new Error("quota exceeded");
      },
      async tips() {
        throw new Error("quota exceeded");
      },
      async readBytes() {
        throw new Error("quota exceeded");
      },
      async merge() {
        throw new Error("quota exceeded");
      },
    },
  };

  const errors = [];
  const adapter = createSpaceKernelBoardAdapter({
    fs: failingFs,
    bundleDir: "/spaces/aaaa/data/board.board",
    channel: "board:test",
    selfUserHex: "aa".repeat(32),
    canWrite: true,
  });
  const off = adapter.subscribeError?.((err) => errors.push(err));

  await assert.rejects(
    () =>
      adapter.applyDelta({
        kind: "upsert",
        object: {
          kind: "stroke",
          id: "s1",
          brush: "pen",
          color: "#000",
          size: 4,
          opacity: 1,
          points: [[0, 0, 0.5]],
        },
        zIndex: 1,
        hlc: 100,
      }),
    /quota exceeded|unavailable/i,
  );
  assert.ok(errors.some((e) => e instanceof Error), "expected adapter to emit persistence error");
  assert.equal(
    getActiveBoardObjects(adapter.getState()).length,
    0,
    "failed applyDelta must roll back optimistic pending delta",
  );
  off?.();
  adapter.dispose();
});

test("real HLC observes future-skewed remote timestamps so local deletes/edits strictly advance past them", async () => {
  let fakeNow = 1_000;
  const clock = createBoardHlcClock(() => fakeNow);
  assert.equal(clock.tick(), 1_000);
  assert.equal(clock.tick(), 1_001);

  // Remote peer has a clock 10 minutes ahead
  const remoteFutureHlc = 601_000;
  clock.observe(remoteFutureHlc);
  assert.equal(clock.current(), 601_000);
  assert.equal(clock.tick(), 601_001);

  // End-to-end through MemoryBoardHub: Alice creates with a clock 10 minutes ahead of Date.now(),
  // Bob deletes without specifying an explicit hlc -> Bob's adapter HLC advances past Alice's!
  const hub = createMemoryBoardHub();
  const alice = createMemoryBoardAdapter({ selfAuthorId: "alice", canWrite: true, hub });
  const bob = createMemoryBoardAdapter({ selfAuthorId: "bob", canWrite: true, hub });
  const farFutureHlc = Date.now() + 600_000;
  await alice.applyDelta({
    kind: "upsert",
    object: {
      kind: "sticker",
      id: "stk_future",
      token: { kind: "unicode", value: "🚀" },
      x: 10,
      y: 20,
      scale: 1,
      rotation: 0,
    },
    zIndex: 1,
    hlc: farFutureHlc,
  });
  assert.equal(getActiveBoardObjects(bob.getState()).length, 1);

  // Bob deletes using adapter-managed HLC (no explicit hlc passed)
  await bob.applyDelta({ kind: "delete", objectId: "stk_future" });
  assert.equal(getActiveBoardObjects(bob.getState()).length, 0);
  assert.equal(getActiveBoardObjects(alice.getState()).length, 0);
  assert.ok(bob.getState().objects.stk_future.hlc > farFutureHlc);

  alice.dispose();
  bob.dispose();
});

test("createSpaceKernelBoardAdapter keeps in-flight strokes across refresh() and never leaks fake local_ recordHex hashes", async () => {
  const files = new Map();
  const logs = new Map();
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  let seq = 0;
  let pauseNextRead = false;
  let releaseRead = null;
  let readStartedResolve = null;
  const readStarted = new Promise((resolve) => {
    readStartedResolve = resolve;
  });
  const readPaused = new Promise((resolve) => {
    releaseRead = resolve;
  });

  const fs = {
    async mkdir() {},
    async stat(path) {
      const data = files.get(path);
      if (!data) {
        const err = new Error(`NotFound: ${path}`);
        err.code = "NotFound";
        throw err;
      }
      return { path, size: data.byteLength, kind: "File", versionHex: "v1" };
    },
    async readText(path) {
      const data = files.get(path);
      if (!data) {
        const err = new Error(`NotFound: ${path}`);
        err.code = "NotFound";
        throw err;
      }
      return decoder.decode(data);
    },
    versions: {
      async writeCas(path, content) {
        files.set(
          path,
          typeof content === "string" ? encoder.encode(content) : new Uint8Array(content),
        );
        return "v2";
      },
    },
    log: {
      async create(path) {
        if (!logs.has(path)) logs.set(path, []);
      },
      async append(path, content) {
        if (!logs.has(path)) logs.set(path, []);
        const id = String(++seq).padStart(64, "a");
        const body = typeof content === "string" ? encoder.encode(content) : new Uint8Array(content);
        const ev = {
          subkeyOwnerHex: "aa".repeat(32),
          subkeyNonceHex: String(seq).padStart(32, "0"),
          subkeyIdHex: id,
          authorUserHex: "aa".repeat(32),
          latestCausalHeight: seq,
          latestRecordHex: id,
          activeRecordHexes: [id],
          body,
          redacted: false,
          hasConflict: false,
        };
        logs.get(path).push(ev);
        return ev;
      },
      async read(path) {
        if (pauseNextRead) {
          pauseNextRead = false;
          readStartedResolve?.();
          await readPaused;
        }
        return { events: logs.get(path) ?? [], nextCursor: null };
      },
    },
  };

  const adapter = createSpaceKernelBoardAdapter({
    fs,
    bundleDir: "/data/boards/in-flight",
    channel: "board.inflight",
    selfUserHex: "aa".repeat(32),
    canWrite: true,
  });

  await adapter.refresh();

  // Start a refresh() that pauses mid-read, then draw a stroke while refresh is in-flight!
  pauseNextRead = true;
  const refreshPromise = adapter.refresh();
  await readStarted;

  const writePromise = adapter.applyDelta({
    kind: "upsert",
    object: {
      kind: "stroke",
      id: "str_inflight",
      brush: "pen",
      color: "#2563eb",
      size: 5,
      opacity: 1,
      points: [
        [0, 0, 0.5],
        [50, 25, 0.7],
      ],
    },
    zIndex: 1,
  });

  assert.equal(getActiveBoardObjects(adapter.getState()).length, 1);

  // Release refresh() BEFORE writePromise persists: refresh returns empty persisted state,
  // but pendingLocalDeltas MUST keep the in-flight stroke visible without clobbering!
  releaseRead();
  await refreshPromise;
  assert.equal(
    getActiveBoardObjects(adapter.getState()).length,
    1,
    "refresh() must NOT clobber in-flight optimistic strokes",
  );

  // Now complete persistence and verify real hex hash replaced transient pending overlay
  await writePromise;
  const rec = adapter.getState().objects.str_inflight;
  assert.ok(rec);
  assert.match(rec.recordHex, /^[0-9a-f]{64}$/, "persisted recordHex must be a real hex hash, never local_*");
  assert.equal(rec.payloadRecordHex, rec.recordHex);
  adapter.dispose();
});

test("renderBoardCanvas caches Path2D stroke geometry and object bounds across frames", () => {
  const OriginalPath2D = globalThis.Path2D;
  let pathConstructCount = 0;
  class MockPath2D {
    constructor() {
      pathConstructCount += 1;
    }
    moveTo() {}
    lineTo() {}
    quadraticCurveTo() {}
    arc() {}
    closePath() {}
  }
  globalThis.Path2D = MockPath2D;

  try {
    const stroke = {
      kind: "stroke",
      id: "str_cached",
      brush: "pen",
      color: "#2563eb",
      size: 5,
      opacity: 1,
      points: [
        [0, 0, 0.5],
        [20, 10, 0.7],
        [45, 30, 0.6],
      ],
    };
    const fillPaths = [];
    const mockCtx = {
      save() {},
      restore() {},
      setTransform() {},
      scale() {},
      translate() {},
      fillRect() {},
      beginPath() {},
      moveTo() {},
      lineTo() {},
      arc() {},
      stroke() {},
      fill(p) {
        if (p) fillPaths.push(p);
      },
      strokeRect() {},
      setLineDash() {},
    };

    const opts = {
      width: 400,
      height: 300,
      dpr: 1,
      viewport: { x: -50, y: -50, zoom: 1 },
      background: "plain",
      isDark: false,
      objects: [stroke],
    };

    const b1 = getCachedObjectBounds(stroke);
    const b2 = getCachedObjectBounds(stroke);
    assert.equal(b1, b2, "cached bounds object reference should be reused");

    renderBoardCanvas(mockCtx, opts);
    const constructedAfterFirstFrame = pathConstructCount;
    assert.ok(constructedAfterFirstFrame >= 1);

    // Rendering 5 more frames with the same committed stroke must NOT rebuild Path2D!
    for (let i = 0; i < 5; i += 1) {
      renderBoardCanvas(mockCtx, opts);
    }
    assert.equal(
      pathConstructCount,
      constructedAfterFirstFrame,
      "subsequent frames must reuse cached Path2D without re-tessellating",
    );
    assert.ok(fillPaths.length >= 6);
  } finally {
    if (OriginalPath2D === undefined) {
      delete globalThis.Path2D;
    } else {
      globalThis.Path2D = OriginalPath2D;
    }
  }
});

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  boardCrdtCodec,
  computeBoardBounds,
  computeObjectBounds,
  decodeBoardPresence,
  encodeBoardPresence,
  getActiveBoardObjects,
  getBoardContributorIds,
  hitTestBoardObject,
  mergeBoardStates,
  sanitizeBoardObject,
  simplifyStrokePoints,
} from "../src/core/model.ts";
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
  const vfs = {
    async mkdir() {},
    async createLog(path) {
      if (!logs.has(path)) logs.set(path, []);
    },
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
    async writeCas(path, content) {
      files.set(
        path,
        typeof content === "string" ? encoder.encode(content) : new Uint8Array(content),
      );
      return "v2";
    },
    async appendLog(path, content) {
      if (!logs.has(path)) logs.set(path, []);
      const id = String(++seq).padStart(64, "c");
      const body = typeof content === "string" ? encoder.encode(content) : new Uint8Array(content);
      const ev = {
        subkeyOwnerHex: "aa".repeat(32),
        subkeyNonceHex: String(seq).padStart(32, "0"),
        subkeyIdHex: id,
        authorUserHex: "aa".repeat(32),
        storageEpoch: seq,
        latestRecordHex: id,
        activeRecordHexes: [id],
        body,
        redacted: false,
        hasConflict: false,
      };
      logs.get(path).push(ev);
      return ev;
    },
    async readLog(path) {
      await new Promise((r) => setTimeout(r, 15));
      return { events: logs.get(path) ?? [], nextCursor: null };
    },
  };

  let mutatedCount = 0;
  const adapter1 = createSpaceKernelBoardAdapter({
    vfs,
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
    vfs,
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

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  lwwMapCrdtCodec,
  openCrdtBundle,
} from "../src/crdtBundle.ts";

function createMemoryBundleVfs() {
  const dirs = new Set(["/space"]);
  const files = new Map();
  const logs = new Map();
  let seq = 0;

  return {
    files,
    logs,
    async mkdir(path) {
      dirs.add(path);
    },
    async stat(path) {
      const f = files.get(path);
      if (f) {
        return {
          path,
          kind: "File",
          size: f.text.length,
          readonly: false,
          versionHex: f.versionHex,
        };
      }
      if (logs.has(path)) {
        return { path, kind: "AppendLog", size: 0, readonly: false };
      }
      throw new Error(`NotFound: ${path}`);
    },
    async readText(path) {
      const f = files.get(path);
      if (!f) throw new Error(`NotFound: ${path}`);
      return f.text;
    },
    async writeCas(path, content, expectedVersionHex) {
      const cur = files.get(path);
      const curVer = cur?.versionHex ?? null;
      if (expectedVersionHex !== curVer) {
        throw new Error(`Conflict: expected ${expectedVersionHex}, got ${curVer}`);
      }
      const nextVer = `ver_${++seq}`;
      const text =
        typeof content === "string" ? content : new TextDecoder().decode(content);
      files.set(path, { text, versionHex: nextVer });
      return nextVer;
    },
    async createLog(path) {
      if (!logs.has(path)) logs.set(path, []);
    },
    async appendLog(path, content) {
      const list = logs.get(path);
      if (!list) throw new Error(`NotFound: ${path}`);
      const id = `rec_${String(++seq).padStart(6, "0")}`;
      const body =
        typeof content === "string"
          ? new TextEncoder().encode(content)
          : new Uint8Array(content);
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
      list.push(ev);
      return ev;
    },
    async readLog(path, opts = {}) {
      const list = logs.get(path) ?? [];
      const start = opts.cursor ? Number(opts.cursor) : 0;
      const limit = opts.limit ?? 200;
      const slice = list.slice(start, start + limit);
      const next = start + slice.length < list.length ? String(start + slice.length) : null;
      return { events: slice, nextCursor: next };
    },
  };
}

test("pure user-space CRDT Bundle replays AppendLog deltas, compacts CausalFrontierV1 snapshots, and relays ephemeral pubsub", async () => {
  const vfs = createMemoryBundleVfs();
  const listeners = new Set();
  const published = [];
  const pubsub = {
    serviceId: "com.noosalt.pubsub@1",
    connectionId: "ps-1",
    async call(method, params) {
      published.push({ method, params });
      return { ok: true };
    },
    onEvent(fn) {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    async close() {},
  };

  const docA = await openCrdtBundle({
    vfs,
    bundleDir: "/space/docs/roadmap.crdt",
    codec: lwwMapCrdtCodec,
    pubsub,
    channel: "crdt:roadmap",
  });

  await docA.applyDelta({ key: "title", value: "LayeredKernel ", hlc: 10 });
  await docA.applyDelta({ key: "status", value: "active", hlc: 20 });
  assert.equal(docA.getState().entries.title?.value, "LayeredKernel ");
  assert.equal(docA.getPendingOpsSinceSnapshot(), 2);

  // Compact writes snapshot + CausalFrontierV1 via CAS
  const frontier = await docA.compact();
  assert.equal(frontier.schemaVersion, 1);
  assert.equal(frontier.coveredRecordHexes.length, 2);
  assert.equal(docA.getPendingOpsSinceSnapshot(), 0);

  // Appending a post-snapshot delta + reopening from another peer converges cleanly
  await docA.applyDelta({ key: "status", value: "complete", hlc: 30 });
  // Stale lower HLC must not overwrite
  await docA.applyDelta({ key: "status", value: "stale", hlc: 15 });

  const docB = await openCrdtBundle({
    vfs,
    bundleDir: "/space/docs/roadmap.crdt",
    codec: lwwMapCrdtCodec,
  });
  assert.equal(docB.getState().entries.title?.value, "LayeredKernel ");
  assert.equal(docB.getState().entries.status?.value, "complete");
  assert.equal(docB.getPendingOpsSinceSnapshot(), 2);

  // Ephemeral EditDelta and Presence routing
  const seenDeltas = [];
  const seenPresence = [];
  docA.onEphemeralDelta((d) => seenDeltas.push(d));
  docA.onPresence((p) => seenPresence.push(new TextDecoder().decode(p)));
  await docA.publishPresence("cursor:42");
  assert.ok(
    published.some(
      (p) => p.method === "publish" && p.params.class === "Presence" && p.params.channel === "crdt:roadmap",
    ),
  );
  for (const fn of listeners) {
    fn({
      connectionId: "ps-1",
      serviceId: "com.noosalt.pubsub@1",
      channel: "crdt:roadmap",
      payload: lwwMapCrdtCodec.encodeDelta({ key: "cursor", value: 99, hlc: 31 }),
      raw: { kind: "ephemeral", channel: "crdt:roadmap", class: "EditDelta" },
    });
    fn({
      connectionId: "ps-1",
      serviceId: "com.noosalt.pubsub@1",
      channel: "crdt:roadmap",
      payload: new TextEncoder().encode("alice:line5"),
      raw: { kind: "ephemeral", channel: "crdt:roadmap", class: "Presence" },
    });
  }
  assert.equal(seenDeltas.length, 1);
  assert.equal(seenDeltas[0].key, "cursor");
  assert.deepEqual(seenPresence, ["alice:line5"]);

  assert.ok(
    published.some(
      (p) =>
        p.method === "subscribe" &&
        p.params.channel === "crdt:roadmap" &&
        p.params.path === "/space/docs/roadmap.crdt/ops",
    ),
  );
  docA.dispose();
  assert.ok(
    published.some(
      (p) => p.method === "unsubscribe" && p.params.channel === "crdt:roadmap",
    ),
  );
  docB.dispose();
});

test("CRDT Bundle skips corrupt AppendLog delta records and serializes concurrent applyDelta/compact calls", async () => {
  const vfs = createMemoryBundleVfs();
  const doc = await openCrdtBundle({
    vfs,
    bundleDir: "/space/docs/resilient.crdt",
    codec: lwwMapCrdtCodec,
  });

  // Inject a malformed record directly into the AppendLog alongside valid deltas
  await vfs.appendLog(doc.opsPath, "{corrupt-not-json");
  await Promise.all([
    doc.applyDelta({ key: "a", value: 1, hlc: 1 }),
    doc.applyDelta({ key: "b", value: 2, hlc: 2 }),
    doc.compact(),
    doc.applyDelta({ key: "c", value: 3, hlc: 3 }),
  ]);

  const reopened = await openCrdtBundle({
    vfs,
    bundleDir: "/space/docs/resilient.crdt",
    codec: lwwMapCrdtCodec,
  });
  assert.equal(reopened.getState().entries.a?.value, 1);
  assert.equal(reopened.getState().entries.b?.value, 2);
  assert.equal(reopened.getState().entries.c?.value, 3);
  doc.dispose();
  reopened.dispose();
});

test("lwwMapCrdtCodec rejects prototype pollution keys, NaN HLC, and malformed snapshots", () => {
  const enc = new TextEncoder();
  assert.throws(() =>
    lwwMapCrdtCodec.decodeDelta(enc.encode(JSON.stringify({ key: "__proto__", value: 1, hlc: 1 }))),
  );
  assert.throws(() =>
    lwwMapCrdtCodec.decodeDelta(enc.encode(JSON.stringify({ key: "constructor", value: 1, hlc: 1 }))),
  );
  assert.throws(() =>
    lwwMapCrdtCodec.decodeDelta(enc.encode(JSON.stringify({ key: "", value: 1, hlc: 1 }))),
  );
  assert.throws(() =>
    lwwMapCrdtCodec.decodeDelta(enc.encode(JSON.stringify({ key: "ok", value: 1, hlc: "not-a-num" }))),
  );
  assert.throws(() => lwwMapCrdtCodec.importSnapshot({ entries: { bad: { hlc: "x" } } }));
  assert.throws(() => lwwMapCrdtCodec.importSnapshot(null));
});

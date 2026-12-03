import assert from "node:assert/strict";
import { test } from "node:test";
import {
  lwwMapCrdtCodec,
  openCrdtBundle,
} from "../src/crdtBundle.ts";

function createMemoryBundleFs() {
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
    versions: {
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
    },
    log: {
      async create(path) {
        if (!logs.has(path)) logs.set(path, []);
      },
      async append(path, content) {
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
          latestCausalHeight: seq,
          latestRecordHex: id,
          activeRecordHexes: [id],
          body,
          redacted: false,
          hasConflict: false,
        };
        list.push(ev);
        return ev;
      },
      async read(path, opts = {}) {
        const list = logs.get(path) ?? [];
        const start = opts.cursor ? Number(opts.cursor) : 0;
        const limit = opts.limit ?? 200;
        const slice = list.slice(start, start + limit);
        const next = start + slice.length < list.length ? String(start + slice.length) : null;
        return { events: slice, nextCursor: next };
      },
    },
  };
}

test("pure user-space CRDT Bundle replays AppendLog deltas, compacts CausalFrontierV1 snapshots, and relays ephemeral pubsub", async () => {
  const fs = createMemoryBundleFs();
  const listeners = new Set();
  const published = [];
  const pubsub = {
    serviceId: "sys.pubsub@1",
    connectionId: "ps-1",
    async call(method, params) {
      published.push({ method, params });
      if (method === "subscribe") {
        return { subId: "sub-roadmap-1", path: params.path, channel: params.channel };
      }
      return { published: true, unsubscribed: true };
    },
    onEvent(fn) {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    async close() {},
  };

  const docA = await openCrdtBundle({
    fs,
    bundleDir: "/space/docs/roadmap.crdt",
    codec: lwwMapCrdtCodec,
    pubsub,
    channel: "crdt:roadmap",
  });

  await docA.applyDelta({ key: "title", value: "LayeredKernel", hlc: 10 });
  await docA.applyDelta({ key: "status", value: "active", hlc: 20 });
  assert.equal(docA.getState().entries.title?.value, "LayeredKernel");
  assert.equal(docA.getPendingOpsSinceSnapshot(), 2);

  // Compact writes snapshot + CausalFrontierV1 via CAS
  const frontier = await docA.compact();
  assert.equal(frontier.schema_version, 1);
  assert.equal(frontier.coveredRecordHexes.length, 2);
  assert.equal(docA.getPendingOpsSinceSnapshot(), 0);

  // Appending a post-snapshot delta + reopening from another peer converges cleanly
  await docA.applyDelta({ key: "status", value: "complete", hlc: 30 });
  // Stale lower HLC must not overwrite
  await docA.applyDelta({ key: "status", value: "stale", hlc: 15 });

  const docB = await openCrdtBundle({
    fs,
    bundleDir: "/space/docs/roadmap.crdt",
    codec: lwwMapCrdtCodec,
  });
  assert.equal(docB.getState().entries.title?.value, "LayeredKernel");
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
      (p) => p.method === "publish" && p.params.mode === "read" && p.params.channel === "crdt:roadmap",
    ),
  );
  for (const fn of listeners) {
    fn({
      connectionId: "ps-1",
      serviceId: "sys.pubsub@1",
      channel: "crdt:roadmap",
      payload: lwwMapCrdtCodec.encodeDelta({ key: "cursor", value: 99, hlc: 31 }),
      raw: {
        kind: "ephemeral",
        subId: "sub-roadmap-1",
        path: "/space/docs/roadmap.crdt/ops",
        channel: "crdt:roadmap",
        mode: "write",
      },
    });
    fn({
      connectionId: "ps-1",
      serviceId: "sys.pubsub@1",
      channel: "crdt:roadmap",
      payload: new TextEncoder().encode("alice:line5"),
      raw: {
        kind: "ephemeral",
        subId: "sub-roadmap-1",
        path: "/space/docs/roadmap.crdt/ops",
        channel: "crdt:roadmap",
        mode: "read",
      },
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
      (p) => p.method === "unsubscribe" && p.params.subId === "sub-roadmap-1",
    ),
  );
  docB.dispose();
});

test("CRDT Bundle skips corrupt AppendLog delta records and serializes concurrent applyDelta/compact calls", async () => {
  const fs = createMemoryBundleFs();
  const doc = await openCrdtBundle({
    fs,
    bundleDir: "/space/docs/resilient.crdt",
    codec: lwwMapCrdtCodec,
  });

  // Inject a malformed record directly into the AppendLog alongside valid deltas
  await fs.log.append(doc.opsPath, "{corrupt-not-json");
  await Promise.all([
    doc.applyDelta({ key: "a", value: 1, hlc: 1 }),
    doc.applyDelta({ key: "b", value: 2, hlc: 2 }),
    doc.compact(),
    doc.applyDelta({ key: "c", value: 3, hlc: 3 }),
  ]);

  const reopened = await openCrdtBundle({
    fs,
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

test("CRDT Bundle refuses to overwrite schema_version > 1 snapshots, preserves unknown v1 fields, and fails closed on I/O errors", async () => {
  const fs = createMemoryBundleFs();
  const bundleDir = "/space/docs/versioned.crdt";
  const snapshotPath = `${bundleDir}/snapshot`;

  // 1. Unknown additive v1 fields in snapshot survive compaction
  const doc = await openCrdtBundle({
    fs,
    bundleDir,
    codec: lwwMapCrdtCodec,
  });
  await doc.applyDelta({ key: "k1", value: "v1", hlc: 1 });
  await doc.compact();

  const rawSnap = JSON.parse(await fs.readText(snapshotPath));
  assert.equal(rawSnap.schema_version, 1);
  rawSnap.future_v1_metadata = { authorHint: "peer-x" };
  const snapStat = await fs.stat(snapshotPath);
  await fs.versions.writeCas(snapshotPath, JSON.stringify(rawSnap), snapStat.versionHex);
  doc.dispose();

  const doc2 = await openCrdtBundle({
    fs,
    bundleDir,
    codec: lwwMapCrdtCodec,
  });
  await doc2.applyDelta({ key: "k2", value: "v2", hlc: 2 });
  await doc2.compact();
  const afterCompact = JSON.parse(await fs.readText(snapshotPath));
  assert.equal(afterCompact.schema_version, 1);
  assert.deepEqual(afterCompact.future_v1_metadata, { authorHint: "peer-x" });
  assert.equal(afterCompact.snapshot.entries.k2.value, "v2");
  doc2.dispose();

  // 2. schema_version: 2 snapshot MUST fail closed and NEVER be overwritten
  const v2Snap = JSON.stringify({
    schema_version: 2,
    frontier: { schema_version: 2, coveredRecordHexes: [], compactedAtMs: 1 },
    state: { entries: {} },
  });
  let writeCasCalls = 0;
  const v2Fs = createMemoryBundleFs();
  const origWriteCas = v2Fs.versions.writeCas.bind(v2Fs.versions);
  await origWriteCas(snapshotPath, v2Snap, null);
  v2Fs.versions.writeCas = async (...args) => {
    writeCasCalls += 1;
    return origWriteCas(...args);
  };
  await assert.rejects(
    () => openCrdtBundle({ fs: v2Fs, bundleDir, codec: lwwMapCrdtCodec }),
    (err) => err && err.code === "StorageVersionTooNew",
  );
  assert.equal(writeCasCalls, 0, "must never overwrite v2 snapshot");
  assert.equal(await v2Fs.readText(snapshotPath), v2Snap);

  // 3. Non-NotFound read error on snapshot MUST fail closed and NEVER overwrite
  const ioErrFs = createMemoryBundleFs();
  await ioErrFs.versions.writeCas(snapshotPath, JSON.stringify(afterCompact), null);
  let ioWriteCasCalls = 0;
  ioErrFs.readText = async () => {
    const err = new Error("StorageBusy");
    err.code = "StorageBusy";
    throw err;
  };
  ioErrFs.versions.writeCas = async () => {
    ioWriteCasCalls += 1;
    return "never";
  };
  await assert.rejects(
    () => openCrdtBundle({ fs: ioErrFs, bundleDir, codec: lwwMapCrdtCodec }),
    /StorageBusy/,
  );
  assert.equal(ioWriteCasCalls, 0, "must never overwrite snapshot after non-NotFound I/O error");
});

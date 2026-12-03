import test from "node:test";
import assert from "node:assert/strict";
import { SpaceKernelError } from "../../../../packages/sdk/src/index.ts";
import {
  readMergedSpaceFile,
  writeMergedSpaceFile,
} from "../src/storage/spaceSyncedFile.ts";

function makeDocHarness(initialContent = '{"version":1,"items":["orig"]}', initialTips = [{ versionHex: "tip_orig" }]) {
  const files = new Map();
  const versions = new Map();
  let writeTextCalls = 0;
  let mergeWriteCalls = 0;
  let lastMergeParents = null;
  const path = "/spaces/aaaa/data/.config/agent/config/providers.json";
  const dir = "/spaces/aaaa/data/.config/agent/config";

  if (initialContent !== null) {
    files.set(path, initialContent);
    versions.set(path, new Map(initialTips.map((t) => [t.versionHex, initialContent])));
  }

  let readTipsImpl = async (p) => {
    if (!files.has(p)) {
      throw new SpaceKernelError("NotFound", `not found: ${p}`);
    }
    return initialTips;
  };
  let readTextImpl = async (p) => {
    if (!files.has(p)) {
      throw new SpaceKernelError("NotFound", `not found: ${p}`);
    }
    return files.get(p);
  };
  let readVersionTextImpl = async (p, hex) => {
    const map = versions.get(p);
    if (!map || !map.has(hex)) {
      throw new SpaceKernelError("NotFound", `missing version ${hex}`);
    }
    return map.get(hex);
  };

  const fs = {
    async mkdir() {},
    async readText(p) {
      return await readTextImpl(p);
    },
    async writeText(p, text) {
      writeTextCalls += 1;
      files.set(p, text);
    },
    versions: {
      async tips(p) {
        return await readTipsImpl(p);
      },
      async readText(p, hex) {
        return await readVersionTextImpl(p, hex);
      },
      async merge(p, parents, text) {
        mergeWriteCalls += 1;
        lastMergeParents = [...parents];
        files.set(p, text);
        return "tip_merged";
      },
    },
  };

  return {
    path,
    dir,
    fs,
    files,
    versions,
    setReadTipsImpl(fn) {
      readTipsImpl = fn;
    },
    setReadTextImpl(fn) {
      readTextImpl = fn;
    },
    setReadVersionTextImpl(fn) {
      readVersionTextImpl = fn;
    },
    get writeTextCalls() {
      return writeTextCalls;
    },
    get mergeWriteCalls() {
      return mergeWriteCalls;
    },
    get lastMergeParents() {
      return lastMergeParents;
    },
  };
}

const parseJson = (raw) => {
  const parsed = JSON.parse(raw);
  if (parsed.version > 1) {
    throw new Error(`Unsupported schema version ${parsed.version}`);
  }
  return parsed;
};

const mergeDocs = (docs) => ({
  version: 1,
  items: [...new Set(docs.flatMap((d) => d.items))].sort(),
});

const serializeDoc = (doc) => JSON.stringify(doc);

test("writeMergedSpaceFile: readTips I/O error fails closed without calling writeText or mergeWrite", async () => {
  const h = makeDocHarness();
  const original = h.files.get(h.path);
  h.setReadTipsImpl(async () => {
    throw new SpaceKernelError("StorageError", "transient sqlite I/O failure");
  });

  await assert.rejects(
    () =>
      writeMergedSpaceFile({
        fs: h.fs,
        dir: h.dir,
        path: h.path,
        useTips: true,
        localValue: { version: 1, items: ["local_only"] },
        knownTipHexes: [],
        parse: parseJson,
        merge: mergeDocs,
        serialize: serializeDoc,
      }),
    /transient sqlite I\/O failure/,
  );

  assert.equal(h.writeTextCalls, 0, "writeText must not be called on readTips I/O error");
  assert.equal(h.mergeWriteCalls, 0, "mergeWrite must not be called on readTips I/O error");
  assert.equal(h.files.get(h.path), original, "existing file must remain intact");
});

test("readMergedSpaceFile: readTips I/O error or parse error propagates instead of returning exists=false", async () => {
  const h = makeDocHarness();
  h.setReadTipsImpl(async () => {
    throw new SpaceKernelError("MissingObject", "encrypted block still syncing");
  });

  await assert.rejects(
    () =>
      readMergedSpaceFile({
        fs: h.fs,
        path: h.path,
        useTips: true,
        parse: parseJson,
        merge: mergeDocs,
        serialize: serializeDoc,
      }),
    /encrypted block still syncing/,
  );

  const hV2 = makeDocHarness('{"version":2,"items":["future"]}');
  await assert.rejects(
    () =>
      readMergedSpaceFile({
        fs: hV2.fs,
        path: hV2.path,
        useTips: true,
        parse: parseJson,
        merge: mergeDocs,
        serialize: serializeDoc,
      }),
    /Unsupported schema version 2/,
  );
});

test("writeMergedSpaceFile: partial branch read failure or future version tip fails closed with zero writes", async () => {
  const h = makeDocHarness('{"version":1,"items":["a"]}', [
    { versionHex: "tip_a" },
    { versionHex: "tip_b" },
  ]);
  const original = h.files.get(h.path);
  h.setReadVersionTextImpl(async (_p, hex) => {
    if (hex === "tip_a") return '{"version":1,"items":["a"]}';
    throw new SpaceKernelError("MissingObject", "missing tip_b");
  });

  await assert.rejects(
    () =>
      writeMergedSpaceFile({
        fs: h.fs,
        dir: h.dir,
        path: h.path,
        useTips: true,
        localValue: { version: 1, items: ["local"] },
        knownTipHexes: ["tip_a"],
        parse: parseJson,
        merge: mergeDocs,
        serialize: serializeDoc,
      }),
    /missing tip_b/,
  );
  assert.equal(h.writeTextCalls, 0);
  assert.equal(h.mergeWriteCalls, 0);
  assert.equal(h.files.get(h.path), original);

  // Future version on a remote branch must also abort write cleanly
  h.setReadVersionTextImpl(async (_p, hex) => {
    if (hex === "tip_a") return '{"version":1,"items":["a"]}';
    return '{"version":2,"items":["future"]}';
  });
  await assert.rejects(
    () =>
      writeMergedSpaceFile({
        fs: h.fs,
        dir: h.dir,
        path: h.path,
        useTips: true,
        localValue: { version: 1, items: ["local"] },
        knownTipHexes: ["tip_a"],
        parse: parseJson,
        merge: mergeDocs,
        serialize: serializeDoc,
      }),
    /Unsupported schema version 2/,
  );
  assert.equal(h.writeTextCalls, 0);
  assert.equal(h.mergeWriteCalls, 0);
  assert.equal(h.files.get(h.path), original);
});

test("writeMergedSpaceFile: confirmed NotFound creates new file cleanly", async () => {
  const h = makeDocHarness(null, []);

  const readRes = await readMergedSpaceFile({
    fs: h.fs,
    path: h.path,
    useTips: true,
    parse: parseJson,
    merge: mergeDocs,
    serialize: serializeDoc,
  });
  assert.deepEqual(readRes, { exists: false });

  const writeRes = await writeMergedSpaceFile({
    fs: h.fs,
    dir: h.dir,
    path: h.path,
    useTips: true,
    localValue: { version: 1, items: ["created"] },
    knownTipHexes: [],
    parse: parseJson,
    merge: mergeDocs,
    serialize: serializeDoc,
  });

  assert.equal(h.writeTextCalls, 1);
  assert.equal(h.mergeWriteCalls, 0);
  assert.deepEqual(writeRes.value, { version: 1, items: ["created"] });
  assert.equal(h.files.get(h.path), '{"version":1,"items":["created"]}');
});

test("writeMergedSpaceFile: single known tip binds write via mergeWrite instead of unguarded writeText", async () => {
  const h = makeDocHarness('{"version":1,"items":["a"]}', [{ versionHex: "tip_a" }]);

  const writeRes = await writeMergedSpaceFile({
    fs: h.fs,
    dir: h.dir,
    path: h.path,
    useTips: true,
    localValue: { version: 1, items: ["a", "b"] },
    knownTipHexes: ["tip_a"],
    parse: parseJson,
    merge: mergeDocs,
    serialize: serializeDoc,
  });

  assert.equal(h.writeTextCalls, 0, "must bind parent tip via mergeWrite, not unguarded writeText");
  assert.equal(h.mergeWriteCalls, 1);
  assert.deepEqual(h.lastMergeParents, ["tip_a"]);
  assert.deepEqual(writeRes.tipHexes, ["tip_merged"]);
  assert.equal(writeRes.mergedRemote, false);
});

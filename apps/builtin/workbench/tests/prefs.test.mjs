import assert from "node:assert/strict";
import test from "node:test";
import {
  applyPrefsToSpaces,
  emptyWorkbenchPrefsDocument,
  loadAndReconcileWorkbenchPrefs,
  mergeWorkbenchPrefsDocuments,
  moveDockPinInPrefs,
  moveSpaceInOrder,
  mutateWorkbenchPrefsDocument,
  parseWorkbenchPrefsDocument,
  pinToDockInPrefs,
  resolveEffectiveDockPins,
  setSpaceAliasInPrefs,
  setSpaceGroupInPrefs,
  setSpaceOrderInPrefs,
  unpinFromDockInPrefs,
  workbenchPrefsPath,
} from "../src/storage/workbenchPrefs.ts";

const PERSONAL = "0".repeat(64);
const EXPECTED_PREFS_PATH = workbenchPrefsPath(PERSONAL);
const TEAM_A = "a".repeat(64);
const TEAM_B = "b".repeat(64);
const TEAM_C = "c".repeat(64);

function makeSpace(spaceHex, name, isPersonal = false) {
  return {
    spaceHex,
    name,
    isPersonal,
    role: "Owner",
    syncState: "synced",
    peerCount: 0,
    canWrite: true,
    iconSvg: null,
  };
}

function createMockPrefsFs(initialTips = []) {
  let tips = [...initialTips];
  const mergedWrites = [];
  const writes = [];
  const versions = new Map();
  for (const tip of initialTips) {
    versions.set(tip.versionHex, tip.text);
  }
  return {
    mergedWrites,
    writes,
    versions: {
      async tips(path) {
        assert.equal(path, EXPECTED_PREFS_PATH);
        return tips.map(({ versionHex, timestampMs }) => ({
          versionHex,
          authorHex: "0".repeat(64),
          timestampMs: timestampMs ?? 1,
          sizeBytes: (versions.get(versionHex) ?? "").length,
        }));
      },
      async readText(path, versionHex) {
        assert.equal(path, EXPECTED_PREFS_PATH);
        if (!versions.has(versionHex)) throw new Error("missing version");
        return versions.get(versionHex);
      },
      async merge(path, parentVersionHexes, content) {
        assert.equal(path, EXPECTED_PREFS_PATH);
        const text = typeof content === "string" ? content : new TextDecoder().decode(content);
        const nextHex = `p-${mergedWrites.length + 1}`.padEnd(64, "0");
        mergedWrites.push({ parentVersionHexes, text, nextHex });
        versions.set(nextHex, text);
        tips = [{ versionHex: nextHex, text, timestampMs: Date.now() }];
        return nextHex;
      },
    },
    async writeText(path, text) {
      assert.equal(path, EXPECTED_PREFS_PATH);
      writes.push(text);
      const nextHex = `w-${writes.length}`.padEnd(64, "0");
      versions.set(nextHex, text);
      tips = [{ versionHex: nextHex, text, timestampMs: Date.now() }];
    },
  };
}

test("workbenchPrefs merges concurrent multi-device tips commutatively and restores Space order, aliases, and groups on cold recovery", async () => {
  let devA = emptyWorkbenchPrefsDocument();
  devA = setSpaceOrderInPrefs(devA, [PERSONAL, TEAM_B, TEAM_A], 1000);
  devA = setSpaceAliasInPrefs(devA, TEAM_A, "Design HQ", 1010);
  devA = setSpaceGroupInPrefs(devA, TEAM_A, "Work", 1015);

  let devB = emptyWorkbenchPrefsDocument();
  devB = setSpaceOrderInPrefs(devB, [PERSONAL, TEAM_C, TEAM_B, TEAM_A], 1020);
  devB = setSpaceAliasInPrefs(devB, TEAM_B, "Ops Desk", 1005);

  // Commutativity check
  assert.deepEqual(
    mergeWorkbenchPrefsDocuments([parseWorkbenchPrefsDocument(devA), parseWorkbenchPrefsDocument(devB)]),
    mergeWorkbenchPrefsDocuments([parseWorkbenchPrefsDocument(devB), parseWorkbenchPrefsDocument(devA)]),
  );

  // Reconcile both tips on a freshly recovered second device
  const fs = createMockPrefsFs([
    { versionHex: "1".repeat(64), text: JSON.stringify(devA) },
    { versionHex: "2".repeat(64), text: JSON.stringify(devB) },
  ]);
  const res = await loadAndReconcileWorkbenchPrefs(fs, PERSONAL);
  assert.equal(res.reconciled, true);
  assert.equal(fs.mergedWrites.length, 1);
  assert.deepEqual(res.doc.spaceOrder.order, [PERSONAL, TEAM_C, TEAM_B, TEAM_A]);

  const rawSpaces = [
    makeSpace(PERSONAL, "Personal", true),
    makeSpace(TEAM_A, "Original A"),
    makeSpace(TEAM_B, "Original B"),
    makeSpace(TEAM_C, "Original C"),
  ];
  const ordered = applyPrefsToSpaces(rawSpaces, res.doc);
  assert.deepEqual(
    ordered.map((s) => [s.spaceHex, s.name]),
    [
      [PERSONAL, "Personal"],
      [TEAM_C, "Original C"],
      [TEAM_B, "Ops Desk"],
      [TEAM_A, "Design HQ"],
    ],
  );
});

test("workbenchPrefs logical-clock bumps let re-aliasing beat tombstones and moveSpaceInOrder reorders cleanly", async () => {
  const fs = createMockPrefsFs();
  await mutateWorkbenchPrefsDocument(fs, PERSONAL, (d) => setSpaceAliasInPrefs(d, TEAM_A, "Alpha", 5000));
  await mutateWorkbenchPrefsDocument(fs, PERSONAL, (d) => setSpaceAliasInPrefs(d, TEAM_A, null, 5000));
  const afterRestore = await mutateWorkbenchPrefsDocument(fs, PERSONAL, (d) =>
    setSpaceAliasInPrefs(d, TEAM_A, "Alpha Restored", 4900),
  );
  const entry = afterRestore.aliases.find((a) => a.spaceHex === TEAM_A);
  assert.ok(entry);
  assert.equal(entry.deleted, undefined);
  assert.equal(entry.alias, "Alpha Restored");
  assert.equal(entry.updatedAtMs, 5002);

  const spaces = [
    makeSpace(PERSONAL, "Personal", true),
    makeSpace(TEAM_A, "A"),
    makeSpace(TEAM_B, "B"),
  ];
  assert.deepEqual(moveSpaceInOrder(spaces, TEAM_B, -1), [PERSONAL, TEAM_B, TEAM_A]);
  assert.deepEqual(moveSpaceInOrder(spaces, PERSONAL, -1), [PERSONAL, TEAM_A, TEAM_B]);

  // Transient readVersionText I/O error propagates instead of wiping prefs.
  const failingFs = {
    versions: {
      async tips() {
        return [{ versionHex: "e".repeat(64), authorHex: "0".repeat(64), timestampMs: 1, sizeBytes: 10 }];
      },
      async readText() {
        throw new Error("storage offline");
      },
      async merge() {
        throw new Error("must not write");
      },
    },
    async writeText() {
      throw new Error("must not write");
    },
  };
  await assert.rejects(() => loadAndReconcileWorkbenchPrefs(failingFs, PERSONAL), /storage offline/);

  // Transient readTips error must ALSO propagate instead of overwriting prefs with empty doc.
  const failingTipsFs = {
    versions: {
      async tips() {
        const err = new Error("storage busy");
        err.code = "StorageBusy";
        throw err;
      },
      async readText() {
        throw new Error("unreachable");
      },
      async merge() {
        throw new Error("must not write");
      },
    },
    async writeText() {
      throw new Error("must not overwrite prefs on transient readTips failure");
    },
  };
  await assert.rejects(
    () => mutateWorkbenchPrefsDocument(failingTipsFs, PERSONAL, (d) => setSpaceAliasInPrefs(d, TEAM_A, "X", 6000)),
    /storage busy/,
  );

  // Mutating when multiple tips exist performs ONE single mergeWrite (zero DAG fork).
  const multiFs = createMockPrefsFs([
    { versionHex: "1".repeat(64), text: JSON.stringify(setSpaceAliasInPrefs(emptyWorkbenchPrefsDocument(), TEAM_A, "A", 100)) },
    { versionHex: "2".repeat(64), text: JSON.stringify(setSpaceAliasInPrefs(emptyWorkbenchPrefsDocument(), TEAM_B, "B", 101)) },
  ]);
  const mergedOut = await mutateWorkbenchPrefsDocument(multiFs, PERSONAL, (d) =>
    setSpaceAliasInPrefs(d, TEAM_C, "C", 102),
  );
  assert.equal(multiFs.mergedWrites.length, 1);
  assert.deepEqual(multiFs.mergedWrites[0].parentVersionHexes, ["1".repeat(64), "2".repeat(64)]);
  assert.equal(mergedOut.aliases.length, 3);

  // Huge timestamps are clamped safely below MAX_SAFE_INTEGER.
  const clamped = parseWorkbenchPrefsDocument({
    schema_version: 1,
    spaceOrder: { order: [PERSONAL], updatedAtMs: 1e20 },
    dockPins: { items: [{ appId: "sys.files", spaceHex: null }], updatedAtMs: 1e20 },
    aliases: [{ spaceHex: TEAM_A, alias: "X", updatedAtMs: 1e20 }],
    groups: [],
  });
  assert.ok(clamped.spaceOrder.updatedAtMs < Number.MAX_SAFE_INTEGER);
  assert.ok(clamped.dockPins.updatedAtMs < Number.MAX_SAFE_INTEGER);
  assert.ok(clamped.aliases[0].updatedAtMs < Number.MAX_SAFE_INTEGER);

  // Unknown additive v1 fields survive multi-tip reconciliation, and v2 tips fail closed!
  const withUnknownFs = createMockPrefsFs([
    {
      versionHex: "3".repeat(64),
      text: JSON.stringify({
        ...setSpaceAliasInPrefs(emptyWorkbenchPrefsDocument(), TEAM_A, "One", 10),
        future_sidebar_width: 312,
      }),
    },
    {
      versionHex: "4".repeat(64),
      text: JSON.stringify(setSpaceAliasInPrefs(emptyWorkbenchPrefsDocument(), TEAM_B, "Two", 11)),
    },
  ]);
  await loadAndReconcileWorkbenchPrefs(withUnknownFs, PERSONAL);
  const reconciledObj = JSON.parse(withUnknownFs.mergedWrites[0].text);
  assert.equal(reconciledObj.schema_version, 1);
  assert.equal(reconciledObj.future_sidebar_width, 312);

  const v2Fs = createMockPrefsFs([
    { versionHex: "5".repeat(64), text: JSON.stringify({ schema_version: 2, aliases: [] }) },
  ]);
  await assert.rejects(
    () => mutateWorkbenchPrefsDocument(v2Fs, PERSONAL, (d) => setSpaceAliasInPrefs(d, TEAM_A, "No", 1)),
    (err) => err && err.code === "StorageVersionTooNew",
  );
  assert.equal(v2Fs.mergedWrites.length, 0);
  assert.equal(v2Fs.writes.length, 0);
});

test("workbenchPrefs syncs customizable dockPins with dynamic defaults, Space shortcuts, reordering, and commutative merge", () => {
  const sampleDefaults = [
    { appId: "org.example.files", spaceHex: null },
    { appId: "org.example.chat", spaceHex: null },
    { appId: "org.example.agent", spaceHex: null },
    { appId: "org.example.settings", spaceHex: null },
  ];
  const empty = emptyWorkbenchPrefsDocument();
  assert.deepEqual(resolveEffectiveDockPins(empty, sampleDefaults), sampleDefaults);

  let devA = pinToDockInPrefs(empty, { appId: "org.example.chat", spaceHex: TEAM_A }, 2000, sampleDefaults);
  devA = moveDockPinInPrefs(devA, { appId: "org.example.chat", spaceHex: TEAM_A }, -1, 2001, sampleDefaults);
  const expectedDevA = [...sampleDefaults];
  expectedDevA.splice(expectedDevA.length - 1, 0, { appId: "org.example.chat", spaceHex: TEAM_A });
  assert.deepEqual(resolveEffectiveDockPins(devA, sampleDefaults), expectedDevA);

  let devB = unpinFromDockInPrefs(empty, { appId: "org.example.agent", spaceHex: null }, 2010, sampleDefaults);
  devB = pinToDockInPrefs(devB, { appId: "org.example.members", spaceHex: TEAM_B }, 2011, sampleDefaults);

  assert.deepEqual(
    mergeWorkbenchPrefsDocuments([devA, devB]),
    mergeWorkbenchPrefsDocuments([devB, devA]),
  );
  const merged = mergeWorkbenchPrefsDocuments([devA, devB]);
  const expectedMerged = [
    ...sampleDefaults.filter((p) => p.appId !== "org.example.agent"),
    { appId: "org.example.members", spaceHex: TEAM_B },
  ];
  assert.deepEqual(resolveEffectiveDockPins(merged, sampleDefaults), expectedMerged);

  // Explicit empty dock customization persists instead of reverting to defaults.
  let cleared = empty;
  for (const pin of sampleDefaults) {
    cleared = unpinFromDockInPrefs(cleared, pin, 3000, sampleDefaults);
  }
  assert.deepEqual(resolveEffectiveDockPins(cleared, sampleDefaults), []);
});

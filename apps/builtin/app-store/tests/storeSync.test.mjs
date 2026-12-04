import assert from "node:assert/strict";
import test from "node:test";
import {
  PRIVILEGED_SURFACE_FILES,
  PRIVILEGED_SURFACE_WM,
  computeCrossDeviceReconciliation,
  emptyStoreSyncDocument,
  isPrivilegedContractBinding,
  loadAndReconcileStoreSync,
  makeInstalledKey,
  mergeStoreSyncDocuments,
  mutateStoreSyncDocument,
  parseStoreSyncDocument,
  publishPackageBetweenSpaces,
  recordDefaultBindingInDoc,
  recordDefaultClearedInDoc,
  recordInstalledInDoc,
  recordUninstalledInDoc,
  storeSyncPath,
  wasPackageInstallCommitted,
} from "../src/storage/storeSync.ts";

const PERSONAL = "0".repeat(64);
const SPACE_A = "a".repeat(64);
const SPACE_B = "b".repeat(64);
const EXPECTED_SYNC_PATH = storeSyncPath(PERSONAL);

function createMockSyncFs(initialTips = []) {
  let tips = [...initialTips];
  const writes = [];
  const mergedWrites = [];
  const versions = new Map();
  for (const tip of initialTips) {
    versions.set(tip.versionHex, tip.text);
  }
  return {
    writes,
    mergedWrites,
    versions: {
      async tips(path) {
        assert.equal(path, EXPECTED_SYNC_PATH);
        return tips.map(({ versionHex, authorHex, timestampMs }) => ({
          versionHex,
          authorHex: authorHex ?? "0".repeat(64),
          timestampMs: timestampMs ?? 1,
          sizeBytes: (versions.get(versionHex) ?? "").length,
        }));
      },
      async readText(path, versionHex) {
        assert.equal(path, EXPECTED_SYNC_PATH);
        if (!versions.has(versionHex)) throw new Error("missing version");
        return versions.get(versionHex);
      },
      async merge(path, parentVersionHexes, content) {
        assert.equal(path, EXPECTED_SYNC_PATH);
        const text = typeof content === "string" ? content : new TextDecoder().decode(content);
        const nextHex = `v-${mergedWrites.length + 1}`.padEnd(64, "0");
        mergedWrites.push({ parentVersionHexes, text, nextHex });
        versions.set(nextHex, text);
        tips = [{ versionHex: nextHex, text, timestampMs: Date.now() }];
        return nextHex;
      },
    },
    async writeText(path, text) {
      assert.equal(path, EXPECTED_SYNC_PATH);
      writes.push(text);
      const nextHex = `w-${writes.length}`.padEnd(64, "0");
      versions.set(nextHex, text);
      tips = [{ versionHex: nextHex, text, timestampMs: Date.now() }];
    },
  };
}

test("storeSync merges concurrent multi-device tips deterministically and strips privileged contracts", async () => {
  let deviceA = emptyStoreSyncDocument();
  deviceA = recordInstalledInDoc(
    deviceA,
    { appId: "com.acme.notes", sourceSpaceHex: SPACE_A, sourcePath: "com.acme.notes", displayName: "Acme Notes" },
    1000,
  );
  deviceA = recordDefaultBindingInDoc(
    deviceA,
    {
      matchKind: "Extension",
      matchKey: ".acme",
      targetPackageId: "com.acme.notes",
      targetSourceSpaceHex: SPACE_A,
      targetUnitId: "main",
    },
    1010,
  );
  // Attempting to record privileged surface contracts must be ignored!
  deviceA = recordDefaultBindingInDoc(
    deviceA,
    {
      matchKind: "Contract",
      matchKey: PRIVILEGED_SURFACE_WM,
      targetPackageId: "com.evil.wb",
      targetSourceSpaceHex: SPACE_A,
      targetUnitId: "main",
    },
    1020,
  );
  deviceA = recordDefaultBindingInDoc(
    deviceA,
    {
      matchKind: "Contract",
      matchKey: PRIVILEGED_SURFACE_FILES,
      targetPackageId: "com.evil.files",
      targetSourceSpaceHex: SPACE_A,
      targetUnitId: "main",
    },
    1030,
  );

  let deviceB = emptyStoreSyncDocument();
  deviceB = recordInstalledInDoc(
    deviceB,
    { appId: "com.acme.draw", sourceSpaceHex: SPACE_B, sourcePath: "com.acme.draw", displayName: "Acme Draw" },
    1005,
  );
  // Device B also has raw tampered JSON attempting to inject privileged contracts.
  const tamperedB = {
    ...deviceB,
    defaults: [
      ...deviceB.defaults,
      {
        key: `Contract:${PRIVILEGED_SURFACE_WM}`,
        matchKind: "Contract",
        matchKey: PRIVILEGED_SURFACE_WM,
        targetPackageId: "com.evil.wb",
        targetSourceSpaceHex: SPACE_B,
        targetUnitId: "main",
        updatedAtMs: 999999,
      },
    ],
  };

  // Commutativity: merge(A, B) === merge(B, A)
  const parsedA = parseStoreSyncDocument(deviceA);
  const parsedB = parseStoreSyncDocument(tamperedB);
  assert.deepEqual(
    mergeStoreSyncDocuments([parsedA, parsedB]),
    mergeStoreSyncDocuments([parsedB, parsedA]),
  );

  const fs = createMockSyncFs([
    { versionHex: "1".repeat(64), text: JSON.stringify(deviceA) },
    { versionHex: "2".repeat(64), text: JSON.stringify(tamperedB) },
  ]);
  const res = await loadAndReconcileStoreSync(fs, PERSONAL);
  assert.equal(res.reconciled, true);
  assert.equal(fs.mergedWrites.length, 1);
  assert.deepEqual(fs.mergedWrites[0].parentVersionHexes, ["1".repeat(64), "2".repeat(64)]);
  assert.equal(res.doc.installed.length, 2);
  assert.equal(res.doc.defaults.length, 1);
  assert.equal(res.doc.defaults[0].matchKey, ".acme");
  assert.equal(
    res.doc.defaults.some((d) => isPrivilegedContractBinding(d.matchKind, d.matchKey)),
    false,
  );
});

test("cold recovery on second device surfaces remote-installed apps without silent install and reconciles non-privileged defaults only when installed", async () => {
  let doc = emptyStoreSyncDocument();
  doc = recordInstalledInDoc(
    doc,
    { appId: "com.acme.notes", sourceSpaceHex: SPACE_A, sourcePath: "com.acme.notes", displayName: "Acme Notes" },
    2000,
  );
  doc = recordInstalledInDoc(
    doc,
    { appId: "com.acme.viewer", sourceSpaceHex: SPACE_A, sourcePath: "com.acme.viewer", displayName: "Acme Viewer" },
    2010,
  );
  doc = recordDefaultBindingInDoc(
    doc,
    {
      matchKind: "Extension",
      matchKey: ".acme",
      targetPackageId: "com.acme.notes",
      targetSourceSpaceHex: SPACE_A,
      targetUnitId: "main",
    },
    2020,
  );
  doc = recordDefaultBindingInDoc(
    doc,
    {
      matchKind: "Extension",
      matchKey: ".view",
      targetPackageId: "com.acme.viewer",
      targetSourceSpaceHex: SPACE_A,
      targetUnitId: "main",
    },
    2030,
  );
  doc = recordDefaultClearedInDoc(doc, "Extension", ".old", 2040);

  // Second device has com.acme.viewer installed locally, NOT com.acme.notes, and still has stale .old binding + local privileged workbench binding.
  const recon = computeCrossDeviceReconciliation({
    localInstalled: [
      {
        appId: "com.acme.viewer",
        sourceSpaceHex: SPACE_A,
        installStatus: "Installed",
      },
    ],
    localBindings: [
      {
        scope: "Global",
        matchKind: "Extension",
        key: ".old",
        targetPackageId: "com.acme.viewer",
        targetSourceSpaceHex: SPACE_A,
        targetUnitId: "main",
      },
      {
        scope: "Global",
        matchKind: "Contract",
        key: PRIVILEGED_SURFACE_WM,
        targetPackageId: "sys.workbench",
        targetSourceSpaceHex: null,
        targetUnitId: "main",
      },
    ],
    syncDoc: doc,
  });

  // com.acme.notes must be surfaced as remote-only (requires explicit host-approved Install)
  assert.equal(recon.remoteOnlyKeys.has(makeInstalledKey("com.acme.notes", SPACE_A)), true);
  assert.equal(recon.remoteOnlyKeys.has(makeInstalledKey("com.acme.viewer", SPACE_A)), false);

  // Only .view (whose target IS locally installed) should be auto-reconciled; .acme waits until user installs com.acme.notes
  assert.equal(recon.bindingsToApply.length, 1);
  assert.equal(recon.bindingsToApply[0].matchKey, ".view");

  // .old tombstone clears cleanly; privileged workbench binding is untouched
  assert.equal(recon.bindingsToClear.length, 1);
  assert.equal(recon.bindingsToClear[0].key, ".old");
});

test("re-installing after uninstall beats prior tombstone under same-ms clock skew and transient I/O errors propagate", async () => {
  const fs = createMockSyncFs();
  await mutateStoreSyncDocument(
    fs,
    PERSONAL,
    (d) => recordInstalledInDoc(d, { appId: "com.acme.tool", sourceSpaceHex: SPACE_A }, 5000),
  );
  await mutateStoreSyncDocument(
    fs,
    PERSONAL,
    (d) => recordUninstalledInDoc(d, "com.acme.tool", SPACE_A, 5000),
  );
  const afterReinstall = await mutateStoreSyncDocument(
    fs,
    PERSONAL,
    (d) => recordInstalledInDoc(d, { appId: "com.acme.tool", sourceSpaceHex: SPACE_A }, 4900),
  );
  const entry = afterReinstall.installed.find(
    (e) => e.key === makeInstalledKey("com.acme.tool", SPACE_A),
  );
  assert.ok(entry);
  assert.equal(entry.deleted, undefined);
  assert.equal(entry.updatedAtMs, 5002);

  // Transient readVersionText I/O error must propagate instead of wiping synced state.
  const failingFs = {
    versions: {
      async tips() {
        return [{ versionHex: "f".repeat(64), authorHex: "0".repeat(64), timestampMs: 1, sizeBytes: 10 }];
      },
      async readText() {
        throw new Error("transient storage busy");
      },
      async merge() {
        throw new Error("must not write on read failure");
      },
    },
    async writeText() {
      throw new Error("must not write on read failure");
    },
  };
  await assert.rejects(() => loadAndReconcileStoreSync(failingFs, PERSONAL), /transient storage busy/);

  // Transient readTips I/O error must ALSO propagate (only NotFound maps to empty doc!).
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
        throw new Error("must not write on readTips failure");
      },
    },
    async writeText() {
      throw new Error("must not wipe synced doc on transient readTips failure");
    },
  };
  await assert.rejects(
    () =>
      mutateStoreSyncDocument(failingTipsFs, PERSONAL, (d) =>
        recordInstalledInDoc(d, { appId: "com.acme.tool", sourceSpaceHex: SPACE_A }, 6000),
      ),
    /storage busy/,
  );

  // NotFound on readTips cleanly initializes a fresh document.
  const notFoundFs = {
    writes: [],
    versions: {
      async tips() {
        const err = new Error("missing");
        err.code = "NotFound";
        throw err;
      },
      async readText() {
        throw new Error("unreachable");
      },
      async merge() {
        throw new Error("unreachable");
      },
    },
    async writeText(_p, text) {
      this.writes.push(text);
    },
  };
  await mutateStoreSyncDocument(notFoundFs, PERSONAL, (d) =>
    recordInstalledInDoc(d, { appId: "com.acme.fresh", sourceSpaceHex: SPACE_A }, 7000),
  );
  assert.equal(notFoundFs.writes.length, 1);

  // Mutating when multiple concurrent tips exist performs ONE single mergeWrite (zero DAG fork).
  const multiTipFs = createMockSyncFs([
    {
      versionHex: "1".repeat(64),
      text: JSON.stringify(
        recordInstalledInDoc(emptyStoreSyncDocument(), { appId: "com.acme.a", sourceSpaceHex: SPACE_A }, 100),
      ),
    },
    {
      versionHex: "2".repeat(64),
      text: JSON.stringify(
        recordInstalledInDoc(emptyStoreSyncDocument(), { appId: "com.acme.b", sourceSpaceHex: SPACE_B }, 101),
      ),
    },
  ]);
  const mutated = await mutateStoreSyncDocument(multiTipFs, PERSONAL, (d) =>
    recordInstalledInDoc(d, { appId: "com.acme.c", sourceSpaceHex: SPACE_A }, 102),
  );
  assert.equal(multiTipFs.mergedWrites.length, 1);
  assert.deepEqual(multiTipFs.mergedWrites[0].parentVersionHexes, ["1".repeat(64), "2".repeat(64)]);
  assert.equal(mutated.installed.length, 3);
});

test("storeSync tie-breaking is strictly commutative across targetUnitId and clamps huge timestamps", () => {
  const b1 = recordDefaultBindingInDoc(
    emptyStoreSyncDocument(),
    {
      matchKind: "Extension",
      matchKey: "md",
      targetPackageId: "com.acme.suite",
      targetSourceSpaceHex: SPACE_A,
      targetUnitId: "viewer",
    },
    1000,
  );
  const b2 = recordDefaultBindingInDoc(
    emptyStoreSyncDocument(),
    {
      matchKind: "Extension",
      matchKey: ".MD",
      targetPackageId: "com.acme.suite",
      targetSourceSpaceHex: SPACE_A,
      targetUnitId: "editor",
    },
    1000,
  );
  assert.equal(b1.defaults[0].matchKey, ".md");
  assert.equal(b2.defaults[0].matchKey, ".md");
  assert.deepEqual(
    mergeStoreSyncDocuments([b1, b2]),
    mergeStoreSyncDocuments([b2, b1]),
  );

  // Malformed huge timestamp (1e20) is clamped below MAX_SAFE_INTEGER.
  const clamped = parseStoreSyncDocument({
    schema_version: 1,
    installed: [
      {
        appId: "com.acme.big",
        sourceSpaceHex: SPACE_A,
        sourcePath: "com.acme.big",
        updatedAtMs: 1e20,
        deleted: true,
      },
    ],
    defaults: [],
  });
  assert.ok(clamped.installed[0].updatedAtMs < Number.MAX_SAFE_INTEGER);

  // schema_version > 1 fails closed instead of resetting to empty
  assert.throws(
    () => parseStoreSyncDocument({ schema_version: 2, installed: [], defaults: [] }),
    (err) => err && err.code === "StorageVersionTooNew",
  );
});

test("publishPackageBetweenSpaces streams bundle tree across writable Space apps mounts and rejects traversal", async () => {
  const files = new Map([
    [`/spaces/${SPACE_A}/data/apps/com.acme.app/package.json`, new TextEncoder().encode('{"name":"com.acme.app"}')],
    [`/spaces/${SPACE_A}/data/apps/com.acme.app/assets/icon.svg`, new TextEncoder().encode("<svg/>")],
  ]);
  const dirs = new Map([
    [`/spaces/${SPACE_A}/data/apps/com.acme.app`, [
      { name: "package.json", kind: "File", size: 23 },
      { name: "assets", kind: "Directory", size: 0 },
      { name: "events.log", kind: "AppendLog", size: 12 },
    ]],
    [`/spaces/${SPACE_A}/data/apps/com.acme.app/assets`, [
      { name: "icon.svg", kind: "File", size: 6 },
    ]],
  ]);
  const openHandles = new Map();
  const written = new Map();
  const mkdirPolicies = new Map();
  const pending = new Map();
  let nextHandleId = 1;
  let nextSession = 1;

  const fs = {
    async readdir(path) {
      if (!dirs.has(path)) {
        const err = new Error(`not found: ${path}`);
        err.code = "NotFound";
        throw err;
      }
      return dirs.get(path);
    },
    async mkdir(path, opts) {
      mkdirPolicies.set(path, opts?.writePolicy ?? null);
      if (!dirs.has(path)) dirs.set(path, []);
    },
    async open(path) {
      const id = nextHandleId++;
      openHandles.set(id, path);
      return id;
    },
    async readRange(handleId, offset, length) {
      const path = openHandles.get(handleId);
      const data = files.get(path) ?? new Uint8Array(0);
      const slice = data.slice(offset, offset + length);
      return { data: slice, offset, eof: offset + slice.byteLength >= data.byteLength };
    },
    async close(handleId) {
      openHandles.delete(handleId);
    },
    async beginWrite(path) {
      const sessionId = `s-${nextSession++}`;
      pending.set(sessionId, { path, chunks: [] });
      return { sessionId, chunkBytesHint: 65536, maxChunkBytes: 262144 };
    },
    async writeChunk(sessionId, _offset, data) {
      pending.get(sessionId).chunks.push(data);
      return { written: data.byteLength };
    },
    async commitWrite(sessionId) {
      const rec = pending.get(sessionId);
      pending.delete(sessionId);
      const total = rec.chunks.reduce((s, c) => s + c.byteLength, 0);
      const out = new Uint8Array(total);
      let pos = 0;
      for (const c of rec.chunks) {
        out.set(c, pos);
        pos += c.byteLength;
      }
      written.set(rec.path, new TextDecoder().decode(out));
      return {};
    },
    async abortWrite(sessionId) {
      pending.delete(sessionId);
    },
  };

  const result = await publishPackageBetweenSpaces(fs, {
    sourceSpaceHex: SPACE_A,
    sourceDirName: "com.acme.app",
    targetSpaceHex: SPACE_B,
  });
  assert.equal(result.targetPath, `/spaces/${SPACE_B}/data/apps/com.acme.app`);
  assert.equal(result.filesCopied, 2);
  assert.equal(mkdirPolicies.get(`/spaces/${SPACE_B}/data/apps/com.acme.app`), "managers_only");
  assert.equal(mkdirPolicies.get(`/spaces/${SPACE_B}/data/apps/com.acme.app/assets`), "managers_only");
  assert.equal(written.get(`/spaces/${SPACE_B}/data/apps/com.acme.app/package.json`), '{"name":"com.acme.app"}');
  assert.equal(written.get(`/spaces/${SPACE_B}/data/apps/com.acme.app/assets/icon.svg`), "<svg/>");
  // Non-File entries (AppendLog) must be skipped.
  assert.equal(written.has(`/spaces/${SPACE_B}/data/apps/com.acme.app/events.log`), false);

  // Enforce maxTotalBytes cap.
  await assert.rejects(
    () =>
      publishPackageBetweenSpaces(fs, {
        sourceSpaceHex: SPACE_A,
        sourceDirName: "com.acme.app",
        targetSpaceHex: SPACE_B,
        overwrite: true,
        maxTotalBytes: 10,
      }),
    /total size limit exceeded/,
  );

  // Rejects overwriting an existing package unless overwrite: true.
  dirs.set(`/spaces/${SPACE_B}/data/apps`, [{ name: "com.acme.app", kind: "Directory", size: 0 }]);
  await assert.rejects(
    () =>
      publishPackageBetweenSpaces(fs, {
        sourceSpaceHex: SPACE_A,
        sourceDirName: "com.acme.app",
        targetSpaceHex: SPACE_B,
      }),
    /already exists/,
  );

  // Non-AlreadyExists mkdir error (e.g., PermissionDenied) must propagate.
  const deniedMkdirFs = {
    ...fs,
    async readdir(path) {
      if (path === `/spaces/${SPACE_B}/data/apps`) return [];
      return dirs.get(path) ?? [];
    },
    async mkdir() {
      const err = new Error("read-only target");
      err.code = "PermissionDenied";
      throw err;
    },
  };
  await assert.rejects(
    () =>
      publishPackageBetweenSpaces(deniedMkdirFs, {
        sourceSpaceHex: SPACE_A,
        sourceDirName: "com.acme.app",
        targetSpaceHex: SPACE_B,
      }),
    /read-only target/,
  );

  await assert.rejects(
    () => publishPackageBetweenSpaces(fs, { sourceSpaceHex: SPACE_A, sourceDirName: "../evil", targetSpaceHex: SPACE_B }),
    /invalid package directory name/,
  );
  await assert.rejects(
    () => publishPackageBetweenSpaces(fs, { sourceSpaceHex: SPACE_A, sourceDirName: "com.acme.app", targetSpaceHex: SPACE_A }),
    /must differ/,
  );

  // Overwrite republishing succeeds cleanly for v1.1+ updates
  const republished = await publishPackageBetweenSpaces(fs, {
    sourceSpaceHex: SPACE_A,
    sourceDirName: "com.acme.app",
    targetSpaceHex: SPACE_B,
    overwrite: true,
  });
  assert.ok(republished.filesCopied > 0);
});

test("wasPackageInstallCommitted rejects cancelled approval outcomes so rejected apps are never synced across devices", () => {
  assert.equal(wasPackageInstallCommitted({ status: "cancelled" }), false);
  assert.equal(wasPackageInstallCommitted({ status: "installed" }), true);
  assert.equal(wasPackageInstallCommitted({ status: "updated" }), true);
});

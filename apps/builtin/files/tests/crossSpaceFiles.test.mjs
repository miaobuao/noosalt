import assert from "node:assert/strict";
import test from "node:test";

import {
  activePinnedPlaces,
  loadAndReconcilePlaces,
  mergePlacesDocuments,
  mutatePlacesDocument,
  placesStorePath,
  removePinnedPlace,
  upsertPinnedPlace,
} from "../src/storage/placesStore.ts";
import {
  isFilesPartitionPath,
  isWritableFsPath,
  parseSpaceHexFromMount,
  parseSpacePath,
  parseVolumePath,
  shouldWarnTrustBoundary,
  transferCrossSpaceEntry,
} from "../src/transfer/crossSpaceTransfer.ts";
import {
  computeLineDiff,
  loadConflictTips,
  makeConflictCopyPath,
  resolveKeepVersion,
  resolveManualMergeText,
  resolveSaveBoth,
} from "../src/conflict/fileConflict.ts";
import {
  EMPTY_SELECTION,
  RemoveError,
  allocateDuplicateCopyName,
  applySelectionClick,
  canDropInternalPathsOntoDir,
  extractFileExtension,
  isDeleteSelectionShortcut,
  isProtectedRemovePath,
  isSameOrDescendantPath,
  moveSelectionByArrow,
  parseInternalDragPaths,
  primarySelectedPath,
  pruneNestedPaths,
  reconcileSelection,
  removeRecursive,
  searchDirectoryRecursive,
  selectAllPaths,
  selectSinglePath,
  serializeInternalDragPaths,
  sortDirEntries,
  validateInternalDrop,
} from "../src/ops/fileOps.ts";
import {
  defaultFilesPrefs,
  normalizeFilesPrefs,
} from "../src/storage/localPrefs.ts";
import { filesEn } from "../src/locales/en.ts";
import { filesZh } from "../src/locales/zh.ts";

const SPACE_A = "a".repeat(64);
const SPACE_B = "b".repeat(64);

function createMultiTipMemoryFs() {
  const dirs = new Set([`/spaces/${SPACE_A}/data`, `/spaces/${SPACE_B}/data`, `/spaces/${SPACE_A}/data/.config`, `/spaces/${SPACE_A}/data/.config/files`]);
  // path -> Map<versionHex, Uint8Array> (current active tips)
  const tipsByPath = new Map();
  let seq = 1;
  const openHandles = new Map();
  const writeSessions = new Map();
  const abortedSessions = [];

  function setSingleTip(path, bytes) {
    const ver = `ver-${String(seq++).padStart(4, "0")}`;
    const map = new Map([[ver, new Uint8Array(bytes)]]);
    tipsByPath.set(path, map);
    return ver;
  }

  function addConcurrentTip(path, bytes) {
    const ver = `ver-${String(seq++).padStart(4, "0")}`;
    const map = tipsByPath.get(path) ?? new Map();
    map.set(ver, new Uint8Array(bytes));
    tipsByPath.set(path, map);
    return ver;
  }

  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  return {
    dirs,
    tipsByPath,
    abortedSessions,
    addConcurrentTip,
    async stat(path) {
      if (dirs.has(path)) return { kind: "Directory", size: 0 };
      const tips = tipsByPath.get(path);
      if (tips && tips.size > 0) {
        const first = Array.from(tips.values())[0];
        return { kind: "File", size: first.byteLength };
      }
      throw new Error(`NotFound: ${path}`);
    },
    async readdir(path) {
      const prefix = path.endsWith("/") ? path : `${path}/`;
      const out = [];
      for (const d of dirs) {
        if (!d.startsWith(prefix)) continue;
        const rest = d.slice(prefix.length);
        if (!rest || rest.includes("/")) continue;
        out.push({ name: rest, kind: "Directory", size: 0, readonly: false });
      }
      for (const [p, tips] of tipsByPath.entries()) {
        if (!p.startsWith(prefix) || tips.size === 0) continue;
        const rest = p.slice(prefix.length);
        if (!rest || rest.includes("/")) continue;
        const first = Array.from(tips.values())[0];
        out.push({ name: rest, kind: "File", size: first.byteLength, readonly: false });
      }
      return out;
    },
    async mkdir(path) {
      if (dirs.has(path)) {
        const err = new Error("AlreadyExists");
        err.name = "SpaceKernelError";
        err.code = "AlreadyExists";
        throw err;
      }
      dirs.add(path);
    },
    async open(path) {
      const tips = tipsByPath.get(path);
      if (!tips || tips.size === 0) throw new Error(`NotFound: ${path}`);
      const id = seq++;
      openHandles.set(id, Array.from(tips.values())[0]);
      return id;
    },
    async readRange(handleId, offset, len) {
      const bytes = openHandles.get(handleId);
      assert.ok(bytes, `unknown handle ${handleId}`);
      const slice = bytes.slice(offset, offset + len);
      return {
        data: slice,
        totalSize: bytes.byteLength,
        eof: offset + slice.byteLength >= bytes.byteLength,
      };
    },
    async close(handleId) {
      openHandles.delete(handleId);
    },
    async beginWrite(path, opts) {
      const sessionId = `ws-${seq++}`;
      writeSessions.set(sessionId, {
        path,
        totalSize: opts?.totalSize ?? null,
        chunks: [],
        received: 0,
      });
      return { sessionId, maxChunkBytes: 4, chunkBytesHint: 3 };
    },
    async writeChunk(sessionId, offset, data) {
      const s = writeSessions.get(sessionId);
      assert.ok(s);
      assert.equal(offset, s.received);
      s.chunks.push(new Uint8Array(data));
      s.received += data.byteLength;
      return { sessionId, receivedBytes: s.received };
    },
    async commitWrite(sessionId) {
      const s = writeSessions.get(sessionId);
      assert.ok(s);
      writeSessions.delete(sessionId);
      const out = new Uint8Array(s.received);
      let pos = 0;
      for (const c of s.chunks) {
        out.set(c, pos);
        pos += c.byteLength;
      }
      return setSingleTip(s.path, out);
    },
    async abortWrite(sessionId) {
      writeSessions.delete(sessionId);
      abortedSessions.push(sessionId);
    },
    async writeText(path, text) {
      setSingleTip(path, encoder.encode(text));
    },
    async writeBytes(path, bytes) {
      setSingleTip(path, bytes);
    },
    versions: {
      async tips(path) {
        const tips = tipsByPath.get(path);
        if (!tips) return [];
        return Array.from(tips.entries()).map(([versionHex, bytes]) => ({
          versionHex,
          size: bytes.byteLength,
        }));
      },
      async readBytes(path, versionHex) {
        const tips = tipsByPath.get(path);
        const bytes = tips?.get(versionHex);
        assert.ok(bytes, `missing version ${versionHex} for ${path}`);
        return new Uint8Array(bytes);
      },
      async readText(path, versionHex) {
        const bytes = await this.readBytes(path, versionHex);
        return decoder.decode(bytes);
      },
      async merge(path, parentVersionHexes, content) {
        const tips = tipsByPath.get(path);
        assert.ok(tips, `merge missing ${path}`);
        for (const hex of parentVersionHexes) {
          assert.ok(tips.has(hex), `parent tip ${hex} must exist`);
        }
        const bytes = typeof content === "string" ? encoder.encode(content) : new Uint8Array(content);
        return setSingleTip(path, bytes);
      },
    },
    async rename(from, to) {
      const tips = tipsByPath.get(from);
      assert.ok(tips);
      tipsByPath.delete(from);
      tipsByPath.set(to, tips);
    },
    async remove(path) {
      tipsByPath.delete(path);
      dirs.delete(path);
    },
  };
}

test("placesStore deterministically merges concurrent multi-device tips via readTips + mergeWrite", async () => {
  const fs = createMultiTipMemoryFs();
  const encoder = new TextEncoder();

  // Device A pins /docs in SPACE_A; Device B concurrently pins /assets in SPACE_B.
  const docA = upsertPinnedPlace(
    { schema_version: 1, pins: [] },
    { spaceHex: SPACE_A, relativePath: "/docs", label: "Docs" },
    1000,
  );
  const docB = upsertPinnedPlace(
    { schema_version: 1, pins: [] },
    { spaceHex: SPACE_B, relativePath: "/assets", label: "Assets" },
    1005,
  );

  const placesPath = placesStorePath(SPACE_A);
  fs.addConcurrentTip(placesPath, encoder.encode(JSON.stringify(docA)));
  fs.addConcurrentTip(placesPath, encoder.encode(JSON.stringify(docB)));

  assert.equal((await fs.versions.tips(placesPath)).length, 2);

  const reconciled = await loadAndReconcilePlaces(fs, placesPath);
  assert.equal((await fs.versions.tips(placesPath)).length, 1, "loadAndReconcilePlaces must merge 2 tips into 1");
  const active = activePinnedPlaces(reconciled);
  assert.deepEqual(
    active.map((p) => `${p.spaceHex.slice(0, 4)}:${p.relativePath}`),
    [`${SPACE_B.slice(0, 4)}:/assets`, `${SPACE_A.slice(0, 4)}:/docs`],
  );

  // Commutativity check
  assert.deepEqual(mergePlacesDocuments([docA, docB]), mergePlacesDocuments([docB, docA]));

  // Tombstone unpin via mutatePlacesDocument, then re-pinning in same ms / behind skewed clock MUST succeed
  const afterRemove = await mutatePlacesDocument(
    fs,
    (cur) => removePinnedPlace(cur, SPACE_A, "/docs", 2000),
    placesPath,
  );
  assert.equal(activePinnedPlaces(afterRemove).length, 1);
  assert.equal(activePinnedPlaces(afterRemove)[0]?.relativePath, "/assets");

  const afterRepin = await mutatePlacesDocument(
    fs,
    (cur) => upsertPinnedPlace(cur, { spaceHex: SPACE_A, relativePath: "/docs", label: "Docs" }, 1999),
    placesPath,
  );
  assert.equal(activePinnedPlaces(afterRepin).length, 2, "re-pinning after tombstone must bump logical timestamp");

  // Transient readVersionText I/O error MUST propagate and NEVER wipe pins via mergeWrite
  const flakyFs = {
    ...fs,
    versions: {
      ...fs.versions,
      async readText() {
        throw new Error("transient storage I/O error");
      },
    },
  };
  await assert.rejects(() => loadAndReconcilePlaces(flakyFs, placesPath), /transient storage I\/O error/);
  assert.equal(activePinnedPlaces(await loadAndReconcilePlaces(fs, placesPath)).length, 2);
});

test("crossSpaceTransfer streams nested directories across Space volumes and checks trust boundary", async () => {
  const fs = createMultiTipMemoryFs();
  await fs.mkdir(`/spaces/${SPACE_A}/data/project`);
  await fs.writeBytes(`/spaces/${SPACE_A}/data/project/report.bin`, new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9]));

  assert.deepEqual(parseVolumePath(`/spaces/${SPACE_A}/data/project/report.bin`), {
    spaceHex: SPACE_A,
    mountRoot: `/spaces/${SPACE_A}/data`,
    relativePath: "/project/report.bin",
    canonicalPath: `/spaces/${SPACE_A}/data/project/report.bin`,
  });
  assert.equal(shouldWarnTrustBoundary({ isPersonal: true }, { isPersonal: false }), true);
  assert.equal(shouldWarnTrustBoundary({ isPersonal: false }, { isPersonal: true }), false);
  assert.equal(shouldWarnTrustBoundary({ isPersonal: true }, { isPersonal: true }), false);
  // Fail-closed when metadata is unavailable across distinct volumes
  assert.equal(shouldWarnTrustBoundary(null, { isPersonal: false }, false), true);
  assert.equal(shouldWarnTrustBoundary(null, null, true), false);

  // Reject path traversal, self-copy with trailing slash / uppercase hex, and volume root transfer
  await assert.rejects(
    () =>
      transferCrossSpaceEntry({
        fs,
        mode: "copy",
        sourcePath: `/spaces/${SPACE_A}/data/project`,
        targetDir: `/spaces/${SPACE_B}/data`,
        targetName: "../escape",
      }),
    /Invalid destination name/,
  );
  await assert.rejects(
    () =>
      transferCrossSpaceEntry({
        fs,
        mode: "copy",
        sourcePath: `/spaces/${SPACE_A.toUpperCase()}/data/project/`,
        targetDir: `/spaces/${SPACE_A}/data`,
      }),
    /into itself/,
  );
  await assert.rejects(
    () =>
      transferCrossSpaceEntry({
        fs,
        mode: "move",
        sourcePath: `/spaces/${SPACE_A}/data`,
        targetDir: `/spaces/${SPACE_B}/data`,
      }),
    /volume root/,
  );

  // Cross-space streaming copy
  const copyRes = await transferCrossSpaceEntry({
    fs,
    mode: "copy",
    sourcePath: `/spaces/${SPACE_A}/data/project`,
    targetDir: `/spaces/${SPACE_B}/data`,
  });
  assert.equal(copyRes.destinationPath, `/spaces/${SPACE_B}/data/project`);
  assert.equal(copyRes.copiedFiles, 1);
  assert.equal(copyRes.transferredBytes, 9);
  const dstTips = await fs.versions.tips(`/spaces/${SPACE_B}/data/project/report.bin`);
  assert.equal(dstTips.length, 1);
  const copiedBytes = await fs.versions.readBytes(
    `/spaces/${SPACE_B}/data/project/report.bin`,
    dstTips[0].versionHex,
  );
  assert.deepEqual(Array.from(copiedBytes), [1, 2, 3, 4, 5, 6, 7, 8, 9]);
  // Original remains intact after copy
  assert.equal((await fs.versions.tips(`/spaces/${SPACE_A}/data/project/report.bin`)).length, 1);

  // Cross-space streaming move removes source after verified commit
  await transferCrossSpaceEntry({
    fs,
    mode: "move",
    sourcePath: `/spaces/${SPACE_A}/data/project`,
    targetDir: `/spaces/${SPACE_B}/data`,
    targetName: "moved-project",
  });
  assert.equal((await fs.versions.tips(`/spaces/${SPACE_B}/data/moved-project/report.bin`)).length, 1);
  assert.equal((await fs.versions.tips(`/spaces/${SPACE_A}/data/project/report.bin`)).length, 0);
  assert.equal(fs.dirs.has(`/spaces/${SPACE_A}/data/project`), false);
});

test("fileConflict inspects 2 tips, computes line diff, and resolves via Keep / Save Both / Manual Merge", async () => {
  const fs = createMultiTipMemoryFs();
  const encoder = new TextEncoder();
  const path = `/spaces/${SPACE_A}/data/notes.md`;

  const v1 = fs.addConcurrentTip(path, encoder.encode("line 1\nfrom device A\nline 3"));
  const v2 = fs.addConcurrentTip(path, encoder.encode("line 1\nfrom device B\nline 3"));

  const details = await loadConflictTips(fs, path);
  assert.equal(details.length, 2);
  const diff = computeLineDiff(details[0].text, details[1].text);
  assert.deepEqual(
    diff.map(({ kind, text }) => ({ kind, text })),
    [
      { kind: "same", text: "line 1" },
      { kind: "removed", text: "from device A" },
      { kind: "added", text: "from device B" },
      { kind: "same", text: "line 3" },
    ],
  );
  assert.deepEqual(diff[1].segments, [
    { text: "from device ", changed: false },
    { text: "A", changed: true },
  ]);
  assert.deepEqual(diff[2].segments, [
    { text: "from device ", changed: false },
    { text: "B", changed: true },
  ]);

  // Save Both with 3 tips preserves EVERY non-primary tip (V2 and V3) without data loss!
  const v3 = fs.addConcurrentTip(path, encoder.encode("line 1\nfrom device C\nline 3"));
  const saveBothRes = await resolveSaveBoth(fs, path, [v1, v2, v3], v1, v2);
  assert.equal(saveBothRes.copyPaths.length, 2);
  assert.equal(saveBothRes.copyPath, makeConflictCopyPath(path, v2));
  assert.equal((await fs.versions.tips(path)).length, 1);
  const copyTips = await fs.versions.tips(saveBothRes.copyPaths[0]);
  assert.equal(copyTips.length, 1);
  assert.equal(await fs.versions.readText(saveBothRes.copyPaths[0], copyTips[0].versionHex), "line 1\nfrom device B\nline 3");
  const copyTips3 = await fs.versions.tips(saveBothRes.copyPaths[1]);
  assert.equal(copyTips3.length, 1);
  assert.equal(await fs.versions.readText(saveBothRes.copyPaths[1], copyTips3[0].versionHex), "line 1\nfrom device C\nline 3");

  // Recreate 2 tips and verify Manual Merge collapses to 1 tip with merged content
  const m1 = fs.addConcurrentTip(path, encoder.encode("alpha"));
  const mTips = await fs.versions.tips(path);
  assert.equal(mTips.length, 2);
  await resolveManualMergeText(
    fs,
    path,
    mTips.map((t) => t.versionHex),
    "merged alpha + beta",
  );
  const finalTips = await fs.versions.tips(path);
  assert.equal(finalTips.length, 1);
  assert.equal(await fs.versions.readText(path, finalTips[0].versionHex), "merged alpha + beta");

  // Keep Version resolution check
  const k2 = fs.addConcurrentTip(path, encoder.encode("version two"));
  const kTips = await fs.versions.tips(path);
  assert.equal(kTips.length, 2);
  await resolveKeepVersion(
    fs,
    path,
    kTips.map((t) => t.versionHex),
    k2,
  );
  const afterKeep = await fs.versions.tips(path);
  assert.equal(afterKeep.length, 1);
  assert.equal(await fs.versions.readText(path, afterKeep[0].versionHex), "version two");
  assert.ok(m1);
});

test("physical root helpers classify partitions, external open eligibility, and writability", () => {
  assert.equal(parseSpaceHexFromMount(`/spaces/${SPACE_A}`), SPACE_A);
  assert.equal(parseSpaceHexFromMount(`/spaces/${SPACE_A}/data`), SPACE_A);
  assert.equal(parseSpaceHexFromMount("/local"), null);

  assert.deepEqual(parseSpacePath(`/spaces/${SPACE_A}`), {
    spaceHex: SPACE_A,
    partition: null,
    relativePath: "/",
    canonicalPath: `/spaces/${SPACE_A}`,
  });
  assert.deepEqual(parseSpacePath(`/spaces/${SPACE_A}/.meta/members/profiles`), {
    spaceHex: SPACE_A,
    partition: ".meta",
    relativePath: "/members/profiles",
    canonicalPath: `/spaces/${SPACE_A}/.meta/members/profiles`,
  });

  assert.equal(isFilesPartitionPath(`/spaces/${SPACE_A}/data/doc.md`), true);
  assert.equal(isFilesPartitionPath(`/spaces/${SPACE_A}/.meta/members/profiles`), false);
  assert.equal(isFilesPartitionPath("/local/apps/packages.json"), false);

  const mounts = [
    { mountPoint: "/", writable: false },
    { mountPoint: "/local", writable: false },
    { mountPoint: `/spaces/${SPACE_A}`, writable: true },
    { mountPoint: `/spaces/${SPACE_B}`, writable: false },
  ];
  const spaces = [
    { spaceHex: SPACE_A, canWrite: true },
    { spaceHex: SPACE_B, canWrite: false },
  ];

  assert.equal(isWritableFsPath("/", mounts, spaces), false);
  assert.equal(isWritableFsPath("/local", mounts, spaces), false);
  assert.equal(isWritableFsPath("/local/apps", mounts, spaces), false);
  assert.equal(isWritableFsPath(`/spaces/${SPACE_A}`, mounts, spaces), false);
  assert.equal(isWritableFsPath(`/spaces/${SPACE_A}/data`, mounts, spaces, false), true);
  assert.equal(isWritableFsPath(`/spaces/${SPACE_A}/.meta`, mounts, spaces, true), false);
  assert.equal(isWritableFsPath(`/spaces/${SPACE_B}/data`, mounts, spaces, false), false);
});

test("removeRecursive removes nested trees in strict post-order and guards protected roots and bounds", async () => {
  const protectedPaths = [
    "/",
    "/spaces",
    "/local",
    "/local/apps",
    "/sys",
    "/app",
    "/dev",
    "/open",
    `/spaces/${SPACE_A}`,
    `/spaces/${SPACE_A.toUpperCase()}`,
    `/spaces/${SPACE_A}/data`,
    `/spaces/${SPACE_A}/data/`,
    `/spaces/${SPACE_A}/.meta`,
    "",
    "relative/path",
    `/spaces/${SPACE_A}/data/../escape`,
  ];
  for (const p of protectedPaths) {
    assert.equal(isProtectedRemovePath(p), true, `expected protected: ${p}`);
  }
  assert.equal(isProtectedRemovePath(`/spaces/${SPACE_A}/data/notes`), false);
  assert.equal(isProtectedRemovePath(`/spaces/${SPACE_A}/data/notes/a.md`), false);

  // Strict non-empty directory enforcement + post-order trace
  const treeDirs = new Set([
    `/spaces/${SPACE_A}/data`,
    `/spaces/${SPACE_A}/data/proj`,
    `/spaces/${SPACE_A}/data/proj/sub`,
    `/spaces/${SPACE_A}/data/proj/empty`,
  ]);
  const treeFiles = new Map([
    [`/spaces/${SPACE_A}/data/proj/readme.md`, "File"],
    [`/spaces/${SPACE_A}/data/proj/events`, "AppendLog"],
    [`/spaces/${SPACE_A}/data/proj/sub/deep.txt`, "File"],
  ]);
  const removedOrder = [];

  const strictFs = {
    async stat(path) {
      if (treeDirs.has(path)) return { kind: "Directory" };
      const k = treeFiles.get(path);
      if (k) return { kind: k };
      throw new Error(`NotFound: ${path}`);
    },
    async readdir(path) {
      const prefix = `${path}/`;
      const out = [];
      for (const d of treeDirs) {
        if (!d.startsWith(prefix)) continue;
        const rest = d.slice(prefix.length);
        if (!rest || rest.includes("/")) continue;
        out.push({ name: rest, kind: "Directory", size: 0, readonly: false });
      }
      for (const [f, kind] of treeFiles.entries()) {
        if (!f.startsWith(prefix)) continue;
        const rest = f.slice(prefix.length);
        if (!rest || rest.includes("/")) continue;
        out.push({ name: rest, kind, size: 12, readonly: false });
      }
      return out;
    },
    async remove(path) {
      if (treeDirs.has(path)) {
        const children = await this.readdir(path);
        assert.equal(
          children.length,
          0,
          `directory ${path} must be empty before remove (children: ${children.map((c) => c.name).join(",")})`,
        );
        treeDirs.delete(path);
      } else {
        assert.ok(treeFiles.has(path), `missing file ${path}`);
        treeFiles.delete(path);
      }
      removedOrder.push(path);
    },
  };

  // Protected root refusal never touches FS
  await assert.rejects(
    () => removeRecursive(strictFs, `/spaces/${SPACE_A}/data`),
    (err) => err instanceof RemoveError && err.code === "protected_root",
  );
  await assert.rejects(
    () => removeRecursive(strictFs, `/spaces/${SPACE_A}/.meta`),
    (err) => err instanceof RemoveError && err.code === "protected_root",
  );
  assert.equal(removedOrder.length, 0);

  // Successful recursive removal
  const res = await removeRecursive(strictFs, `/spaces/${SPACE_A}/data/proj`);
  assert.equal(res.removedCount, 6);
  assert.equal(treeDirs.has(`/spaces/${SPACE_A}/data/proj`), false);
  assert.equal(treeFiles.size, 0);
  assert.ok(
    removedOrder.indexOf(`/spaces/${SPACE_A}/data/proj/sub/deep.txt`) <
      removedOrder.indexOf(`/spaces/${SPACE_A}/data/proj/sub`),
    "nested file must be removed before its parent folder",
  );
  assert.equal(
    removedOrder[removedOrder.length - 1],
    `/spaces/${SPACE_A}/data/proj`,
    "root target folder must be removed last",
  );

  // Depth limit check
  const deepFs = {
    async stat() {
      return { kind: "Directory" };
    },
    async readdir() {
      return [{ name: "child", kind: "Directory", size: 0, readonly: false }];
    },
    async remove() {},
  };
  await assert.rejects(
    () => removeRecursive(deepFs, `/spaces/${SPACE_A}/data/deep`, { maxDepth: 3 }),
    (err) => err instanceof RemoveError && err.code === "depth_limit",
  );

  // Entry budget check
  const wideFs = {
    async stat(path) {
      return { kind: path.endsWith("/wide") ? "Directory" : "File" };
    },
    async readdir() {
      return [
        { name: "a.txt", kind: "File", size: 1, readonly: false },
        { name: "b.txt", kind: "File", size: 1, readonly: false },
        { name: "c.txt", kind: "File", size: 1, readonly: false },
      ];
    },
    async remove() {},
  };
  await assert.rejects(
    () => removeRecursive(wideFs, `/spaces/${SPACE_A}/data/wide`, { maxEntries: 3 }),
    (err) => err instanceof RemoveError && err.code === "entry_limit",
  );

  // Abort check
  const ac = new AbortController();
  ac.abort();
  await assert.rejects(
    () => removeRecursive(wideFs, `/spaces/${SPACE_A}/data/wide`, { signal: ac.signal }),
    (err) => err instanceof Error && err.name === "AbortError",
  );
});

test("multi-select reducer supports single, Cmd/Ctrl toggle, Shift range, arrows, and reconciliation", () => {
  const ordered = ["/a", "/b", "/c", "/d", "/e"];

  // Single click + selectSinglePath
  assert.deepEqual(Array.from(selectSinglePath("/a").selected), ["/a"]);
  let st = applySelectionClick(EMPTY_SELECTION, ordered, "/b", {});
  assert.deepEqual(Array.from(st.selected), ["/b"]);
  assert.equal(st.anchor, "/b");
  assert.equal(st.focused, "/b");

  // Shift+Click forward range
  st = applySelectionClick(st, ordered, "/d", { shiftKey: true });
  assert.deepEqual(Array.from(st.selected), ["/b", "/c", "/d"]);
  assert.equal(st.anchor, "/b", "anchor stays fixed during Shift+Click");
  assert.equal(st.focused, "/d");

  // Subsequent Shift+Click backwards from same anchor
  st = applySelectionClick(st, ordered, "/a", { shiftKey: true });
  assert.deepEqual(Array.from(st.selected), ["/a", "/b"]);
  assert.equal(st.anchor, "/b");

  // Cmd/Ctrl toggle add & remove
  st = applySelectionClick(st, ordered, "/e", { metaKey: true });
  assert.deepEqual(Array.from(st.selected).sort(), ["/a", "/b", "/e"]);
  st = applySelectionClick(st, ordered, "/b", { ctrlKey: true });
  assert.deepEqual(Array.from(st.selected).sort(), ["/a", "/e"]);

  // Select all + primary + reconcile after deletion
  st = selectAllPaths(ordered);
  assert.equal(st.selected.size, 5);
  assert.equal(primarySelectedPath(st, ordered), "/a");
  st = reconcileSelection(st, new Set(["/c", "/e"]));
  assert.deepEqual(Array.from(st.selected), ["/c", "/e"]);
  assert.equal(primarySelectedPath(st, ["/c", "/e"]), "/c");

  // Arrow navigation (grid/list delta & Shift+Arrow extension)
  let arrowSt = moveSelectionByArrow(EMPTY_SELECTION, ordered, 1, false);
  assert.deepEqual(Array.from(arrowSt.selected), ["/a"]);
  arrowSt = moveSelectionByArrow(arrowSt, ordered, 2, false);
  assert.deepEqual(Array.from(arrowSt.selected), ["/c"]);
  arrowSt = moveSelectionByArrow(arrowSt, ordered, 2, true);
  assert.deepEqual(Array.from(arrowSt.selected), ["/c", "/d", "/e"]);
  // Clamps at end
  arrowSt = moveSelectionByArrow(arrowSt, ordered, 10, false);
  assert.deepEqual(Array.from(arrowSt.selected), ["/e"]);
});

test("sorting comparator groups directories first and sorts by name, size, and kind + prefs normalize", () => {
  const entries = [
    { name: "item10.txt", kind: "File", size: 50, readonly: false },
    { name: "item2.txt", kind: "File", size: 300, readonly: false },
    { name: "photo.png", kind: "File", size: 1200, readonly: false },
    { name: "README", kind: "File", size: 10, readonly: false },
    { name: "events", kind: "AppendLog", size: 500, readonly: false },
    { name: "beta", kind: "Directory", size: 0, readonly: false },
    { name: "alpha", kind: "Directory", size: 0, readonly: false },
  ];

  // Natural name ascending
  assert.deepEqual(
    sortDirEntries(entries, { key: "name", dir: "asc" }).map((e) => e.name),
    ["alpha", "beta", "events", "item2.txt", "item10.txt", "photo.png", "README"],
  );
  // Name descending reverses folders & files within their groups
  assert.deepEqual(
    sortDirEntries(entries, { key: "name", dir: "desc" }).map((e) => e.name),
    ["beta", "alpha", "README", "photo.png", "item10.txt", "item2.txt", "events"],
  );
  // Size ascending (directories stay first)
  assert.deepEqual(
    sortDirEntries(entries, { key: "size", dir: "asc" }).map((e) => e.name),
    ["alpha", "beta", "README", "item10.txt", "item2.txt", "events", "photo.png"],
  );
  // Size descending
  assert.deepEqual(
    sortDirEntries(entries, { key: "size", dir: "desc" }).map((e) => e.name),
    ["alpha", "beta", "photo.png", "events", "item2.txt", "item10.txt", "README"],
  );
  // Kind ascending (folders -> typed files by extension -> generic extensionless files -> AppendLog)
  assert.deepEqual(
    sortDirEntries(entries, { key: "kind", dir: "asc" }).map((e) => e.name),
    ["alpha", "beta", "photo.png", "item2.txt", "item10.txt", "README", "events"],
  );
  // Kind descending (folders stay first; files reverse by kind while tie-breaking by name)
  assert.deepEqual(
    sortDirEntries(entries, { key: "kind", dir: "desc" }).map((e) => e.name),
    ["alpha", "beta", "events", "README", "item2.txt", "item10.txt", "photo.png"],
  );
  assert.equal(extractFileExtension("archive.tar.gz"), "gz");
  assert.equal(extractFileExtension(".hidden"), "");
  assert.equal(extractFileExtension("README"), "");

  // Local prefs v1 normalization
  assert.deepEqual(defaultFilesPrefs(), {
    schema_version: 1,
    desktopViewMode: "grid",
    sortKey: "name",
    sortDir: "asc",
  });
  assert.deepEqual(
    normalizeFilesPrefs({
      schema_version: 1,
      desktopViewMode: "list",
      sortKey: "size",
      sortDir: "desc",
    }),
    {
      schema_version: 1,
      desktopViewMode: "list",
      sortKey: "size",
      sortDir: "desc",
    },
  );
  assert.deepEqual(
    normalizeFilesPrefs({ schema_version: 2, desktopViewMode: "list", sortKey: "size", sortDir: "desc" }),
    defaultFilesPrefs(),
  );
  assert.deepEqual(
    normalizeFilesPrefs({ schema_version: 1, desktopViewMode: "weird", sortKey: "bad", sortDir: "up" }),
    defaultFilesPrefs(),
  );
});

test("searchDirectoryRecursive traverses nested folders via BFS, enforces budget/depth, and honors AbortSignal", async () => {
  const fs = createMultiTipMemoryFs();
  const root = `/spaces/${SPACE_A}/data`;
  await fs.mkdir(`${root}/projects`);
  await fs.mkdir(`${root}/projects/2026`);
  await fs.mkdir(`${root}/media`);
  await fs.writeText(`${root}/notes.md`, "top");
  await fs.writeText(`${root}/projects/report-2026.md`, "mid");
  await fs.writeText(`${root}/projects/2026/quarterly-notes.md`, "deep");
  await fs.writeText(`${root}/media/cover.png`, "img");

  const found = await searchDirectoryRecursive({
    fs,
    rootDir: root,
    query: "notes",
  });
  assert.equal(found.truncated, false);
  assert.deepEqual(
    found.results.map((r) => ({ rel: r.relativePath, dir: r.relativeDir })),
    [
      { rel: "notes.md", dir: "" },
      { rel: "projects/2026/quarterly-notes.md", dir: "projects/2026" },
    ],
  );

  // Entry budget truncation
  const limited = await searchDirectoryRecursive({
    fs,
    rootDir: root,
    query: "md",
    maxEntries: 2,
  });
  assert.equal(limited.truncated, true);
  assert.equal(limited.scanned, 2);

  // Depth limit (depth 0 scans only root direct children)
  const shallow = await searchDirectoryRecursive({
    fs,
    rootDir: root,
    query: "notes",
    maxDepth: 0,
  });
  assert.deepEqual(
    shallow.results.map((r) => r.relativePath),
    ["notes.md"],
  );

  // AbortSignal cancellation
  const ac = new AbortController();
  const abortingFs = {
    async readdir(path) {
      if (path.endsWith("/projects")) {
        ac.abort();
      }
      return fs.readdir(path);
    },
  };
  await assert.rejects(
    () =>
      searchDirectoryRecursive({
        fs: abortingFs,
        rootDir: root,
        query: "notes",
        signal: ac.signal,
      }),
    (err) => err instanceof Error && err.name === "AbortError",
  );
});

test("internal drag-and-drop guards self/descendant drops, prunes nested paths, and serializes safely", () => {
  const root = `/spaces/${SPACE_A}/data`;
  assert.equal(isSameOrDescendantPath(`${root}/a`, `${root}/a`), true);
  assert.equal(isSameOrDescendantPath(`${root}/a`, `${root}/a/b/c`), true);
  assert.equal(isSameOrDescendantPath(`${root}/a`, `${root}/ab`), false);

  // Reject dropping a folder onto itself or its own descendant (including uppercase hex / trailing slash)
  assert.equal(
    canDropInternalPathsOntoDir([`${root}/proj`], `${root}/proj`),
    false,
  );
  assert.deepEqual(
    validateInternalDrop([`/spaces/${SPACE_A.toUpperCase()}/data/proj/`], `${root}/proj/sub/leaf`),
    { valid: false, movablePaths: [], blockedReason: "into_self" },
  );

  // Reject dropping onto current parent (no-op)
  assert.deepEqual(
    validateInternalDrop([`${root}/file.txt`], root),
    { valid: false, movablePaths: [], blockedReason: "same_parent" },
  );

  // Reject protected volume root drag
  assert.deepEqual(
    validateInternalDrop([root], `${root}/dest`),
    { valid: false, movablePaths: [], blockedReason: "protected_root" },
  );

  // Valid move into sibling folder and parent breadcrumb, pruning nested descendant
  assert.deepEqual(
    validateInternalDrop(
      [`${root}/folder`, `${root}/folder/nested.txt`, `${root}/other.md`],
      `${root}/archive`,
    ),
    {
      valid: true,
      movablePaths: [`${root}/folder`, `${root}/other.md`],
    },
  );
  assert.deepEqual(
    validateInternalDrop([`${root}/projects/sub/report.md`], `${root}/projects`),
    {
      valid: true,
      movablePaths: [`${root}/projects/sub/report.md`],
    },
  );

  // Prune nested + drag payload round-trip drops protected/invalid entries
  assert.deepEqual(
    pruneNestedPaths([`${root}/a/b/c`, `${root}/a`, `${root}/d`, `${root}/a/b`]),
    [`${root}/a`, `${root}/d`],
  );
  const encoded = serializeInternalDragPaths([`${root}/x`, `${root}/x/y`, `${root}/z`]);
  assert.deepEqual(parseInternalDragPaths(encoded), [`${root}/x`, `${root}/z`]);
  assert.deepEqual(
    parseInternalDragPaths(JSON.stringify([`/spaces/${SPACE_A}/data`, `${root}/ok.txt`, "../bad"])),
    [`${root}/ok.txt`],
  );
});

test("files locales en.ts and zh.ts export identical top-level keys", () => {
  assert.deepEqual(Object.keys(filesZh).sort(), Object.keys(filesEn).sort());
});

test("bare Backspace does not trigger permanent delete, and same-folder copy allocates a unique duplicate name", async () => {
  assert.equal(isDeleteSelectionShortcut({ key: "Backspace" }), false);
  assert.equal(isDeleteSelectionShortcut({ key: "Backspace", metaKey: true }), true);
  assert.equal(isDeleteSelectionShortcut({ key: "Delete" }), true);
  assert.equal(isDeleteSelectionShortcut({ key: "Delete", ctrlKey: true }), false);

  const existing = new Set(["budget.md", "budget (copy).md", "Notes", ".env"]);
  assert.equal(allocateDuplicateCopyName("budget.md", existing), "budget (copy 2).md");
  assert.equal(allocateDuplicateCopyName("Notes", existing), "Notes (copy)");
  assert.equal(allocateDuplicateCopyName(".env", existing), ".env (copy)");
  assert.equal(allocateDuplicateCopyName("new.txt", new Set(["new.txt"])), "new (copy).txt");
});

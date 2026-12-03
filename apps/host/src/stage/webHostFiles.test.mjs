import assert from "node:assert/strict";
import { test } from "node:test";
import { WebPickedFileStore } from "./webHostFiles.ts";

function createFakeFsaDir(name) {
  const dirs = new Map();
  const files = new Map();

  function makeFileHandle(fileName, store) {
    return {
      kind: "file",
      name: fileName,
      async getFile() {
        return new File([store.bytes], fileName);
      },
      async createWritable() {
        const chunks = [];
        let aborted = false;
        return {
          async write(arg) {
            if (aborted) throw new Error("aborted");
            const data = arg instanceof Uint8Array ? arg : arg.data;
            chunks.push(new Uint8Array(data));
          },
          async close() {
            if (aborted) return;
            const total = chunks.reduce((s, c) => s + c.byteLength, 0);
            const out = new Uint8Array(total);
            let pos = 0;
            for (const c of chunks) {
              out.set(c, pos);
              pos += c.byteLength;
            }
            store.bytes = out;
          },
          async abort() {
            aborted = true;
            chunks.length = 0;
          },
        };
      },
    };
  }

  return {
    kind: "directory",
    name,
    _files: files,
    _dirs: dirs,
    async *values() {
      for (const d of dirs.values()) yield d;
      for (const f of files.values()) yield f.handle;
    },
    async getDirectoryHandle(child, opts) {
      let existing = dirs.get(child);
      if (!existing) {
        if (!opts?.create) throw new Error("NotFound");
        existing = createFakeFsaDir(child);
        dirs.set(child, existing);
      }
      return existing;
    },
    async getFileHandle(child, opts) {
      let existing = files.get(child);
      if (!existing) {
        if (!opts?.create) throw new Error("NotFound");
        const store = { bytes: new Uint8Array(0) };
        existing = { store, handle: makeFileHandle(child, store) };
        files.set(child, existing);
      }
      return existing.handle;
    },
  };
}

test("WebPickedFileStore enforces PID ownership, lazy File.slice range reads, FSA streaming writes, traversal guards, and immediate revocation", async () => {
  const store = new WebPickedFileStore();
  const payload = new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
  const roFile = new File([payload], "sample.bin");

  const [fileHandle] = store.grantTargets(10, [{ kind: "roFile", file: roFile, name: "sample.bin" }]);
  assert.ok(fileHandle.path.startsWith("/open/web_h"));
  assert.equal(fileHandle.writable, false);
  assert.equal(fileHandle.size, 10);

  // Lazy range read in chunks
  const rh = await store.open(10, fileHandle.path, false);
  assert.equal(store.isWebReadHandle(rh), true);
  const c1 = await store.readRange(10, rh, 0, 4);
  assert.deepEqual(Array.from(c1.data), [0, 1, 2, 3]);
  assert.equal(c1.totalSize, 10);
  assert.equal(c1.eof, false);
  const c2 = await store.readRange(10, rh, 4, 10);
  assert.deepEqual(Array.from(c2.data), [4, 5, 6, 7, 8, 9]);
  assert.equal(c2.eof, true);

  // Cross-PID access is denied
  await assert.rejects(
    store.stat(99, fileHandle.path),
    (err) => err.code === "PermissionDenied",
  );
  await assert.rejects(
    store.readRange(99, rh, 0, 4),
    (err) => err.code === "NotFound",
  );

  // Single-file subpath traversal & write escalation are denied
  await assert.rejects(
    store.stat(10, `${fileHandle.path}/sibling.txt`),
    (err) => err.code === "NotADirectory",
  );
  await assert.rejects(
    store.stat(10, `${fileHandle.path}/../escape`),
    (err) => err.code === "InvalidInput",
  );
  await assert.rejects(
    store.beginWrite(10, fileHandle.path, 4),
    (err) => err.code === "ReadOnly",
  );

  // Immediate revocation kills open read handles
  assert.equal(store.revokeHandle(10, fileHandle.handleId), true);
  await assert.rejects(
    store.readRange(10, rh, 0, 4),
    (err) => err.code === "NotFound" || err.code === "PermissionDenied",
  );

  // Writable FSA directory supports mkdir + streaming nested writes + mid-stream revocation
  const fakeDir = createFakeFsaDir("exports");
  const [dirHandle] = store.grantTargets(20, [
    { kind: "fsaDir", handle: fakeDir, name: "exports", writable: true },
  ]);
  assert.equal(dirHandle.kind, "directory");
  assert.equal(dirHandle.writable, true);

  const sess = await store.beginWrite(20, `${dirHandle.path}/sub/out.bin`, 6);
  assert.equal(store.isWebWriteSession(sess.sessionId), true);
  await store.writeChunk(20, sess.sessionId, 0, new Uint8Array([10, 20, 30]));
  await store.writeChunk(20, sess.sessionId, 3, new Uint8Array([40, 50, 60]));
  await store.commitWrite(20, sess.sessionId);

  const subDir = fakeDir._dirs.get("sub");
  assert.ok(subDir);
  assert.deepEqual(Array.from(subDir._files.get("out.bin").store.bytes), [10, 20, 30, 40, 50, 60]);

  // Mid-stream revocation aborts active writes
  const sess2 = await store.beginWrite(20, `${dirHandle.path}/aborted.bin`, 4);
  await store.writeChunk(20, sess2.sessionId, 0, new Uint8Array([1, 2]));
  store.revokeAllForPid(20);
  await assert.rejects(
    store.writeChunk(20, sess2.sessionId, 2, new Uint8Array([3, 4])),
    (err) => err.code === "NotFound" || err.code === "PermissionDenied",
  );
});

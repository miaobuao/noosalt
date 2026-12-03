import assert from "node:assert/strict";
import { test } from "node:test";
import { collectVfsDirectoryEntries, runUploadBatch } from "../src/upload/uploadRunner.ts";

function createMemoryStreamingVfs({ maxChunkBytes = 4, chunkBytesHint = 3, failAtWrite = null } = {}) {
  const dirs = new Set(["/space"]);
  const files = new Map();
  const sessions = new Map();
  const abortedSessions = [];
  const chunkLog = [];
  let seq = 1;

  return {
    dirs,
    files,
    sessions,
    abortedSessions,
    chunkLog,
    async mkdir(path) {
      if (dirs.has(path)) {
        const err = new Error("AlreadyExists");
        err.name = "SpaceKernelError";
        err.code = "AlreadyExists";
        throw err;
      }
      dirs.add(path);
    },
    async stat(path) {
      if (dirs.has(path)) return { kind: "Directory" };
      if (files.has(path)) return { kind: "File" };
      throw new Error(`NotFound: ${path}`);
    },
    async readdir(path) {
      const prefix = path.endsWith("/") ? path : `${path}/`;
      const out = [];
      for (const [k, v] of files.entries()) {
        if (!k.startsWith(prefix)) continue;
        const rest = k.slice(prefix.length);
        if (!rest || rest.includes("/")) continue;
        out.push({ name: rest, kind: "File", size: v.byteLength, readonly: false });
      }
      return out;
    },
    async beginWrite(path, opts) {
      const sessionId = `vfsw-${seq++}`;
      sessions.set(sessionId, {
        path,
        expectedTotalSize: opts?.totalSize ?? null,
        chunks: [],
        received: 0,
      });
      return { sessionId, maxChunkBytes, chunkBytesHint };
    },
    async writeChunk(sessionId, offset, data, opts) {
      if (opts?.signal?.aborted) {
        const err = new Error("operation cancelled");
        err.name = "SpaceKernelError";
        err.code = "Cancelled";
        throw err;
      }
      const sess = sessions.get(sessionId);
      assert.ok(sess, `unknown session ${sessionId}`);
      assert.equal(offset, sess.received);
      assert.ok(data.byteLength >= 1 && data.byteLength <= maxChunkBytes);
      if (failAtWrite && failAtWrite(sess, offset, data)) {
        throw new Error("simulated chunk failure");
      }
      const copy = new Uint8Array(data);
      sess.chunks.push(copy);
      sess.received += copy.byteLength;
      chunkLog.push({ path: sess.path, offset, length: copy.byteLength });
      return { sessionId, receivedBytes: sess.received };
    },
    async commitWrite(sessionId) {
      const sess = sessions.get(sessionId);
      assert.ok(sess, `unknown session ${sessionId}`);
      sessions.delete(sessionId);
      if (sess.expectedTotalSize !== null) {
        assert.equal(sess.received, sess.expectedTotalSize);
      }
      const out = new Uint8Array(sess.received);
      let pos = 0;
      for (const c of sess.chunks) {
        out.set(c, pos);
        pos += c.byteLength;
      }
      files.set(sess.path, out);
      return `ver-${seq}`;
    },
    async abortWrite(sessionId) {
      sessions.delete(sessionId);
      abortedSessions.push(sessionId);
    },
  };
}

test("runUploadBatch streams File chunks via File.slice, supports 0-byte files, and handles errors/cancel via abortWrite", async () => {
  const vfs = createMemoryStreamingVfs({ maxChunkBytes: 5, chunkBytesHint: 4 });
  const bigBytes = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
  const bigFile = new File([bigBytes], "big.bin");
  const zeroFile = new File([], "empty.txt");
  const memBytes = new Uint8Array([11, 22, 33, 44, 55]);
  const zeroMem = new Uint8Array(0);

  const progressUpdates = [];
  const ac = new AbortController();
  const phase = await runUploadBatch({
    targetDir: "/space",
    directories: ["sub"],
    files: [
      { kind: "file", relativePath: "sub/big.bin", file: bigFile },
      { kind: "file", relativePath: "empty.txt", file: zeroFile },
      { kind: "bytes", relativePath: "mem.bin", bytes: memBytes },
      { kind: "bytes", relativePath: "zero.bin", bytes: zeroMem },
    ],
    signal: ac.signal,
    messages: {
      dirConflictWithFile: "dir conflict",
      fileConflictWithDir: "file conflict",
    },
    resolveConflict: async () => "replace",
    onProgress: (patch) => progressUpdates.push(patch),
    vfs,
  });

  assert.equal(phase, "done");
  assert.ok(vfs.dirs.has("/space/sub"));
  assert.deepEqual(Array.from(vfs.files.get("/space/sub/big.bin")), Array.from(bigBytes));
  assert.deepEqual(Array.from(vfs.files.get("/space/empty.txt")), []);
  assert.deepEqual(Array.from(vfs.files.get("/space/mem.bin")), Array.from(memBytes));
  assert.deepEqual(Array.from(vfs.files.get("/space/zero.bin")), []);
  assert.equal(memBytes.byteLength, 5, "source Uint8Array must remain intact");
  assert.deepEqual(
    vfs.chunkLog.filter((c) => c.path === "/space/sub/big.bin"),
    [
      { path: "/space/sub/big.bin", offset: 0, length: 4 },
      { path: "/space/sub/big.bin", offset: 4, length: 4 },
      { path: "/space/sub/big.bin", offset: 8, length: 2 },
    ],
  );
  assert.equal(
    vfs.chunkLog.some((c) => c.path === "/space/empty.txt"),
    false,
    "0-byte File must not send writeChunk",
  );
  assert.equal(
    vfs.chunkLog.some((c) => c.path === "/space/zero.bin"),
    false,
    "0-byte bytes must not send writeChunk",
  );
  assert.equal(vfs.sessions.size, 0);

  // Error mid-chunk aborts failed session and continues batch
  const errVfs = createMemoryStreamingVfs({
    maxChunkBytes: 4,
    chunkBytesHint: 3,
    failAtWrite: (sess, offset) => sess.path === "/space/fail.bin" && offset === 3,
  });
  let latestPatch = null;
  const errPhase = await runUploadBatch({
    targetDir: "/space",
    directories: [],
    files: [
      { kind: "file", relativePath: "fail.bin", file: new File([new Uint8Array(7)], "fail.bin") },
      { kind: "bytes", relativePath: "ok.bin", bytes: new Uint8Array([9, 8]) },
    ],
    signal: new AbortController().signal,
    messages: { dirConflictWithFile: "d", fileConflictWithDir: "f" },
    resolveConflict: async () => "replace",
    onProgress: (patch) => {
      latestPatch = { ...latestPatch, ...patch };
    },
    vfs: errVfs,
  });
  assert.equal(errPhase, "done");
  assert.equal(errVfs.abortedSessions.length, 1);
  assert.equal(errVfs.files.has("/space/fail.bin"), false);
  assert.deepEqual(Array.from(errVfs.files.get("/space/ok.bin")), [9, 8]);
  assert.equal(latestPatch.failedFiles, 1);
  assert.equal(latestPatch.completedFiles, 1);

  // Cancellation aborts active write session
  const cancelAc = new AbortController();
  const cancelVfs = createMemoryStreamingVfs({ maxChunkBytes: 2, chunkBytesHint: 2 });
  const origWriteChunk = cancelVfs.writeChunk.bind(cancelVfs);
  cancelVfs.writeChunk = async (sessionId, offset, data, opts) => {
    const res = await origWriteChunk(sessionId, offset, data, opts);
    cancelAc.abort();
    return res;
  };
  const cancelPhase = await runUploadBatch({
    targetDir: "/space",
    directories: [],
    files: [{ kind: "file", relativePath: "cancel.bin", file: new File([new Uint8Array([1, 2, 3, 4])], "cancel.bin") }],
    signal: cancelAc.signal,
    messages: { dirConflictWithFile: "d", fileConflictWithDir: "f" },
    resolveConflict: async () => "replace",
    onProgress: () => {},
    vfs: cancelVfs,
  });
  assert.equal(cancelPhase, "cancelled");
  assert.equal(cancelVfs.abortedSessions.length, 1);
  assert.equal(cancelVfs.sessions.size, 0);
  assert.equal(cancelVfs.files.has("/space/cancel.bin"), false);
});

test("runUploadBatch streams VFS sources via open/readRange/close without full-file reads and walks directories recursively", async () => {
  const baseVfs = createMemoryStreamingVfs({ maxChunkBytes: 4, chunkBytesHint: 3 });
  const openHandles = new Map();
  const closedHandles = [];
  let nextHandle = 1;
  baseVfs.dirs.add("/open/h1");
  baseVfs.dirs.add("/open/h1/nested");
  baseVfs.files.set("/open/h1/alpha.bin", new Uint8Array([1, 2, 3, 4, 5, 6, 7]));
  baseVfs.files.set("/open/h1/nested/beta.txt", new Uint8Array([65, 66, 67]));
  baseVfs.files.set("/open/h1/empty.bin", new Uint8Array(0));

  const origReaddir = baseVfs.readdir.bind(baseVfs);
  const vfs = {
    ...baseVfs,
    async readdir(path) {
      const filesHere = await origReaddir(path);
      const prefix = path.endsWith("/") ? path : `${path}/`;
      const out = [...filesHere];
      for (const d of baseVfs.dirs) {
        if (!d.startsWith(prefix)) continue;
        const rest = d.slice(prefix.length);
        if (!rest || rest.includes("/")) continue;
        out.push({ name: rest, kind: "Directory", size: 0, readonly: true });
      }
      return out;
    },
    async open(path) {
      const bytes = baseVfs.files.get(path);
      assert.ok(bytes !== undefined, `missing source file ${path}`);
      const h = nextHandle++;
      openHandles.set(h, bytes);
      return h;
    },
    async readRange(handleId, offset, len) {
      const bytes = openHandles.get(handleId);
      assert.ok(bytes !== undefined, `unknown handle ${handleId}`);
      const end = Math.min(bytes.byteLength, offset + len);
      return {
        data: bytes.slice(offset, end),
        totalSize: bytes.byteLength,
        eof: end >= bytes.byteLength,
      };
    },
    async close(handleId) {
      openHandles.delete(handleId);
      closedHandles.push(handleId);
    },
  };

  const walked = await collectVfsDirectoryEntries(
    vfs,
    "/open/h1",
    "export-root",
    new AbortController().signal,
  );
  assert.deepEqual(walked.directories, ["export-root", "export-root/nested"]);
  assert.equal(walked.files.length, 3);

  const phase = await runUploadBatch({
    targetDir: "/space",
    directories: walked.directories,
    files: walked.files,
    signal: new AbortController().signal,
    messages: { dirConflictWithFile: "d", fileConflictWithDir: "f" },
    resolveConflict: async () => "replace",
    onProgress: () => {},
    vfs,
  });

  assert.equal(phase, "done");
  assert.deepEqual(
    Array.from(baseVfs.files.get("/space/export-root/alpha.bin")),
    [1, 2, 3, 4, 5, 6, 7],
  );
  assert.deepEqual(
    Array.from(baseVfs.files.get("/space/export-root/nested/beta.txt")),
    [65, 66, 67],
  );
  assert.deepEqual(Array.from(baseVfs.files.get("/space/export-root/empty.bin")), []);
  assert.equal(openHandles.size, 0, "all VFS read handles must be closed");
  assert.equal(closedHandles.length, 3);
});

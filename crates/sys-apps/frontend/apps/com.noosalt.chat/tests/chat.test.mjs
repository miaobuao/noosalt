import assert from "node:assert/strict";
import { test } from "node:test";
import { collectTransferables } from "../../../packages/sdk/src/transferables.ts";
import {
  DEFAULT_MESSAGE_PAGE_LIMIT,
  MAX_MESSAGE_PAGE_LIMIT,
  clampMessageLimit,
  findExistingUnblockedDm,
  findLatestPeerMessage,
  formatByteSize,
  generateClientMessageId,
  groupConversations,
  mergeConversationMessage,
  pruneExpiredTyping,
  resolveConversationDisplayTitle,
  resolveEffectiveDeliveryStatus,
  shortHex,
  slugifyChannelName,
  sortMessagesChronologically,
} from "../src/chatModel.ts";
import {
  appendConversationMessage,
  createPrivateConversation,
  createSpaceChannel,
  listAllConversations,
  listConversationMessages,
  readConversationReceipts,
  writeConversationReadReceipt,
} from "../src/chatStore.ts";
import { streamSaveAttachment, streamUploadAttachment } from "../src/chatTransfer.ts";
import {
  DRAFTS_DIR,
  commitOutgoingSendIntent,
  deleteComposerDraft,
  deleteFailedDraft,
  hasDraftContent,
  loadAllPersistedDrafts,
  saveComposerDraft,
  saveFailedDraft,
} from "../src/draftStore.ts";

test("groupConversations pins #general first and separates DMs and private groups", () => {
  const items = [
    {
      conversationId: "priv:bbb",
      kind: "PrivateGroup",
      domainHex: "bbb",
      parentSpaceHex: "space1",
      rootPath: "/domains/bbb",
      title: "Core Group",
      participantUserHexes: ["aa", "bb", "cc"],
      createdAtMs: 200,
      parentAccessBlocked: false,
      removedParticipantHexes: [],
    },
    {
      conversationId: "channel:random",
      kind: "SpaceChannel",
      domainHex: "dom1",
      parentSpaceHex: "space1",
      rootPath: "/space/chat/channels/random",
      title: "#random",
      participantUserHexes: ["aa", "bb"],
      createdAtMs: 100,
      parentAccessBlocked: false,
      removedParticipantHexes: [],
    },
    {
      conversationId: "priv:aaa",
      kind: "Dm",
      domainHex: "aaa",
      parentSpaceHex: "space1",
      rootPath: "/domains/aaa",
      title: "Direct Message",
      participantUserHexes: ["aa", "bb"],
      createdAtMs: 300,
      parentAccessBlocked: false,
      removedParticipantHexes: [],
    },
    {
      conversationId: "channel:general",
      kind: "SpaceChannel",
      domainHex: "dom1",
      parentSpaceHex: "space1",
      rootPath: "/space/chat/channels/general",
      title: "#general",
      participantUserHexes: ["aa", "bb"],
      createdAtMs: 50,
      parentAccessBlocked: false,
      removedParticipantHexes: [],
    },
  ];

  const grouped = groupConversations(items);
  assert.deepEqual(
    grouped.channels.map((c) => c.conversationId),
    ["channel:general", "channel:random"],
  );
  assert.deepEqual(
    grouped.dms.map((c) => c.conversationId),
    ["priv:aaa"],
  );
  assert.deepEqual(
    grouped.groups.map((c) => c.conversationId),
    ["priv:bbb"],
  );
  assert.equal(slugifyChannelName("  #Design Ops!! "), "design-ops");
});

test("findExistingUnblockedDm skips parentAccessBlocked conversations", () => {
  const selfHex = "11".repeat(32);
  const bobHex = "22".repeat(32);
  const blockedDm = {
    conversationId: "priv:old",
    kind: "Dm",
    domainHex: "old",
    parentSpaceHex: "sp",
    rootPath: "/domains/old",
    title: "Direct Message",
    participantUserHexes: [selfHex, bobHex],
    createdAtMs: 10,
    parentAccessBlocked: true,
    removedParticipantHexes: [bobHex],
  };
  assert.equal(findExistingUnblockedDm([blockedDm], bobHex, selfHex), null);

  const activeDm = { ...blockedDm, conversationId: "priv:new", parentAccessBlocked: false };
  assert.equal(
    findExistingUnblockedDm([blockedDm, activeDm], bobHex.toUpperCase(), selfHex)?.conversationId,
    "priv:new",
  );
});

test("resolveConversationDisplayTitle uses short peer hex for default DM titles", () => {
  const self = "aa".repeat(32);
  const peer = "1234567890abcdef".repeat(4);
  const conv = {
    conversationId: "priv:111",
    kind: "Dm",
    domainHex: "111",
    parentSpaceHex: "sp",
    rootPath: "/domains/111",
    title: "Direct Message",
    participantUserHexes: [self, peer],
    createdAtMs: 1,
    parentAccessBlocked: false,
    removedParticipantHexes: [],
  };
  assert.equal(
    resolveConversationDisplayTitle(conv, self, "Direct Message", "Private Group"),
    shortHex(peer),
  );
});

test("generateClientMessageId, pruneExpiredTyping, and formatByteSize behave deterministically", () => {
  const id1 = generateClientMessageId();
  const id2 = generateClientMessageId();
  assert.notEqual(id1, id2);
  assert.ok(/^[a-zA-Z0-9_-]{1,64}$/.test(id1));

  const pruned = pruneExpiredTyping({ alice: 1000, bob: 4500 }, 5500, 4000);
  assert.deepEqual(pruned, { bob: 4500 });

  assert.equal(formatByteSize(512), "512 B");
  assert.equal(formatByteSize(1536), "1.5 KB");
});

test("pagination clamping, chronological sorting, GB formatting, and receipt watermarks work correctly", () => {
  assert.equal(clampMessageLimit(undefined), DEFAULT_MESSAGE_PAGE_LIMIT);
  assert.equal(clampMessageLimit(0), 1);
  assert.equal(clampMessageLimit(120.9), 120);
  assert.equal(clampMessageLimit(500), MAX_MESSAGE_PAGE_LIMIT);
  assert.equal(formatByteSize(2 * 1024 * 1024 * 1024), "2.00 GB");

  const self = "aa".repeat(32);
  const peer = "bb".repeat(32);
  const ownOld = {
    messageId: "m1",
    recordHex: "00".repeat(32),
    authorUserHex: self,
    body: "hi",
    sentAtMs: 1000,
    attachments: [],
    deliveryStatus: "CustodianStored",
  };
  const peerMsg1 = { ...ownOld, messageId: "m2", authorUserHex: peer, sentAtMs: 2000 };
  const ownNew = { ...ownOld, messageId: "m3", sentAtMs: 3000, deliveryStatus: "Pending" };
  const peerMsg2 = { ...ownOld, messageId: "m4", authorUserHex: peer, sentAtMs: 4000 };

  const sorted = sortMessagesChronologically([peerMsg2, ownOld, peerMsg1, ownNew, peerMsg2]);
  assert.deepEqual(
    sorted.map((m) => m.messageId),
    ["m1", "m2", "m3", "m4"],
  );
  const updatedOwnNew = { ...ownNew, deliveryStatus: "Delivered" };
  const merged = mergeConversationMessage(sorted, updatedOwnNew);
  assert.equal(merged.length, 4);
  assert.equal(merged[2]?.deliveryStatus, "Delivered");

  assert.equal(findLatestPeerMessage([ownOld, peerMsg1, ownNew, peerMsg2], self)?.messageId, "m4");
  assert.equal(findLatestPeerMessage([ownOld, ownNew], self), null);

  const receipts = {
    delivered: [{ userHex: peer, upToMessageId: "m2", upToSentAtMs: 2000 }],
    read: [{ userHex: peer, upToMessageId: "m1", upToSentAtMs: 1000 }],
  };
  assert.equal(resolveEffectiveDeliveryStatus(ownOld, receipts, self), "Read");
  assert.equal(resolveEffectiveDeliveryStatus(ownNew, receipts, self), "Pending");
  assert.equal(
    resolveEffectiveDeliveryStatus(
      { ...ownNew, deliveryStatus: "CustodianStored" },
      { delivered: [{ userHex: peer, upToMessageId: "m3", upToSentAtMs: 3000 }], read: [] },
      self,
    ),
    "Delivered",
  );
});

function createMemoryChatVfs(authorUserHex = "aa".repeat(32)) {
  const dirs = new Set(["/var", "/space"]);
  const files = new Map();
  const logs = new Map();
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  let seq = 0;

  return {
    dirs,
    files,
    logs,
    async mkdir(path) {
      dirs.add(path);
    },
    async readdir(path) {
      if (!dirs.has(path)) {
        throw new Error(`NotFound: ${path}`);
      }
      const prefix = path.endsWith("/") ? path : `${path}/`;
      const out = [];
      const seen = new Set();
      for (const dir of dirs) {
        if (!dir.startsWith(prefix)) continue;
        const rest = dir.slice(prefix.length);
        if (!rest || rest.includes("/") || seen.has(rest)) continue;
        seen.add(rest);
        out.push({ name: rest, kind: "Directory" });
      }
      for (const key of files.keys()) {
        if (!key.startsWith(prefix)) continue;
        const rest = key.slice(prefix.length);
        if (!rest || rest.includes("/") || seen.has(rest)) continue;
        seen.add(rest);
        out.push({ name: rest, kind: "File" });
      }
      for (const key of logs.keys()) {
        if (!key.startsWith(prefix)) continue;
        const rest = key.slice(prefix.length);
        if (!rest || rest.includes("/") || seen.has(rest)) continue;
        seen.add(rest);
        out.push({ name: rest, kind: "AppendLog" });
      }
      return out;
    },
    async readText(path) {
      const data = files.get(path);
      if (!data) throw new Error(`NotFound: ${path}`);
      return decoder.decode(data);
    },
    async readBytes(path) {
      const data = files.get(path);
      if (!data) throw new Error(`NotFound: ${path}`);
      return new Uint8Array(data);
    },
    async writeText(path, text) {
      files.set(path, encoder.encode(text));
    },
    async writeBytes(path, bytes) {
      files.set(path, new Uint8Array(bytes));
    },
    async remove(path) {
      if (!files.delete(path)) {
        throw new Error(`NotFound: ${path}`);
      }
    },
    async createLog(path) {
      if (!logs.has(path)) logs.set(path, []);
    },
    async appendLog(path, content) {
      const list = logs.get(path);
      if (!list) throw new Error(`NotFound: ${path}`);
      const id = String(++seq).padStart(64, "a");
      const body = typeof content === "string" ? encoder.encode(content) : new Uint8Array(content);
      const ev = {
        subkeyOwnerHex: authorUserHex,
        subkeyNonceHex: String(seq).padStart(32, "0"),
        subkeyIdHex: id,
        authorUserHex,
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
      const limit = opts.limit ?? 50;
      const slice = opts.direction === "Backward" ? list.slice(-limit) : list.slice(0, limit);
      return { events: slice, nextCursor: null };
    },
  };
}

test("pure user-space chatStore manages Space channels, child-domain DMs/groups, AppendLog messages, and receipts", async () => {
  const alice = "aa".repeat(32);
  const bob = "bb".repeat(32);
  const spaceHex = "11".repeat(32);
  const vfs = createMemoryChatVfs(alice);
  const childDomains = new Map();
  let childSeq = 1;

  const domainsConn = {
    serviceId: "com.noosalt.domains@1",
    connectionId: "dom-1",
    onEvent: () => () => {},
    close: async () => {},
    async call(method, params) {
      if (method === "listChildren") {
        return { domains: Array.from(childDomains.values()) };
      }
      if (method === "createChild") {
        const domainHex = String(childSeq++).padStart(64, "d");
        const mountPoint = `/domains/${domainHex}`;
        vfs.dirs.add(mountPoint);
        const snap = {
          domainHex,
          parentDomainHex: spaceHex,
          label: params.label,
          appTag: params.appTag,
          mountPoint,
          members: [
            { userHex: alice, role: "owner" },
            ...(params.memberUserHexes || []).map((u) => ({ userHex: u, role: "editor" })),
          ],
          frozen: false,
          parentAccessBlocked: false,
          removedMembers: [],
          cryptoReady: true,
        };
        childDomains.set(domainHex, snap);
        return snap;
      }
      if (method === "mountChild") {
        const snap = childDomains.get(params.domainHex);
        return { domainHex: params.domainHex, mountPoint: snap.mountPoint, writable: true };
      }
      throw new Error(`unexpected ${method}`);
    },
  };

  const members = [
    { userHex: alice, role: "Owner" },
    { userHex: bob, role: "Editor" },
  ];

  // Auto-creates #general on first list
  const initial = await listAllConversations({
    vfs,
    domainsConn,
    spaceHex,
    canWriteSpace: true,
    members,
  });
  assert.equal(initial.length, 1);
  assert.equal(initial[0].conversationId, "channel:general");

  // Create custom Space channel & append message to AppendLog
  const eng = await createSpaceChannel({
    vfs,
    spaceHex,
    rawTitle: "engineering",
    members,
  });
  assert.equal(eng.conversationId, "channel:engineering");
  const sent = await appendConversationMessage(vfs, eng, {
    clientMessageId: "m_eng_1",
    body: "hello pure user-space chat",
  });
  assert.equal(sent.messageId, "m_eng_1");
  const engMsgs = await listConversationMessages(vfs, eng, 50);
  assert.equal(engMsgs.length, 1);
  assert.equal(engMsgs[0].body, "hello pure user-space chat");

  // Create private child-domain DM & write read receipt
  const dm = await createPrivateConversation({
    vfs,
    domainsConn,
    spaceHex,
    kind: "Dm",
    participantUserHexes: [bob],
  });
  assert.equal(dm.kind, "Dm");
  assert.ok(dm.rootPath.startsWith("/domains/"));
  await appendConversationMessage(vfs, dm, {
    clientMessageId: "m_dm_1",
    body: "secret dm",
  });
  await writeConversationReadReceipt(vfs, dm, bob, "m_dm_1", 12345);
  const receipts = await readConversationReceipts(vfs, dm);
  assert.equal(receipts.read.length, 1);
  assert.equal(receipts.read[0].userHex, bob);
  assert.equal(receipts.read[0].upToMessageId, "m_dm_1");

  const reloaded = await listAllConversations({
    vfs,
    domainsConn,
    spaceHex,
    canWriteSpace: true,
    members,
  });
  assert.equal(reloaded.length, 3);
});

test("draftStore isolates per-conversation drafts across DM and channel and survives reload", async () => {
  const vfs = createMemoryChatVfs();
  const dmId = "priv:deadbeef0000111122223333444455556666777788889999aaaabbbbccccdddd";
  const channelId = "channel:general";

  const initial = await loadAllPersistedDrafts(vfs);
  assert.deepEqual(initial, { composerByConv: {}, failedDrafts: [] });

  const privateBytes = new Uint8Array(25);
  for (let i = 0; i < privateBytes.length; i += 1) privateBytes[i] = i + 1;

  await saveComposerDraft(
    vfs,
    dmId,
    {
      text: "top secret dm text",
      attachment: { kind: "ready", file: { name: "confidential.bin", bytes: privateBytes } },
    },
    10,
  );
  await saveComposerDraft(vfs, channelId, { text: "public hello", attachment: { kind: "none" } }, 10);

  const reloaded = await loadAllPersistedDrafts(vfs);
  assert.equal(reloaded.composerByConv[dmId]?.text, "top secret dm text");
  assert.equal(reloaded.composerByConv[dmId]?.attachment.kind, "ready");
  assert.deepEqual(reloaded.composerByConv[dmId]?.attachment.file.bytes, privateBytes);
  assert.equal(reloaded.composerByConv[channelId]?.text, "public hello");
  assert.equal(hasDraftContent(reloaded.composerByConv[dmId]), true);
  assert.equal(hasDraftContent({ text: "   ", attachment: { kind: "none" } }), false);

  await saveComposerDraft(vfs, dmId, { text: "text only now", attachment: { kind: "none" } }, 10);
  assert.equal(
    Array.from(vfs.files.keys()).some((k) => k.includes(".part.")),
    false,
  );

  await deleteComposerDraft(vfs, dmId);
  const afterSend = await loadAllPersistedDrafts(vfs);
  assert.equal(afterSend.composerByConv[dmId], undefined);
  assert.equal(afterSend.composerByConv[channelId]?.text, "public hello");
});

test("draftStore persists failed outgoing drafts with attachments, reconciles interrupted send transitions, and flags corrupt attachments", async () => {
  const baseVfs = createMemoryChatVfs();
  const convId = "priv:recovery_boundaries";
  const origBytes = new Uint8Array([1, 2, 3, 4]);
  await saveComposerDraft(
    baseVfs,
    convId,
    { text: "v1", attachment: { kind: "ready", file: { name: "v1.bin", bytes: origBytes } } },
    2,
  );
  await baseVfs.writeText(`${DRAFTS_DIR}/d_corrupt.json`, "{not valid json");
  await commitOutgoingSendIntent(
    {
      ...baseVfs,
      async remove(path) {
        if (path.includes("/d_")) throw new Error("crash before composer delete");
        return baseVfs.remove(path);
      },
    },
    {
      conversationId: convId,
      clientMessageId: "m_crash_window_1",
      body: "v1",
      attachment: { kind: "ready", file: { name: "v1.bin", bytes: origBytes } },
      errorMessage: "",
    },
    2,
  ).catch(() => {});
  await saveFailedDraft(
    baseVfs,
    {
      conversationId: convId,
      clientMessageId: "m_crash_window_1",
      body: "v1",
      attachment: { kind: "ready", file: { name: "v1.bin", bytes: origBytes } },
      errorMessage: "",
    },
    2,
  );
  const failedChunkKey = Array.from(baseVfs.files.keys()).find(
    (k) => k.includes("/f_") && k.includes(".part.0"),
  );
  assert.ok(failedChunkKey);
  baseVfs.files.delete(failedChunkKey);
  const corrupted = await loadAllPersistedDrafts(baseVfs);
  assert.deepEqual(corrupted.failedDrafts[0]?.attachment, {
    kind: "corrupt",
    name: "v1.bin",
  });
  await deleteFailedDraft(baseVfs, "m_crash_window_1");
});

test("streamUploadAttachment and streamSaveAttachment stream over generic VFS with chunking, 0-byte payloads, cancellation, and error abort cleanup", async () => {
  const files = new Map();
  const writeSessions = new Map();
  const readHandles = new Map();
  const calls = [];
  let seq = 1;
  let failAtUploadOffset = null;
  let cancelSaveDialog = false;
  let failSaveWriteOffset = null;

  const vfs = {
    async mkdir(path) {
      calls.push({ method: "vfs.mkdir", params: { path } });
    },
    async beginWrite(path, opts) {
      calls.push({ method: "vfs.beginWrite", params: { path }, hasSignal: Boolean(opts?.signal) });
      const sessionId = `vfsw_${seq++}`;
      writeSessions.set(sessionId, { path, chunks: [], total: 0 });
      return { sessionId, maxChunkBytes: 4, chunkBytesHint: 3 };
    },
    async writeChunk(sessionId, offset, data, opts) {
      if (opts?.signal?.aborted) {
        const err = new Error("operation cancelled");
        err.name = "NoosaltError";
        err.code = "Cancelled";
        throw err;
      }
      calls.push({ method: "vfs.writeChunk", params: { sessionId, offset, len: data.byteLength } });
      if (failAtUploadOffset !== null && offset === failAtUploadOffset) {
        throw new Error("chunk write failed");
      }
      const sess = writeSessions.get(sessionId);
      assert.equal(offset, sess.total);
      sess.chunks.push(new Uint8Array(data));
      sess.total += data.byteLength;
      return { sessionId, receivedBytes: sess.total };
    },
    async commitWrite(sessionId) {
      calls.push({ method: "vfs.commitWrite", params: { sessionId } });
      const sess = writeSessions.get(sessionId);
      writeSessions.delete(sessionId);
      const out = new Uint8Array(sess.total);
      let p = 0;
      for (const c of sess.chunks) {
        out.set(c, p);
        p += c.byteLength;
      }
      files.set(sess.path, out);
      return "ver_1";
    },
    async abortWrite(sessionId, opts) {
      calls.push({ method: "vfs.abortWrite", params: { sessionId }, hasSignal: Boolean(opts?.signal) });
      writeSessions.delete(sessionId);
    },
    async open(path) {
      calls.push({ method: "vfs.open", params: { path } });
      const h = seq++;
      readHandles.set(h, files.get(path) ?? new Uint8Array(0));
      return h;
    },
    async readRange(handleId, offset, len) {
      calls.push({ method: "vfs.readRange", params: { handleId, offset, len } });
      const bytes = readHandles.get(handleId);
      const end = Math.min(bytes.byteLength, offset + len);
      return {
        data: bytes.slice(offset, end),
        totalSize: bytes.byteLength,
        eof: end >= bytes.byteLength,
      };
    },
    async close(handleId) {
      calls.push({ method: "vfs.close", params: { handleId } });
      readHandles.delete(handleId);
    },
  };

  const savedFiles = new Map();
  const saveSessions = new Map();
  const sys = {
    async beginSaveAs(suggestedName) {
      calls.push({ method: "sys.beginSaveAs", params: { suggestedName } });
      if (cancelSaveDialog) return null;
      const sessionId = `save_${seq++}`;
      saveSessions.set(sessionId, { name: suggestedName, chunks: [], total: 0 });
      return { sessionId, maxChunkBytes: 4, chunkBytesHint: 3 };
    },
    async writeSaveAsChunk(sessionId, offset, data, opts) {
      if (opts?.signal?.aborted) {
        const err = new Error("operation cancelled");
        err.name = "NoosaltError";
        err.code = "Cancelled";
        throw err;
      }
      calls.push({ method: "sys.writeSaveAsChunk", params: { sessionId, offset, len: data.byteLength } });
      if (failSaveWriteOffset !== null && offset === failSaveWriteOffset) {
        throw new Error("save chunk failed");
      }
      const s = saveSessions.get(sessionId);
      assert.equal(offset, s.total);
      s.chunks.push(new Uint8Array(data));
      s.total += data.byteLength;
      return { sessionId, receivedBytes: s.total };
    },
    async commitSaveAsStream(sessionId) {
      calls.push({ method: "sys.commitSaveAsStream", params: { sessionId } });
      const s = saveSessions.get(sessionId);
      saveSessions.delete(sessionId);
      const out = new Uint8Array(s.total);
      let p = 0;
      for (const c of s.chunks) {
        out.set(c, p);
        p += c.byteLength;
      }
      savedFiles.set(s.name, out);
      return {
        handleId: "h1",
        path: `/space/${s.name}`,
        displayPath: `/${s.name}`,
        name: s.name,
        mime: "application/octet-stream",
        action: "edit",
        writable: true,
      };
    },
    async abortSaveAs(sessionId, opts) {
      calls.push({ method: "sys.abortSaveAs", params: { sessionId }, hasSignal: Boolean(opts?.signal) });
      saveSessions.delete(sessionId);
    },
  };

  // 1. Multi-chunk upload & download preserving caller buffer across transferables
  const payload = new Uint8Array([10, 20, 30, 40, 50, 60, 70]);
  assert.equal(collectTransferables({ data: payload }).length, 1);
  const upRef = await streamUploadAttachment(vfs, "/space/chat/channels/general", "m1", {
    name: "multi.bin",
    bytes: payload,
  });
  assert.equal(upRef.size, 7);
  assert.equal(payload.byteLength, 7);
  const savedTarget = await streamSaveAttachment(vfs, sys, {
    path: upRef.path,
    fileName: "multi.bin",
    expectedSize: upRef.size,
  });
  assert.equal(savedTarget?.name, "multi.bin");
  assert.deepEqual(Array.from(savedFiles.get("multi.bin")), Array.from(payload));

  // 2. 0-byte upload & download (0 chunk calls)
  calls.length = 0;
  const zeroRef = await streamUploadAttachment(vfs, "/space/chat/channels/general", "m2", {
    name: "empty.bin",
    bytes: new Uint8Array(0),
  });
  assert.equal(zeroRef.size, 0);
  assert.equal(calls.some((c) => c.method === "vfs.writeChunk"), false);
  await streamSaveAttachment(vfs, sys, {
    path: zeroRef.path,
    fileName: "empty.bin",
    expectedSize: 0,
  });
  assert.equal(calls.some((c) => c.method === "sys.writeSaveAsChunk"), false);
  assert.deepEqual(Array.from(savedFiles.get("empty.bin")), []);

  // 3. Cancelled Save-As dialog returns null without opening VFS file
  calls.length = 0;
  cancelSaveDialog = true;
  const cancelledRes = await streamSaveAttachment(vfs, sys, {
    path: upRef.path,
    fileName: "ignored.bin",
  });
  assert.equal(cancelledRes, null);
  assert.equal(calls.some((c) => c.method === "vfs.open"), false);
  cancelSaveDialog = false;

  // 4. Mid-upload error and mid-save error trigger abort RPCs
  calls.length = 0;
  failAtUploadOffset = 3;
  await assert.rejects(
    streamUploadAttachment(vfs, "/space/chat/channels/general", "m3", { name: "bad.bin", bytes: payload }),
    /chunk write failed/,
  );
  assert.equal(calls.some((c) => c.method === "vfs.abortWrite"), true);
  failAtUploadOffset = null;

  calls.length = 0;
  failSaveWriteOffset = 3;
  await assert.rejects(
    streamSaveAttachment(vfs, sys, { path: upRef.path, fileName: "bad_save.bin" }),
    /save chunk failed/,
  );
  assert.equal(calls.some((c) => c.method === "sys.abortSaveAs"), true);
  failSaveWriteOffset = null;

  // 5. AbortSignal cancellation calls abort without passing aborted signal
  calls.length = 0;
  const ac = new AbortController();
  const origWriteChunk = vfs.writeChunk.bind(vfs);
  vfs.writeChunk = async (sid, off, data, opts) => {
    const out = await origWriteChunk(sid, off, data, opts);
    ac.abort();
    return out;
  };
  await assert.rejects(
    streamUploadAttachment(vfs, "/space/chat/channels/general", "m4", { name: "abort.bin", bytes: payload }, { signal: ac.signal }),
    (err) => err.code === "Cancelled",
  );
  const abortCall = calls.find((c) => c.method === "vfs.abortWrite");
  assert.ok(abortCall);
  assert.equal(abortCall.hasSignal, false);

  // 6. Reject attachment path traversal / cross-directory paths fail-closed
  await assert.rejects(
    streamSaveAttachment(vfs, sys, {
      path: "/space/secret.txt",
      fileName: "secret.txt",
      conversationRootPath: "/space/chat/channels/general",
    }),
    (err) => err.code === "PermissionDenied",
  );
  await assert.rejects(
    streamSaveAttachment(vfs, sys, {
      path: "/space/chat/channels/general/attachments/../../secret.txt",
      fileName: "secret.txt",
      conversationRootPath: "/space/chat/channels/general",
    }),
    (err) => err.code === "PermissionDenied",
  );
});

test("chatStore rejects cross-directory attachment refs, forged receipt filenames, preserves existing channel meta, and caches child mounts", async () => {
  const alice = "aa".repeat(32);
  const bob = "bb".repeat(32);
  const spaceHex = "11".repeat(32);
  const vfs = createMemoryChatVfs(alice);
  let mountCalls = 0;
  const childHex = "cc".repeat(32);
  const childMount = `/domains/${childHex}`;
  vfs.dirs.add(childMount);

  const domainsConn = {
    serviceId: "com.noosalt.domains@1",
    connectionId: "dom-sec",
    onEvent: () => () => {},
    close: async () => {},
    async call(method) {
      if (method === "listChildren") {
        return {
          domains: [
            {
              domainHex: childHex,
              parentDomainHex: spaceHex,
              label: "Sec DM",
              appTag: "com.noosalt.chat",
              members: [
                { userHex: alice, role: "owner" },
                { userHex: bob, role: "editor" },
              ],
              frozen: false,
              parentAccessBlocked: false,
              removedMembers: [],
              cryptoReady: true,
            },
          ],
        };
      }
      if (method === "mountChild") {
        mountCalls += 1;
        return { domainHex: childHex, mountPoint: childMount, writable: true };
      }
      throw new Error(`unexpected ${method}`);
    },
  };

  const members = [
    { userHex: alice, role: "Owner" },
    { userHex: bob, role: "Editor" },
  ];

  // Repeated listAllConversations must cache mountChild instead of remounting every refresh
  const first = await listAllConversations({ vfs, domainsConn, spaceHex, canWriteSpace: true, members });
  await listAllConversations({ vfs, domainsConn, spaceHex, canWriteSpace: true, members });
  assert.equal(mountCalls, 1);

  // createSpaceChannel must not overwrite existing channel metadata
  const created = await createSpaceChannel({ vfs, spaceHex, rawTitle: "#Ops Team", members });
  const duplicate = await createSpaceChannel({ vfs, spaceHex, rawTitle: "#Ops-Team-Overwrite", members });

  // D7: Space channel meta.json forging `conversationId: "priv:<dm>"` MUST NOT hijack DM ID!
  await vfs.mkdir("/space/chat/channels/spoof");
  await vfs.writeText(
    "/space/chat/channels/spoof/meta.json",
    JSON.stringify({
      schema_version: 1,
      conversationId: `priv:${childHex}`,
      kind: "SpaceChannel",
      title: "#spoof",
      createdAtMs: 999,
    }),
  );
  const afterSpoof = await listAllConversations({
    vfs,
    domainsConn,
    spaceHex,
    canWriteSpace: true,
    members,
  });
  const spoofEntry = afterSpoof.find((c) => c.rootPath === "/space/chat/channels/spoof");
  assert.ok(spoofEntry);
  assert.equal(spoofEntry.conversationId, "channel:spoof");
  assert.equal(
    afterSpoof.filter((c) => c.conversationId === `priv:${childHex}`).length,
    1,
    "D7: Space channel meta.json must never collide with priv:<domainHex> DM conversationId",
  );
  const recreateSpoof = await createSpaceChannel({ vfs, spaceHex, rawTitle: "spoof", members });
  assert.equal(recreateSpoof.conversationId, "channel:spoof");
  assert.equal(created.conversationId, "channel:ops-team");
  assert.equal(duplicate.conversationId, "channel:ops-team-overwrite");
  const sameSlug = await createSpaceChannel({ vfs, spaceHex, rawTitle: "ops team", members });
  assert.equal(sameSlug.title, "#Ops Team");
  assert.equal(sameSlug.createdAtMs, created.createdAtMs);

  // Untrusted message attachments escaping <conv>/attachments/<file> must be stripped
  const dm = first.find((c) => c.domainHex === childHex);
  assert.ok(dm);
  await vfs.createLog(`${dm.rootPath}/messages`);
  await vfs.appendLog(
    `${dm.rootPath}/messages`,
    JSON.stringify({
      schema_version: 1,
      messageId: "m_evil",
      body: "click me",
      sentAtMs: 1000,
      attachments: [
        { name: "ok.txt", path: `${dm.rootPath}/attachments/m_evil_ok.txt`, size: 4 },
        { name: "steal.txt", path: "/space/private.key", size: 4 },
        { name: "trav.txt", path: `${dm.rootPath}/attachments/../meta.json`, size: 4 },
      ],
    }),
  );
  const msgs = await listConversationMessages(vfs, dm, 50, alice);
  assert.equal(msgs.length, 1);
  assert.equal(msgs[0].deliveryStatus, "Pending");
  assert.deepEqual(
    msgs[0].attachments.map((a) => a.name),
    ["ok.txt"],
  );

  // Forged receipt where filename does not match userHex must be rejected
  await vfs.mkdir(`${dm.rootPath}/receipts`);
  await vfs.writeText(
    `${dm.rootPath}/receipts/${alice}.json`,
    JSON.stringify({
      schema_version: 1,
      userHex: bob,
      upToMessageId: "m_evil",
      upToSentAtMs: 1000,
      updatedAtMs: 1001,
    }),
  );
  const receipts = await readConversationReceipts(vfs, dm);
  assert.equal(receipts.read.length, 0);
});

test("Wave 4D P1-5: messageId author-scoping, sentAtMs clamp, receipt creator check, and group kind integrity", async () => {
  const alice = "aa".repeat(32);
  const bob = "bb".repeat(32);
  const carol = "cc".repeat(32);
  const spaceHex = "11".repeat(32);
  const groupHex = "dd".repeat(32);
  const dmHex = "ee".repeat(32);

  // 1. Colliding messageId from two different authors MUST keep both messages
  const sorted = sortMessagesChronologically([
    {
      messageId: "dup_id",
      recordHex: "01".repeat(32),
      authorUserHex: alice,
      body: "Alice original",
      sentAtMs: 1000,
      attachments: [],
      deliveryStatus: "Delivered",
    },
    {
      messageId: "dup_id",
      recordHex: "02".repeat(32),
      authorUserHex: bob,
      body: "Bob spoof",
      sentAtMs: 1000,
      attachments: [],
      deliveryStatus: "Delivered",
    },
  ]);
  assert.equal(sorted.length, 2, "User B must not overwrite User A's message with colliding messageId");

  // 2. Far-future sentAtMs is clamped to now + 5 min
  const vfs = createMemoryChatVfs(bob);
  const dmMount = `/domains/${dmHex}`;
  const groupMount = `/domains/${groupHex}`;
  vfs.dirs.add(dmMount);
  vfs.dirs.add(groupMount);
  const dmConv = {
    conversationId: `priv:${dmHex}`,
    kind: "Dm",
    domainHex: dmHex,
    parentSpaceHex: spaceHex,
    rootPath: dmMount,
    title: "DM",
    participantUserHexes: [alice, bob],
    createdAtMs: 1,
    parentAccessBlocked: false,
    removedParticipantHexes: [],
  };
  await vfs.createLog(`${dmMount}/messages`);
  const farFuture = Date.now() + 365 * 24 * 60 * 60 * 1000;
  await vfs.appendLog(
    `${dmMount}/messages`,
    JSON.stringify({
      schema_version: 1,
      messageId: "m_future",
      body: "future clock attack",
      sentAtMs: farFuture,
    }),
  );
  const msgs = await listConversationMessages(vfs, dmConv, 50, alice);
  assert.equal(msgs.length, 1);
  assert.ok(
    msgs[0].sentAtMs <= Date.now() + 6 * 60 * 1000,
    `far-future sentAtMs must be clamped, got ${msgs[0].sentAtMs}`,
  );

  // 3. Receipt with mismatched creatorUserHex is rejected even if filename == userHex
  const origReaddir = vfs.readdir.bind(vfs);
  vfs.readdir = async (path) => {
    const entries = await origReaddir(path);
    if (path === `${dmMount}/receipts`) {
      return entries.map((e) =>
        e.name === `${bob}.json` ? { ...e, creatorUserHex: alice } : e,
      );
    }
    if (path === dmMount) {
      return entries.map((e) =>
        e.name === "meta.json" ? { ...e, creatorUserHex: bob } : e,
      );
    }
    return entries;
  };
  await vfs.mkdir(`${dmMount}/receipts`);
  await vfs.writeText(
    `${dmMount}/receipts/${bob}.json`,
    JSON.stringify({
      schema_version: 1,
      userHex: bob,
      upToMessageId: "m_future",
      upToSentAtMs: 1000,
      updatedAtMs: 1001,
    }),
  );
  const spoofedReceipts = await readConversationReceipts(vfs, dmConv);
  assert.equal(
    spoofedReceipts.read.length,
    0,
    "receipt created by Alice under Bob's filename must be rejected",
  );

  // 4. Group (>2 participants) with spoofed meta.kind="Dm" stays "PrivateGroup",
  //    and 2-person DM with non-owner meta.json creator ignores spoofed meta.kind="PrivateGroup"
  await vfs.writeText(
    `${groupMount}/meta.json`,
    JSON.stringify({ schema_version: 1, conversationId: `priv:${groupHex}`, kind: "Dm", title: "Team", createdAtMs: 10 }),
  );
  await vfs.writeText(
    `${dmMount}/meta.json`,
    JSON.stringify({ schema_version: 1, conversationId: `priv:${dmHex}`, kind: "PrivateGroup", title: "DM", createdAtMs: 10 }),
  );
  const domainsConn = {
    serviceId: "com.noosalt.domains@1",
    connectionId: "dom-w4d",
    onEvent: () => () => {},
    close: async () => {},
    async call(method, params) {
      if (method === "listChildren") {
        return {
          domains: [
            {
              domainHex: groupHex,
              parentDomainHex: spaceHex,
              ownerHex: alice,
              label: "Team",
              appTag: "com.noosalt.chat",
              members: [
                { userHex: alice, role: "owner" },
                { userHex: bob, role: "editor" },
                { userHex: carol, role: "editor" },
              ],
            },
            {
              domainHex: dmHex,
              parentDomainHex: spaceHex,
              ownerHex: alice,
              label: "Direct Message",
              appTag: "com.noosalt.chat",
              members: [
                { userHex: alice, role: "owner" },
                { userHex: bob, role: "editor" },
              ],
            },
          ],
        };
      }
      if (method === "mountChild") {
        return { domainHex: params.domainHex, mountPoint: `/domains/${params.domainHex}`, writable: true };
      }
      throw new Error(`unexpected ${method}`);
    },
  };
  const convs = await listAllConversations({
    vfs,
    domainsConn,
    spaceHex,
    canWriteSpace: false,
    members: [],
  });
  assert.equal(convs.find((c) => c.domainHex === groupHex)?.kind, "PrivateGroup");
  assert.equal(convs.find((c) => c.domainHex === dmHex)?.kind, "Dm");
});

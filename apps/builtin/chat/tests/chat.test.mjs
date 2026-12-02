import assert from "node:assert/strict";
import { test } from "node:test";
import { collectTransferables } from "../../../../packages/sdk/src/transferables.ts";
import {
  DEFAULT_MESSAGE_PAGE_LIMIT,
  MAX_MESSAGE_PAGE_LIMIT,
  clampMessageLimit,
  findExistingUnblockedDm,
  findLatestPeerMessage,
  findOwnReactionEvent,
  formatByteSize,
  formatReactionMonthBucket,
  generateClientMessageId,
  groupConversations,
  mergeConversationMessage,
  mergeConversationMessages,
  mergeReactionEventsForMessages,
  pruneExpiredTyping,
  reactionShardPath,
  reduceMessageReactions,
  reactionTokenKey,
  resolveConversationDisplayTitle,
  resolveEffectiveDeliveryStatus,
  sanitizeReactionToken,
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
  listConversationMessagesPage,
  listDirectMessageSpaces,
  listReactionsForMessages,
  readConversationReceipts,
  upsertConversationReaction,
  writeConversationReadReceipt,
} from "../src/chatStore.ts";
import {
  streamReadAttachmentBytes,
  streamSaveAttachment,
  streamUploadAttachment,
} from "../src/chatTransfer.ts";
import {
  audioMimeTypeForName,
  downsamplePcm,
  encodePcm16Wav,
  formatAudioDuration,
  formatVoiceFileName,
  isAudioFileName,
  isVoiceMessageFileName,
  parseWavMeta,
  sanitizeAudioMeta,
  synthesizeToneWav,
} from "../src/audioCodec.ts";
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
import {
  AUTO_LOAD_OLDER_THRESHOLD_PX,
  STICK_BREAKOUT_THRESHOLD_PX,
  STICK_REENGAGE_THRESHOLD_PX,
  buildChatThreadRows,
  computeNextStickState,
  computePrependAnchorScrollTop,
  estimateChatThreadRowHeight,
  messageRowKey,
  shouldAutoLoadOlder,
} from "../src/threadVirtual.ts";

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
      rootPath: "/data/Chats/random",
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
      rootPath: "/data/Chats/general",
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
    sentAtMs: 1000,
    content: { kind: "text", body: "hi", attachments: [] },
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
    async mutateLog(path, ownerHex, nonceHex, parentRecordHexes, op) {
      const list = logs.get(path);
      if (!list) throw new Error(`NotFound: ${path}`);
      const idx = list.findIndex(
        (e) => e.subkeyOwnerHex === ownerHex && e.subkeyNonceHex === nonceHex,
      );
      if (idx === -1) throw new Error(`NotFound: subkey ${ownerHex}/${nonceHex}`);
      const existing = list[idx];
      const expectedParents = new Set(existing.activeRecordHexes);
      const stale =
        parentRecordHexes.length !== expectedParents.size ||
        parentRecordHexes.some((p) => !expectedParents.has(p));
      if (stale) {
        const err = new Error("Conflict: stale parent tips");
        err.code = "Conflict";
        throw err;
      }
      const newRecordHex = String(++seq).padStart(64, "b");
      if (op.kind === "Redact") {
        list[idx] = {
          ...existing,
          latestRecordHex: newRecordHex,
          activeRecordHexes: [newRecordHex],
          body: new Uint8Array(0),
          redacted: true,
        };
      } else {
        list[idx] = {
          ...existing,
          latestRecordHex: newRecordHex,
          activeRecordHexes: [newRecordHex],
          body: typeof op.body === "string" ? encoder.encode(op.body) : new Uint8Array(op.body),
          redacted: false,
        };
      }
      return newRecordHex;
    },
    async readLog(path, opts = {}) {
      const list = logs.get(path) ?? [];
      const limit = Math.max(1, opts.limit ?? 50);
      if (opts.direction === "Backward") {
        const rev = [...list].reverse();
        const start = opts.cursor
          ? (() => {
              const idx = rev.findIndex(
                (e) => e.subkeyIdHex === opts.cursor || e.latestRecordHex === opts.cursor,
              );
              return idx >= 0 ? idx + 1 : 0;
            })()
          : 0;
        const slice = rev.slice(start, start + limit);
        const hasMore = start + slice.length < rev.length;
        return {
          events: slice,
          nextCursor: hasMore ? (slice[slice.length - 1]?.subkeyIdHex ?? null) : null,
        };
      }
      const start = opts.cursor
        ? (() => {
            const idx = list.findIndex(
              (e) => e.subkeyIdHex === opts.cursor || e.latestRecordHex === opts.cursor,
            );
            return idx >= 0 ? idx + 1 : 0;
          })()
        : 0;
      const slice = list.slice(start, start + limit);
      const hasMore = start + slice.length < list.length;
      return {
        events: slice,
        nextCursor: hasMore ? (slice[slice.length - 1]?.subkeyIdHex ?? null) : null,
      };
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
    serviceId: "sys.domains@1",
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
  assert.equal(engMsgs[0].content.kind, "text");
  assert.equal(engMsgs[0].content.body, "hello pure user-space chat");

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

test("listDirectMessageSpaces aggregates 2-member Root Spaces as sovereign 1:1 DMs", async () => {
  const vfs = createMemoryChatVfs();
  const alice = "1".repeat(64);
  const bob = "2".repeat(64);
  const carol = "3".repeat(64);
  const personalHex = "a".repeat(64);
  const dmSpaceHex = "b".repeat(64);
  const teamSpaceHex = "c".repeat(64);

  const dmSpaces = await listDirectMessageSpaces({
    vfs,
    spaces: [
      {
        spaceHex: personalHex,
        name: "Personal",
        role: "Owner",
        canWrite: true,
        isPersonal: true,
        memberCount: 1,
        syncState: "synced",
      },
      {
        spaceHex: dmSpaceHex,
        name: "Alice & Bob",
        role: "Owner",
        canWrite: true,
        isPersonal: false,
        memberCount: 2,
        syncState: "synced",
      },
      {
        spaceHex: teamSpaceHex,
        name: "Engineering",
        role: "Editor",
        canWrite: true,
        isPersonal: false,
        memberCount: 3,
        syncState: "synced",
      },
    ],
    listSpaceMembers: async (hex) =>
      hex === dmSpaceHex
        ? [
            { userHex: alice, role: "Owner" },
            { userHex: bob, role: "Editor" },
          ]
        : [
            { userHex: alice, role: "Owner" },
            { userHex: bob, role: "Editor" },
            { userHex: carol, role: "Editor" },
          ],
  });

  assert.equal(dmSpaces.length, 1);
  assert.equal(dmSpaces[0].conversationId, `dm-space:${dmSpaceHex}`);
  assert.equal(dmSpaces[0].kind, "Dm");
  assert.equal(dmSpaces[0].domainHex, dmSpaceHex);
  assert.equal(dmSpaces[0].rootPath, `/spaces/${dmSpaceHex}/data/Chats/general`);
  assert.equal(dmSpaces[0].parentAccessBlocked, false);
  assert.deepEqual(dmSpaces[0].participantUserHexes, [alice, bob]);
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
        err.name = "SpaceKernelError";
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
        err.name = "SpaceKernelError";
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
  const upRef = await streamUploadAttachment(vfs, "/data/Chats/general", "m1", {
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
  const zeroRef = await streamUploadAttachment(vfs, "/data/Chats/general", "m2", {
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
    streamUploadAttachment(vfs, "/data/Chats/general", "m3", { name: "bad.bin", bytes: payload }),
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
    streamUploadAttachment(vfs, "/data/Chats/general", "m4", { name: "abort.bin", bytes: payload }, { signal: ac.signal }),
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
      conversationRootPath: "/data/Chats/general",
    }),
    (err) => err.code === "PermissionDenied",
  );
  await assert.rejects(
    streamSaveAttachment(vfs, sys, {
      path: "/data/Chats/general/attachments/../../secret.txt",
      fileName: "secret.txt",
      conversationRootPath: "/data/Chats/general",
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
    serviceId: "sys.domains@1",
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
              appTag: "sys.chat",
              members: [
                { userHex: alice, role: "owner" },
                { userHex: bob, role: "editor" },
              ],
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
  await vfs.mkdir("/data/Chats/spoof");
  await vfs.writeText(
    "/data/Chats/spoof/meta.json",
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
  const spoofEntry = afterSpoof.find((c) => c.rootPath === "/data/Chats/spoof");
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

  // Untrusted message attachments escaping attachments/<file> (including absolute /spaces/... paths!) must be stripped
  const dm = first.find((c) => c.domainHex === childHex);
  assert.ok(dm);
  await vfs.createLog(`${dm.rootPath}/messages`);
  await vfs.appendLog(
    `${dm.rootPath}/messages`,
    JSON.stringify({
      schema_version: 1,
      messageId: "m_evil",
      sentAtMs: 1000,
      content: {
        kind: "text",
        body: "click me",
        attachments: [
          { name: "ok.txt", path: "attachments/m_evil_ok.txt", size: 4 },
          { name: "abs.txt", path: `${dm.rootPath}/attachments/m_evil_abs.txt`, size: 4 },
          { name: "steal.txt", path: "/space/private.key", size: 4 },
          { name: "trav.txt", path: "attachments/../meta.json", size: 4 },
        ],
      },
    }),
  );
  // Untrusted board message with escaping bundlePath MUST be rejected fail-closed
  await vfs.appendLog(
    `${dm.rootPath}/messages`,
    JSON.stringify({
      schema_version: 1,
      messageId: "m_evil_board",
      sentAtMs: 1001,
      content: {
        kind: "board",
        boardId: "b_evil",
        title: "Escape",
        bundlePath: "/space/secret-board",
        background: "dot",
      },
    }),
  );
  const msgs = await listConversationMessages(vfs, dm, 50, alice);
  assert.equal(msgs.length, 1);
  assert.equal(msgs[0].deliveryStatus, "Pending");
  assert.equal(msgs[0].content.kind, "text");
  assert.deepEqual(
    msgs[0].content.attachments.map((a) => a.name),
    ["ok.txt"],
  );

  // Valid board message creates sharded bundle directory + ops log and reloads cleanly
  const boardMsg = await appendConversationMessage(vfs, dm, {
    clientMessageId: "m_board_1",
    kind: "board",
    boardId: "b_sprint",
    title: "Sprint Sketch",
    background: "grid",
  });
  assert.equal(boardMsg.content.kind, "board");
  assert.equal(boardMsg.content.boardId, "b_sprint");
  assert.equal(boardMsg.content.background, "grid");
  assert.ok(vfs.logs.has(`${boardMsg.content.bundlePath}/ops`));
  const reloadedWithBoard = await listConversationMessages(vfs, dm, 50, alice);
  assert.equal(reloadedWithBoard.length, 2);
  assert.equal(reloadedWithBoard[1].content.kind, "board");
  assert.equal(reloadedWithBoard[1].content.title, "Sprint Sketch");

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

test("messageId author-scoping, sentAtMs clamp, receipt creator check, and group kind integrity", async () => {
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
      sentAtMs: 1000,
      content: { kind: "text", body: "Alice original", attachments: [] },
      deliveryStatus: "Delivered",
    },
    {
      messageId: "dup_id",
      recordHex: "02".repeat(32),
      authorUserHex: bob,
      sentAtMs: 1000,
      content: { kind: "text", body: "Bob spoof", attachments: [] },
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
      sentAtMs: farFuture,
      content: { kind: "text", body: "future clock attack" },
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
    serviceId: "sys.domains@1",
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
              appTag: "sys.chat",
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
              appTag: "sys.chat",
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

test("audioCodec encodes valid PCM16 WAV, downsamples cleanly, and parses duration & waveform peaks", () => {
  assert.equal(isAudioFileName("voice-20261127-111200.wav"), true);
  assert.equal(isAudioFileName("track.MP3"), true);
  assert.equal(isAudioFileName("clip.ogg"), true);
  assert.equal(isAudioFileName("notes.md"), false);
  assert.equal(isVoiceMessageFileName("voice-20261127-111200.wav"), true);
  assert.equal(isVoiceMessageFileName("music.wav"), false);
  assert.equal(audioMimeTypeForName("clip.wav"), "audio/wav");
  assert.equal(audioMimeTypeForName("clip.mp3"), "audio/mpeg");
  assert.equal(formatAudioDuration(0), "0:00");
  assert.equal(formatAudioDuration(65.8), "1:05");
  assert.match(formatVoiceFileName(new Date(2026, 10, 27, 11, 16, 5)), /^voice-20261127-111605\.wav$/);

  // Downsample 48kHz -> 16kHz preserves length ratio and bounds
  const hiRate = new Float32Array(4800);
  for (let i = 0; i < hiRate.length; i += 1) {
    hiRate[i] = Math.sin((2 * Math.PI * 440 * i) / 48000) * 0.6;
  }
  const loRate = downsamplePcm(hiRate, 48000, 16000);
  assert.equal(loRate.length, 1600);

  const wavBytes = synthesizeToneWav(1.5, 16000, 440);
  assert.equal(wavBytes.byteLength, 44 + 24000 * 2);
  const parsed = parseWavMeta(wavBytes, 48);
  assert.ok(parsed);
  assert.equal(parsed.sampleRate, 16000);
  assert.equal(parsed.channels, 1);
  assert.equal(parsed.bitsPerSample, 16);
  assert.equal(parsed.durationMs, 1500);
  assert.equal(parsed.peaks.length, 48);
  assert.ok(parsed.peaks.every((p) => p >= 0.18 && p <= 1));
  assert.ok(Math.max(...parsed.peaks) > 0.7);

  // Reject malformed / non-WAV buffers cleanly
  assert.equal(parseWavMeta(new Uint8Array([1, 2, 3, 4])), null);
  assert.equal(parseWavMeta(new Uint8Array(64)), null);
  assert.equal(sanitizeAudioMeta({ durationMs: -1, peaks: [0.5] }), undefined);
  assert.deepEqual(sanitizeAudioMeta({ durationMs: 2500.4, peaks: [0.1, 0.9, 2] }), {
    durationMs: 2500,
    peaks: [0.15, 0.9, 1],
  });

  // Empty WAV encodes cleanly with valid 44-byte header
  const emptyWav = encodePcm16Wav(new Float32Array(0), 16000);
  assert.equal(emptyWav.byteLength, 44);
  assert.equal(parseWavMeta(emptyWav)?.durationMs, 0);
});

test("sharded reactions AppendLog uses two-level month/message shards, mutateLog in-place upsert, and LWW convergence", async () => {
  const alice = "aa".repeat(32);
  const bob = "bb".repeat(32);
  const vfs = createMemoryChatVfs(alice);
  const conv = {
    conversationId: "channel:general",
    kind: "SpaceChannel",
    parentSpaceHex: "11".repeat(32),
    rootPath: "/data/Chats/general",
    title: "#general",
    participantUserHexes: [alice, bob],
    createdAtMs: 1,
  };
  await vfs.mkdir("/data/Chats/general");

  const oldMsg = { messageId: "m_old_2023", sentAtMs: Date.UTC(2023, 4, 15, 10, 0, 0) };
  const newMsg = { messageId: "m_new_2026", sentAtMs: Date.UTC(2026, 10, 27, 4, 0, 0) };
  assert.equal(formatReactionMonthBucket(oldMsg.sentAtMs), "2023-05");
  assert.equal(
    reactionShardPath(conv.rootPath, oldMsg.sentAtMs, oldMsg.messageId),
    "/data/Chats/general/reactions/2023-05/m_old_2023",
  );
  assert.equal(reactionShardPath(conv.rootPath, oldMsg.sentAtMs, "../escape"), null);

  // Missing reactions shards return empty array without creating dirs
  assert.deepEqual(await listReactionsForMessages(vfs, conv, [oldMsg, newMsg]), []);

  // Upsert unicode and custom reactions on separate month shards
  const thumbsUp = { kind: "unicode", value: "👍" };
  const fire = { kind: "unicode", value: "🔥" };
  const customParrot = {
    kind: "custom",
    id: "party-parrot",
    label: ":party-parrot:",
    assetPath: "/spaces/1111/data/emojis/party-parrot.webp",
  };
  const r1 = await upsertConversationReaction(vfs, conv, {
    targetMessage: oldMsg,
    reaction: thumbsUp,
    op: "add",
    selfUserHex: alice,
  });
  const r2 = await upsertConversationReaction(vfs, conv, {
    targetMessage: oldMsg,
    reaction: customParrot,
    op: "add",
    selfUserHex: alice,
  });
  assert.equal(r1.authorUserHex, alice);
  assert.equal(r1.reactionKey, "u:👍");
  assert.equal(r2.reactionKey, "c:party-parrot");
  assert.deepEqual(r2.reaction, customParrot);

  // Repeatedly toggling Alice's 👍 on oldMsg mutates the EXACT same subkey in-place (zero log bloat!)
  const r1Removed = await upsertConversationReaction(vfs, conv, {
    targetMessage: oldMsg,
    reaction: thumbsUp,
    op: "remove",
    selfUserHex: alice,
    existingEvent: r1,
  });
  assert.equal(r1Removed.subkeyNonceHex, r1.subkeyNonceHex);
  const r1ReAdded = await upsertConversationReaction(vfs, conv, {
    targetMessage: oldMsg,
    reaction: thumbsUp,
    op: "add",
    selfUserHex: alice,
    existingEvent: r1Removed,
  });
  assert.equal(r1ReAdded.subkeyNonceHex, r1.subkeyNonceHex);

  // Even a stale-parent Conflict on mutateLog auto-refreshes and retries cleanly in-place!
  const r1Recovered = await upsertConversationReaction(vfs, conv, {
    targetMessage: oldMsg,
    reaction: thumbsUp,
    op: "add",
    selfUserHex: alice,
    existingEvent: { ...r1, activeRecordHexes: ["stale_parent_hex"] },
  });
  assert.equal(r1Recovered.subkeyNonceHex, r1.subkeyNonceHex);

  const oldShardLog = vfs.logs.get("/data/Chats/general/reactions/2023-05/m_old_2023");
  assert.equal(
    oldShardLog?.length,
    2,
    "Repeated toggles must mutate in place so only 2 subkeys (👍 + custom) exist in shard",
  );

  // High-volume reactions on newMsg (2026-11) NEVER evict oldMsg (2023-05) reactions!
  await upsertConversationReaction(vfs, conv, {
    targetMessage: newMsg,
    reaction: fire,
    op: "add",
    selfUserHex: alice,
  });
  const oldLoaded = await listReactionsForMessages(vfs, conv, [oldMsg]);
  assert.equal(oldLoaded.length, 2);
  assert.ok(findOwnReactionEvent(oldLoaded, oldMsg.messageId, "u:👍", alice));

  const bothLoaded = await listReactionsForMessages(vfs, conv, [oldMsg, newMsg]);
  assert.equal(bothLoaded.length, 3);

  // Out-of-order LWW convergence & tie-break across unicode + custom tokens
  const events = [
    { recordHex: "02", targetMessageId: "m1", reaction: thumbsUp, reactionKey: reactionTokenKey(thumbsUp), op: "remove", authorUserHex: alice, sentAtMs: 200 },
    { recordHex: "01", targetMessageId: "m1", reaction: thumbsUp, reactionKey: reactionTokenKey(thumbsUp), op: "add", authorUserHex: alice, sentAtMs: 100 },
    { recordHex: "03", targetMessageId: "m1", reaction: thumbsUp, reactionKey: reactionTokenKey(thumbsUp), op: "add", authorUserHex: bob, sentAtMs: 150 },
    { recordHex: "04", targetMessageId: "m1", reaction: thumbsUp, reactionKey: reactionTokenKey(thumbsUp), op: "add", authorUserHex: alice, sentAtMs: 300 },
    { recordHex: "05", targetMessageId: "m1", reaction: fire, reactionKey: reactionTokenKey(fire), op: "add", authorUserHex: bob, sentAtMs: 120 },
    { recordHex: "06", targetMessageId: "m1", reaction: fire, reactionKey: reactionTokenKey(fire), op: "remove", authorUserHex: bob, sentAtMs: 130 },
    { recordHex: "07", targetMessageId: "m1", reaction: customParrot, reactionKey: reactionTokenKey(customParrot), op: "add", authorUserHex: bob, sentAtMs: 250 },
  ];
  const reducedA = reduceMessageReactions(events, alice);
  const reducedB = reduceMessageReactions([...events].reverse(), alice);
  assert.deepEqual(reducedA, reducedB);
  assert.equal(reducedA.m1?.length, 2);
  assert.equal(reducedA.m1?.[0]?.key, "u:👍");
  assert.equal(reducedA.m1?.[0]?.count, 2);
  assert.equal(reducedA.m1?.[0]?.reactedBySelf, true);
  assert.deepEqual(reducedA.m1?.[0]?.authors, [alice, bob]);
  assert.equal(reducedA.m1?.[1]?.key, "c:party-parrot");
  assert.equal(reducedA.m1?.[1]?.count, 1);
  assert.equal(reducedA.m1?.[1]?.reactedBySelf, false);

  assert.deepEqual(sanitizeReactionToken({ kind: "unicode", value: "  👍  " }), { kind: "unicode", value: "👍" });
  assert.equal(sanitizeReactionToken({ kind: "unicode", value: "bad emoji" }), null);
  assert.equal(sanitizeReactionToken({ kind: "custom", id: "../escape" }), null);
  assert.deepEqual(
    sanitizeReactionToken({ kind: "custom", id: "shipit", assetPath: "/../bad.png" }),
    { kind: "custom", id: "shipit" },
  );
});

test("streamUploadAttachment populates WAV audioMeta and streamReadAttachmentBytes enforces path and size guards", async () => {
  const files = new Map();
  const writeSessions = new Map();
  const handles = new Map();
  let seq = 1;
  const vfs = {
    async mkdir() {},
    async beginWrite(path) {
      const sessionId = `w_${seq++}`;
      writeSessions.set(sessionId, { path, chunks: [], total: 0 });
      return { sessionId, maxChunkBytes: 4096, chunkBytesHint: 4096 };
    },
    async writeChunk(sessionId, _offset, data) {
      const sess = writeSessions.get(sessionId);
      sess.chunks.push(new Uint8Array(data));
      sess.total += data.byteLength;
      return { sessionId, receivedBytes: sess.total };
    },
    async commitWrite(sessionId) {
      const sess = writeSessions.get(sessionId);
      const out = new Uint8Array(sess.total);
      let p = 0;
      for (const c of sess.chunks) {
        out.set(c, p);
        p += c.byteLength;
      }
      files.set(sess.path, out);
      return "v1";
    },
    async abortWrite(sessionId) {
      writeSessions.delete(sessionId);
    },
    async open(path) {
      const id = seq++;
      handles.set(id, files.get(path) ?? new Uint8Array(0));
      return id;
    },
    async readRange(handleId, offset, len) {
      const bytes = handles.get(handleId);
      const end = Math.min(bytes.byteLength, offset + len);
      return { data: bytes.slice(offset, end), totalSize: bytes.byteLength, eof: end >= bytes.byteLength };
    },
    async close(handleId) {
      handles.delete(handleId);
    },
  };

  const wavBytes = synthesizeToneWav(0.5, 16000, 440);
  const uploaded = await streamUploadAttachment(vfs, "/data/Chats/general", "m_wav", {
    name: "voice-20261127-111605.wav",
    bytes: wavBytes,
  });
  assert.ok(uploaded.audioMeta);
  assert.equal(uploaded.audioMeta.durationMs, 500);
  assert.equal(uploaded.audioMeta.peaks.length, 48);

  const readBack = await streamReadAttachmentBytes(vfs, {
    path: uploaded.path,
    conversationRootPath: "/data/Chats/general",
  });
  assert.deepEqual(Array.from(readBack), Array.from(wavBytes));

  await assert.rejects(
    streamReadAttachmentBytes(vfs, {
      path: uploaded.path,
      conversationRootPath: "/data/Chats/general",
      maxBytes: 100,
    }),
    (err) => err.code === "InvalidInput",
  );
  await assert.rejects(
    streamReadAttachmentBytes(vfs, {
      path: "/space/secret.wav",
      conversationRootPath: "/data/Chats/general",
    }),
    (err) => err.code === "PermissionDenied",
  );
});

test("streamUploadAttachment extracts imageMeta from PNG bytes and chatStore persists/sanitizes imageMeta", async () => {
  const pngBytes = new Uint8Array(24);
  pngBytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  pngBytes.set([0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52], 8);
  const dv = new DataView(pngBytes.buffer);
  dv.setUint32(16, 600, false);
  dv.setUint32(20, 4800, false);

  const files = new Map();
  const sessions = new Map();
  let seq = 1;
  const uploadVfs = {
    async mkdir() {},
    async beginWrite(path) {
      const id = `w_${seq++}`;
      sessions.set(id, { path, chunks: [], total: 0 });
      return { sessionId: id, maxChunkBytes: 1024, chunkBytesHint: 1024 };
    },
    async writeChunk(sessionId, _off, data) {
      const s = sessions.get(sessionId);
      s.chunks.push(new Uint8Array(data));
      s.total += data.byteLength;
      return { sessionId, receivedBytes: s.total };
    },
    async commitWrite(sessionId) {
      const s = sessions.get(sessionId);
      const out = new Uint8Array(s.total);
      let pos = 0;
      for (const c of s.chunks) {
        out.set(c, pos);
        pos += c.byteLength;
      }
      files.set(s.path, out);
      return "v1";
    },
    async abortWrite() {},
  };

  const uploaded = await streamUploadAttachment(
    uploadVfs,
    "/data/Chats/general",
    "m_img_tall",
    { name: "long-shot.png", bytes: pngBytes },
  );
  assert.deepEqual(uploaded.imageMeta, {
    width: 600,
    height: 4800,
    mime: "image/png",
  });

  const alice = "aa".repeat(32);
  const vfs = createMemoryChatVfs(alice);
  const conv = {
    conversationId: "channel:general",
    kind: "SpaceChannel",
    parentSpaceHex: "11".repeat(32),
    rootPath: "/data/Chats/general",
    title: "#general",
    participantUserHexes: [alice],
    createdAtMs: 100,
  };
  await vfs.mkdir(conv.rootPath);
  await appendConversationMessage(vfs, conv, {
    clientMessageId: "m_img_tall",
    body: "Long screenshot",
    attachments: [
      uploaded,
      {
        name: "bad.png",
        path: `${conv.rootPath}/attachments/m_img_tall_bad.png`,
        size: 10,
        imageMeta: { width: -5, height: 0 },
      },
    ],
  });
  const loaded = await listConversationMessages(vfs, conv, 20, alice);
  assert.equal(loaded.length, 1);
  assert.equal(loaded[0].content.kind, "text");
  assert.deepEqual(loaded[0].content.attachments[0].imageMeta, {
    width: 600,
    height: 4800,
    mime: "image/png",
  });
  assert.equal(loaded[0].content.attachments[1].imageMeta, undefined);
});

test("lazy default channel materialization uses localized title once and never overwrites existing metadata", async () => {
  const alice = "aa".repeat(32);
  const spaceHex = "22".repeat(32);
  const vfs = createMemoryChatVfs(alice);
  const domainsConn = {
    serviceId: "sys.domains@1",
    connectionId: "dom-locale",
    onEvent: () => () => {},
    close: async () => {},
    async call(method) {
      if (method === "listChildren") return { domains: [] };
      throw new Error(`unexpected ${method}`);
    },
  };
  const members = [{ userHex: alice, role: "Owner" }];

  // First writable load in Chinese materializes meta.json with localized title
  const zhInitial = await listAllConversations({
    vfs,
    domainsConn,
    spaceHex,
    canWriteSpace: true,
    members,
    defaultChannelTitle: "综合",
  });
  assert.equal(zhInitial.length, 1);
  assert.equal(zhInitial[0].conversationId, "channel:general");
  assert.equal(zhInitial[0].title, "#综合");

  // Subsequent load in English keeps the already materialized channel title
  const enReload = await listAllConversations({
    vfs,
    domainsConn,
    spaceHex,
    canWriteSpace: true,
    members,
    defaultChannelTitle: "#general",
  });
  assert.equal(enReload.length, 1);
  assert.equal(enReload[0].conversationId, "channel:general");
  assert.equal(enReload[0].title, "#综合");

  // Non-NotFound read error must not overwrite existing meta.json
  let writeCount = 0;
  const guardedVfs = {
    ...vfs,
    async readText(path) {
      if (path.endsWith("/general/meta.json")) {
        throw new Error("PermissionDenied: transient read failure");
      }
      return vfs.readText(path);
    },
    async writeText(path, text) {
      writeCount += 1;
      return vfs.writeText(path, text);
    },
  };
  await listAllConversations({
    vfs: guardedVfs,
    domainsConn,
    spaceHex,
    canWriteSpace: true,
    members,
    defaultChannelTitle: "#general",
  });
  assert.equal(writeCount, 0);
  const storedMeta = JSON.parse(await vfs.readText("/data/Chats/general/meta.json"));
  assert.equal(storedMeta.title, "#综合");
});

test("resolveConversationDisplayTitle formats unnamed DM peers with custom peer formatter", () => {
  const selfHex = "aa".repeat(32);
  const peerHex = "b1c2d3" + "00".repeat(29);
  const dm = {
    conversationId: "priv:1",
    kind: "Dm",
    domainHex: "cc".repeat(32),
    parentSpaceHex: "11".repeat(32),
    rootPath: "/domains/cc",
    title: "Direct Message",
    participantUserHexes: [selfHex, peerHex],
    createdAtMs: 100,
    parentAccessBlocked: false,
    removedParticipantHexes: [],
  };
  assert.equal(
    resolveConversationDisplayTitle(
      dm,
      selfHex,
      "Direct Message",
      "Private Group",
      (hex) => `Alice · ${hex.slice(0, 6)}`,
    ),
    "Alice · b1c2d3",
  );
});

test("listConversationMessagesPage paginates arbitrarily deep history beyond 200 messages with cursor and skips redacted pages", async () => {
  const alice = "aa".repeat(32);
  const vfs = createMemoryChatVfs(alice);
  const conv = {
    conversationId: "channel:general",
    kind: "SpaceChannel",
    parentSpaceHex: "11".repeat(32),
    rootPath: "/data/Chats/general",
    title: "#general",
    participantUserHexes: [alice],
    createdAtMs: 1,
  };
  await vfs.createLog(`${conv.rootPath}/messages`);

  const totalMessages = 260;
  for (let i = 1; i <= totalMessages; i += 1) {
    const payload = JSON.stringify({
      schema_version: 1,
      messageId: `m_${String(i).padStart(4, "0")}`,
      sentAtMs: 1_700_000_000_000 + i * 1000,
      content: { kind: "text", body: `message #${i}` },
    });
    await vfs.appendLog(`${conv.rootPath}/messages`, payload);
    // Insert a full page of redacted entries right between m_0060 and m_0061
    if (i === 60) {
      for (let r = 0; r < 50; r += 1) {
        const ev = await vfs.appendLog(`${conv.rootPath}/messages`, "to-redact");
        await vfs.mutateLog(
          `${conv.rootPath}/messages`,
          ev.subkeyOwnerHex,
          ev.subkeyNonceHex,
          ev.activeRecordHexes,
          { kind: "Redact" },
        );
      }
    }
  }

  let cursor = null;
  let accumulated = [];
  let pageCount = 0;
  do {
    const page = await listConversationMessagesPage(vfs, conv, {
      limit: DEFAULT_MESSAGE_PAGE_LIMIT,
      cursor,
      selfUserHex: alice,
    });
    pageCount += 1;
    accumulated = mergeConversationMessages(accumulated, page.messages);
    cursor = page.nextCursor;
  } while (cursor !== null);

  assert.equal(accumulated.length, totalMessages);
  assert.equal(accumulated[0].messageId, "m_0001");
  assert.equal(accumulated[totalMessages - 1].messageId, "m_0260");
  assert.equal(pageCount, 6);
});

test("mergeReactionEventsForMessages replaces refreshed messages while preserving older message reactions", () => {
  const existing = [
    {
      recordHex: "r_old",
      targetMessageId: "m_old",
      reaction: { kind: "unicode", value: "👍" },
      reactionKey: "u:👍",
      op: "add",
      authorUserHex: "aa",
      sentAtMs: 100,
    },
    {
      recordHex: "r_new_1",
      targetMessageId: "m_new",
      reaction: { kind: "unicode", value: "🔥" },
      reactionKey: "u:🔥",
      op: "add",
      authorUserHex: "aa",
      sentAtMs: 200,
    },
  ];
  const fresh = [
    {
      recordHex: "r_new_2",
      targetMessageId: "m_new",
      reaction: { kind: "unicode", value: "🔥" },
      reactionKey: "u:🔥",
      op: "remove",
      authorUserHex: "aa",
      sentAtMs: 300,
    },
  ];
  const merged = mergeReactionEventsForMessages(existing, fresh, new Set(["m_new"]));
  assert.equal(merged.length, 2);
  assert.equal(merged.find((e) => e.targetMessageId === "m_old")?.recordHex, "r_old");
  assert.equal(merged.find((e) => e.targetMessageId === "m_new")?.recordHex, "r_new_2");
});

test("buildChatThreadRows, estimateChatThreadRowHeight, and prepend anchor restoration preserve grouping and scroll position", () => {
  const self = "aa".repeat(32);
  const peer = "bb".repeat(32);
  assert.deepEqual(
    buildChatThreadRows({
      conversationId: "channel:general",
      messages: [],
      failedDrafts: [],
      selfUserHex: self,
      hasOlderMessages: true,
    }),
    [],
  );

  const msgs = [
    {
      messageId: "m1",
      recordHex: "01".repeat(32),
      authorUserHex: peer,
      sentAtMs: 10_000,
      content: { kind: "text", body: "hello", attachments: [] },
      deliveryStatus: "Delivered",
    },
    {
      messageId: "m2",
      recordHex: "02".repeat(32),
      authorUserHex: peer,
      sentAtMs: 60_000,
      content: {
        kind: "text",
        body: "",
        attachments: [{ name: "photo.png", path: "/data/Chats/general/attachments/p.png", size: 1024, imageMeta: { width: 400, height: 300 } }],
      },
      deliveryStatus: "Delivered",
    },
    {
      messageId: "m3",
      recordHex: "03".repeat(32),
      authorUserHex: self,
      sentAtMs: 70_000,
      content: {
        kind: "board",
        boardId: "b1",
        title: "Arch",
        bundlePath: "/data/Chats/general/boards/2026-01/b1",
        background: "dot",
      },
      deliveryStatus: "Pending",
    },
  ];
  const failed = [
    {
      conversationId: "channel:general",
      clientMessageId: "f1",
      body: "retry me",
      attachment: { kind: "none" },
      errorMessage: "offline",
    },
  ];

  const rows = buildChatThreadRows({
    conversationId: "channel:general",
    messages: msgs,
    failedDrafts: failed,
    selfUserHex: self,
    hasOlderMessages: true,
  });
  assert.equal(rows.length, 5);
  assert.equal(rows[0].kind, "loadOlder");
  assert.equal(rows[1].kind, "message");
  assert.equal(rows[1].isGrouped, false);
  assert.equal(rows[1].isLastInGroup, false);
  assert.equal(rows[1].clusterPos, "first");
  assert.equal(rows[2].kind, "message");
  assert.equal(rows[2].isGrouped, true);
  assert.equal(rows[2].isLastInGroup, true);
  assert.equal(rows[2].clusterPos, "last");
  assert.equal(rows[3].kind, "message");
  assert.equal(rows[3].isOwn, true);
  assert.equal(rows[3].isLastInGroup, true);
  assert.equal(rows[3].clusterPos, "single");
  assert.equal(rows[4].kind, "failed");

  // Height estimates scale reasonably by content kind
  const loadH = estimateChatThreadRowHeight(rows[0], 0, 0);
  const textH = estimateChatThreadRowHeight(rows[1], 0, 1);
  const imgH = estimateChatThreadRowHeight(rows[2], 2, 2);
  const boardH = estimateChatThreadRowHeight(rows[3], 0, 3);
  assert.ok(loadH > 0 && loadH < textH);
  assert.ok(imgH > textH);
  assert.ok(boardH > textH);

  // Prepend anchor math keeps anchor row at identical viewport offset when older rows prepend and loadOlder disappears
  const anchorKey = messageRowKey("channel:general", msgs[0]);
  const prependedMsgs = [
    {
      messageId: "m0",
      recordHex: "00".repeat(32),
      authorUserHex: peer,
      sentAtMs: 1_000,
      content: { kind: "text", body: "older", attachments: [] },
      deliveryStatus: "Delivered",
    },
    ...msgs,
  ];
  const afterRows = buildChatThreadRows({
    conversationId: "channel:general",
    messages: prependedMsgs,
    failedDrafts: failed,
    selfUserHex: self,
    hasOlderMessages: false,
  });
  const starts = [18, 98, 280, 520, 780];
  const restored = computePrependAnchorScrollTop({
    anchorKey,
    anchorOffsetWithinItem: -62,
    rows: afterRows,
    getItemStart: (idx) => starts[idx],
  });
  assert.equal(restored, 98 - 62);
  assert.equal(
    computePrependAnchorScrollTop({
      anchorKey: "missing",
      anchorOffsetWithinItem: 0,
      rows: afterRows,
      getItemStart: (idx) => starts[idx],
    }),
    null,
  );
});

test("computeNextStickState and shouldAutoLoadOlder enforce scroll stickiness and top-edge autoload invariants", () => {
  // Sticking: content growth keeps sticking
  assert.equal(
    computeNextStickState({
      scrollTop: 500,
      scrollHeight: 1500,
      clientHeight: 600,
      lastScrollTop: 500,
      wasSticking: true,
    }),
    true,
  );
  // Sticking: upward scroll beyond breakout detaches immediately
  assert.equal(
    computeNextStickState({
      scrollTop: 800,
      scrollHeight: 1500,
      clientHeight: 600,
      lastScrollTop: 900,
      wasSticking: true,
    }),
    false,
  );
  // Sticking: tiny upward jitter within breakout stays sticking
  assert.equal(
    computeNextStickState({
      scrollTop: 900 - STICK_BREAKOUT_THRESHOLD_PX,
      scrollHeight: 1500,
      clientHeight: 600,
      lastScrollTop: 900,
      wasSticking: true,
    }),
    true,
  );
  // Detached: transient shrink without downward scroll stays detached
  assert.equal(
    computeNextStickState({
      scrollTop: 600,
      scrollHeight: 1200,
      clientHeight: 600,
      lastScrollTop: 600,
      wasSticking: false,
    }),
    false,
  );
  // Detached: intentional downward scroll into re-engage margin re-attaches
  assert.equal(
    computeNextStickState({
      scrollTop: 900 - STICK_REENGAGE_THRESHOLD_PX,
      scrollHeight: 1500,
      clientHeight: 600,
      lastScrollTop: 820,
      wasSticking: false,
    }),
    true,
  );

  // Auto-load older only fires when detached, scrolling up, and within top threshold
  assert.equal(
    shouldAutoLoadOlder({
      scrollTop: AUTO_LOAD_OLDER_THRESHOLD_PX,
      lastScrollTop: 200,
      isSticking: false,
      hasOlder: true,
      loadingOlder: false,
    }),
    true,
  );
  assert.equal(
    shouldAutoLoadOlder({
      scrollTop: 0,
      lastScrollTop: 0,
      isSticking: true,
      hasOlder: true,
      loadingOlder: false,
    }),
    false,
  );
  assert.equal(
    shouldAutoLoadOlder({
      scrollTop: 40,
      lastScrollTop: 10,
      isSticking: false,
      hasOlder: true,
      loadingOlder: false,
    }),
    false,
  );
  assert.equal(
    shouldAutoLoadOlder({
      scrollTop: 40,
      lastScrollTop: 100,
      isSticking: false,
      hasOlder: true,
      loadingOlder: true,
    }),
    false,
  );
});

test("chatStore writes relative Space paths on wire (no /spaces/<hex>/ prefix) and enforces author_only monotonic CAS read receipts", async () => {
  const alice = "1a".repeat(32);
  const bob = "2b".repeat(32);
  const spaceHex = "3c".repeat(32);
  const domainHex = "4d".repeat(32);

  const vfs = createMemoryChatVfs(alice);
  const versions = new Map();
  const policies = new Map();
  let casCalls = 0;
  let injectOneConflict = true;

  const origWriteText = vfs.writeText.bind(vfs);
  vfs.writeText = async (path, text, opts) => {
    if (opts?.writePolicy) policies.set(path, opts.writePolicy);
    await origWriteText(path, text);
    versions.set(path, `v_${versions.size + 1}`);
  };
  vfs.stat = async (path) => {
    if (!vfs.files.has(path)) {
      const err = new Error(`NotFound: ${path}`);
      err.code = "NotFound";
      throw err;
    }
    return {
      path,
      kind: "File",
      size: vfs.files.get(path).byteLength,
      versionHex: versions.get(path) ?? "v_1",
    };
  };
  vfs.writeCas = async (path, content, expectedVersionHex) => {
    casCalls += 1;
    const curVer = versions.get(path);
    if (injectOneConflict) {
      injectOneConflict = false;
      const err = new Error("Conflict: concurrent receipt update");
      err.code = "Conflict";
      throw err;
    }
    assert.equal(expectedVersionHex, curVer, "CAS must pass current stat versionHex");
    const text = typeof content === "string" ? content : new TextDecoder().decode(content);
    await origWriteText(path, text);
    const nextVer = `v_cas_${casCalls}`;
    versions.set(path, nextVer);
    return nextVer;
  };

  const spaceConv = {
    conversationId: "channel:general",
    kind: "SpaceChannel",
    parentSpaceHex: spaceHex,
    rootPath: `/spaces/${spaceHex}/data/Chats/general`,
    title: "#general",
    participantUserHexes: [alice, bob],
    createdAtMs: 1,
  };
  await vfs.mkdir(spaceConv.rootPath);

  // 1. Attachment & board wire payloads MUST store conversation-relative paths, NEVER /spaces/<hex>/...
  const attMsg = await appendConversationMessage(vfs, spaceConv, {
    clientMessageId: "m_att_rel",
    body: "check file",
    attachments: [
      {
        name: "spec.pdf",
        path: `${spaceConv.rootPath}/attachments/m_att_rel_spec.pdf`,
        size: 1024,
      },
    ],
  });
  assert.equal(
    attMsg.content.attachments[0].path,
    `${spaceConv.rootPath}/attachments/m_att_rel_spec.pdf`,
  );

  const boardMsg = await appendConversationMessage(vfs, spaceConv, {
    clientMessageId: "m_board_rel",
    kind: "board",
    boardId: "b_rel",
    title: "Rel Board",
    background: "dot",
  });
  assert.ok(boardMsg.content.bundlePath.startsWith(`${spaceConv.rootPath}/boards/`));

  const rawEvents = vfs.logs.get(`${spaceConv.rootPath}/messages`) ?? [];
  assert.equal(rawEvents.length, 2);
  const wireAtt = JSON.parse(new TextDecoder().decode(rawEvents[0].body));
  const wireBoard = JSON.parse(new TextDecoder().decode(rawEvents[1].body));
  assert.equal(wireAtt.content.attachments[0].path, "attachments/m_att_rel_spec.pdf");
  assert.ok(!wireAtt.content.attachments[0].path.includes("/spaces/"));
  assert.match(wireBoard.content.bundlePath, /^boards\/\d{4}-\d{2}\/b_rel$/);
  assert.ok(!wireBoard.content.bundlePath.includes("/spaces/"));

  // Reloading from a different mount root resolves the relative wire paths seamlessly!
  const altRootConv = { ...spaceConv, rootPath: "/data/Chats/general" };
  vfs.logs.set("/data/Chats/general/messages", rawEvents);
  const reloadedAlt = await listConversationMessages(vfs, altRootConv, 50, alice);
  assert.equal(
    reloadedAlt[0].content.attachments[0].path,
    "/data/Chats/general/attachments/m_att_rel_spec.pdf",
  );
  assert.match(
    reloadedAlt[1].content.bundlePath,
    /^\/data\/Chats\/general\/boards\/\d{4}-\d{2}\/b_rel$/,
  );

  // 2. Read receipts use writePolicy: "author_only", monotonic CAS with Conflict retry,
  //    preserve unknown v1 fields, and refuse to overwrite schema_version: 2!
  const dmConv = {
    conversationId: `priv:${domainHex}`,
    kind: "Dm",
    domainHex,
    parentSpaceHex: spaceHex,
    rootPath: `/domains/${domainHex}`,
    title: "DM",
    participantUserHexes: [alice, bob],
    createdAtMs: 1,
    parentAccessBlocked: false,
    removedParticipantHexes: [],
  };
  const receiptPath = `${dmConv.rootPath}/receipts/${alice}.json`;
  await writeConversationReadReceipt(vfs, dmConv, alice, "m_10", 1000);
  assert.equal(policies.get(receiptPath), "author_only");

  // Inject an additive v1 unknown field into the persisted receipt
  const seed = JSON.parse(await vfs.readText(receiptPath));
  seed.deviceHint = "laptop";
  await origWriteText(receiptPath, JSON.stringify(seed));

  // Regression attempt (older timestamp 900 < 1000) MUST be a no-op!
  await writeConversationReadReceipt(vfs, dmConv, alice, "m_09", 900);
  assert.equal(casCalls, 0, "regressing watermark must not trigger writeCas");
  assert.equal(JSON.parse(await vfs.readText(receiptPath)).upToMessageId, "m_10");

  // Forward advance triggers CAS, retries once after Conflict, and preserves unknown v1 field
  await writeConversationReadReceipt(vfs, dmConv, alice, "m_20", 2000);
  assert.equal(casCalls, 2, "must retry CAS after Conflict");
  const updated = JSON.parse(await vfs.readText(receiptPath));
  assert.equal(updated.schema_version, 1);
  assert.equal(updated.upToMessageId, "m_20");
  assert.equal(updated.upToSentAtMs, 2000);
  assert.equal(updated.deviceHint, "laptop");

  // schema_version: 2 receipt MUST fail closed and NEVER be overwritten
  const v2Receipt = JSON.stringify({
    schema_version: 2,
    userHex: alice,
    upToMessageId: "m_99",
    upToSentAtMs: 9999,
    updatedAtMs: 9999,
  });
  await origWriteText(receiptPath, v2Receipt);
  await assert.rejects(
    () => writeConversationReadReceipt(vfs, dmConv, alice, "m_100", 10000),
    (err) => err && err.code === "StorageVersionTooNew",
  );
  assert.equal(await vfs.readText(receiptPath), v2Receipt);
});

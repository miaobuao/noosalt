import assert from "node:assert/strict";
import { test } from "node:test";
import { collectTransferables } from "../../../../packages/sdk/src/transferables.ts";
import {
  DEFAULT_MESSAGE_PAGE_LIMIT,
  MAX_MESSAGE_PAGE_LIMIT,
  MAX_REPLY_EXCERPT_CHARS,
  applyMentionSelection,
  buildMessageReplyRef,
  canEditMessage,
  canRedactMessage,
  clampMessageLimit,
  computeConversationActivitySummary,
  countUnreadMessages,
  detectActiveMentionQuery,
  extractMentionedUserHexes,
  filterConversationsByQuery,
  filterMentionCandidates,
  findExistingUnblockedDm,
  findLatestPeerMessage,
  findMatchingMessageIds,
  findOwnReactionEvent,
  formatByteSize,
  formatConversationListTime,
  formatDateDividerLabel,
  formatMessagePreviewText,
  formatReactionMonthBucket,
  generateClientMessageId,
  groupConversations,
  localCalendarDayKey,
  mergeConversationMessage,
  mergeConversationMessages,
  mergeReactionEventsForMessages,
  pruneExpiredTyping,
  reactionShardPath,
  reduceMessageReactions,
  reactionTokenKey,
  resolveConversationDisplayTitle,
  resolveEffectiveDeliveryStatus,
  sanitizeMessageReplyRef,
  sanitizeReactionToken,
  shortHex,
  slugifyChannelName,
  sortMessagesChronologically,
  splitSearchHighlight,
  tokenizeMessageBody,
} from "../src/chatModel.ts";
import {
  READ_WATERMARKS_PATH,
  appendConversationMessage,
  createPrivateConversation,
  createSpaceChannel,
  editConversationMessage,
  listAllConversations,
  listConversationMessages,
  listConversationMessagesPage,
  listDirectMessageSpaces,
  listReactionsForMessages,
  loadLocalReadWatermarks,
  readConversationReceipts,
  redactConversationMessage,
  saveLocalReadWatermark,
  upsertConversationReaction,
  writeConversationReadReceipt,
} from "../src/chatStore.ts";
import { chatEn } from "../src/locales/en.ts";
import { chatZh } from "../src/locales/zh.ts";
import {
  streamReadAttachmentBytes,
  streamSaveAttachment,
  streamUploadAttachment,
  streamUploadDraftAttachment,
} from "../src/chatTransfer.ts";
import { createOnDemandAvatarHydrator } from "../src/avatarHydrator.ts";
import {
  LARGE_GROUP_MEMBER_THRESHOLD,
  buildChatRouteRef,
  emitChatNotificationHints,
  planChatNotificationHints,
} from "../src/chatNotifications.ts";
import { classifyChatFsWatchEvent } from "../src/chatWatch.ts";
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
  MAX_PENDING_ATTACHMENTS,
  commitOutgoingSendIntent,
  conversationDraftKey,
  deleteComposerDraft,
  deleteFailedDraft,
  draftAttachmentName,
  failedDraftMatchesConversation,
  hasDraftContent,
  loadAllPersistedDrafts,
  normalizeDraftAttachments,
  readPersistedDraftAttachment,
  readPersistedDraftAttachmentBytes,
  saveComposerDraft,
  saveFailedDraft,
  withDraftAttachments,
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

function createMemoryChatFs(authorUserHex = "aa".repeat(32)) {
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
    log: {
      async create(path) {
        if (!logs.has(path)) logs.set(path, []);
      },
      async append(path, content) {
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
      async mutate(path, ownerHex, nonceHex, parentRecordHexes, op) {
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
      async read(path, opts = {}) {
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
    },
  };
}

test("pure user-space chatStore manages Space channels, child-domain DMs/groups, AppendLog messages, and receipts", async () => {
  const alice = "aa".repeat(32);
  const bob = "bb".repeat(32);
  const spaceHex = "11".repeat(32);
  const fs = createMemoryChatFs(alice);
  const childDomains = new Map();
  let childSeq = 1;

  const domainsConn = {
    serviceId: "kernel.domains.children.manage@1",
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
        fs.dirs.add(mountPoint);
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
    fs,
    domainsConn,
    spaceHex,
    canWriteSpace: true,
    members,
  });
  assert.equal(initial.length, 1);
  assert.equal(initial[0].conversationId, "channel:general");

  // Create custom Space channel & append message to AppendLog
  const eng = await createSpaceChannel({
    fs,
    spaceHex,
    rawTitle: "engineering",
    members,
  });
  assert.equal(eng.conversationId, "channel:engineering");
  const sent = await appendConversationMessage(fs, eng, {
    clientMessageId: "m_eng_1",
    body: "hello pure user-space chat",
  });
  assert.equal(sent.messageId, "m_eng_1");
  const engMsgs = await listConversationMessages(fs, eng, 50);
  assert.equal(engMsgs.length, 1);
  assert.equal(engMsgs[0].content.kind, "text");
  assert.equal(engMsgs[0].content.body, "hello pure user-space chat");

  // Create private child-domain DM & write read receipt
  const dm = await createPrivateConversation({
    fs,
    domainsConn,
    spaceHex,
    kind: "Dm",
    participantUserHexes: [bob],
  });
  assert.equal(dm.kind, "Dm");
  assert.ok(dm.rootPath.startsWith("/domains/"));
  await appendConversationMessage(fs, dm, {
    clientMessageId: "m_dm_1",
    body: "secret dm",
  });
  await writeConversationReadReceipt(fs, dm, bob, "m_dm_1", 12345);
  const receipts = await readConversationReceipts(fs, dm);
  assert.equal(receipts.read.length, 1);
  assert.equal(receipts.read[0].userHex, bob);
  assert.equal(receipts.read[0].upToMessageId, "m_dm_1");

  const reloaded = await listAllConversations({
    fs,
    domainsConn,
    spaceHex,
    canWriteSpace: true,
    members,
  });
  assert.equal(reloaded.length, 3);
});

test("listDirectMessageSpaces aggregates 2-member Root Spaces as sovereign 1:1 DMs", async () => {
  const fs = createMemoryChatFs();
  const alice = "1".repeat(64);
  const bob = "2".repeat(64);
  const carol = "3".repeat(64);
  const personalHex = "a".repeat(64);
  const dmSpaceHex = "b".repeat(64);
  const teamSpaceHex = "c".repeat(64);

  const dmSpaces = await listDirectMessageSpaces({
    fs,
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
  const fs = createMemoryChatFs();
  const dmId = "priv:deadbeef0000111122223333444455556666777788889999aaaabbbbccccdddd";
  const channelId = "channel:general";

  const initial = await loadAllPersistedDrafts(fs);
  assert.deepEqual(initial, { composerByConv: {}, failedDrafts: [] });

  const privateBytes = new Uint8Array(25);
  for (let i = 0; i < privateBytes.length; i += 1) privateBytes[i] = i + 1;

  await saveComposerDraft(
    fs,
    dmId,
    {
      text: "top secret dm text",
      attachment: { kind: "ready", file: { name: "confidential.bin", bytes: privateBytes } },
    },
    10,
  );
  await saveComposerDraft(fs, channelId, { text: "public hello", attachment: { kind: "none" } }, 10);

  let bootReadBytesCalls = 0;
  const origReadBytes = fs.readBytes.bind(fs);
  const trackingFs = {
    ...fs,
    async readBytes(path) {
      bootReadBytesCalls += 1;
      return origReadBytes(path);
    },
  };
  const reloaded = await loadAllPersistedDrafts(trackingFs);
  assert.equal(bootReadBytesCalls, 0);
  assert.equal(reloaded.composerByConv[dmId]?.text, "top secret dm text");
  assert.equal(reloaded.composerByConv[dmId]?.attachment.kind, "persisted");
  assert.equal(reloaded.composerByConv[dmId]?.attachment.ref.name, "confidential.bin");
  assert.equal(reloaded.composerByConv[dmId]?.attachment.ref.size, privateBytes.byteLength);
  const materialized = await readPersistedDraftAttachment(
    fs,
    reloaded.composerByConv[dmId].attachment,
  );
  assert.equal(materialized.kind, "ready");
  assert.deepEqual(materialized.file.bytes, privateBytes);
  assert.equal(reloaded.composerByConv[channelId]?.text, "public hello");
  assert.equal(hasDraftContent(reloaded.composerByConv[dmId]), true);
  assert.equal(hasDraftContent({ text: "   ", attachment: { kind: "none" } }), false);

  await saveComposerDraft(fs, dmId, { text: "text only now", attachment: { kind: "none" } }, 10);
  assert.equal(
    Array.from(fs.files.keys()).some((k) => k.includes(".part.")),
    false,
  );

  await deleteComposerDraft(fs, dmId);
  const afterSend = await loadAllPersistedDrafts(fs);
  assert.equal(afterSend.composerByConv[dmId], undefined);
  assert.equal(afterSend.composerByConv[channelId]?.text, "public hello");
});

test("draftStore persists failed outgoing drafts with attachments, reconciles interrupted send transitions, and flags corrupt attachments", async () => {
  const baseFs = createMemoryChatFs();
  const convId = "priv:recovery_boundaries";
  const origBytes = new Uint8Array([1, 2, 3, 4]);
  await saveComposerDraft(
    baseFs,
    convId,
    { text: "v1", attachment: { kind: "ready", file: { name: "v1.bin", bytes: origBytes } } },
    2,
  );
  await baseFs.writeText(`${DRAFTS_DIR}/d_corrupt.json`, "{not valid json");
  await commitOutgoingSendIntent(
    {
      ...baseFs,
      async remove(path) {
        if (path.includes("/d_")) throw new Error("crash before composer delete");
        return baseFs.remove(path);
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
    baseFs,
    {
      conversationId: convId,
      clientMessageId: "m_crash_window_1",
      body: "v1",
      attachment: { kind: "ready", file: { name: "v1.bin", bytes: origBytes } },
      errorMessage: "",
    },
    2,
  );
  const failedChunkKey = Array.from(baseFs.files.keys()).find(
    (k) => k.includes(".part.0"),
  );
  assert.ok(failedChunkKey);
  baseFs.files.delete(failedChunkKey);
  const corrupted = await loadAllPersistedDrafts(baseFs);
  assert.deepEqual(corrupted.failedDrafts[0]?.attachment, {
    kind: "corrupt",
    name: "v1.bin",
  });
  await deleteFailedDraft(baseFs, "m_crash_window_1");
});

test("streamUploadAttachment and streamSaveAttachment stream over generic FS with chunking, 0-byte payloads, cancellation, and error abort cleanup", async () => {
  const files = new Map();
  const writeSessions = new Map();
  const readHandles = new Map();
  const calls = [];
  let seq = 1;
  let failAtUploadOffset = null;
  let cancelSaveDialog = false;
  let failSaveWriteOffset = null;

  const fs = {
    async mkdir(path) {
      calls.push({ method: "fs.mkdir", params: { path } });
    },
    async beginWrite(path, opts) {
      calls.push({ method: "fs.beginWrite", params: { path }, hasSignal: Boolean(opts?.signal) });
      const sessionId = `fsw_${seq++}`;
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
      calls.push({ method: "fs.writeChunk", params: { sessionId, offset, len: data.byteLength } });
      if (failAtUploadOffset !== null && offset === failAtUploadOffset) {
        throw new Error("chunk write failed");
      }
      const sess = writeSessions.get(sessionId);
      if (failSaveWriteOffset !== null && sess.path.startsWith("/open/save_") && offset === failSaveWriteOffset) {
        throw new Error("save chunk failed");
      }
      assert.equal(offset, sess.total);
      sess.chunks.push(new Uint8Array(data));
      sess.total += data.byteLength;
      return { sessionId, receivedBytes: sess.total };
    },
    async commitWrite(sessionId) {
      calls.push({ method: "fs.commitWrite", params: { sessionId } });
      const sess = writeSessions.get(sessionId);
      writeSessions.delete(sessionId);
      const out = new Uint8Array(sess.total);
      let p = 0;
      for (const c of sess.chunks) {
        out.set(c, p);
        p += c.byteLength;
      }
      files.set(sess.path, out);
      if (sess.path.startsWith("/open/save_")) {
        savedFiles.set(sess.path.slice("/open/save_".length), out);
      }
      return "ver_1";
    },
    async abortWrite(sessionId, opts) {
      calls.push({ method: "fs.abortWrite", params: { sessionId }, hasSignal: Boolean(opts?.signal) });
      writeSessions.delete(sessionId);
    },
    async open(path) {
      calls.push({ method: "fs.open", params: { path } });
      const h = seq++;
      readHandles.set(h, files.get(path) ?? new Uint8Array(0));
      return h;
    },
    async readRange(handleId, offset, len) {
      calls.push({ method: "fs.readRange", params: { handleId, offset, len } });
      const bytes = readHandles.get(handleId);
      const end = Math.min(bytes.byteLength, offset + len);
      return {
        data: bytes.slice(offset, end),
        totalSize: bytes.byteLength,
        eof: end >= bytes.byteLength,
      };
    },
    async close(handleId) {
      calls.push({ method: "fs.close", params: { handleId } });
      readHandles.delete(handleId);
    },
  };

  const savedFiles = new Map();
  const portal = {
    async pick(opts) {
      calls.push({ method: "portal.pick", params: { intent: opts?.intent, suggestedName: opts?.suggestedName } });
      if (cancelSaveDialog) return [];
      const suggested = opts?.suggestedName || "out.bin";
      return [
        {
          handleId: `save_${suggested}`,
          kind: "file",
          path: `/open/save_${suggested}`,
          displayName: suggested,
          writable: true,
          persistent: false,
          spaceHex: null,
          size: null,
        },
      ];
    },
  };

  // 1. Multi-chunk upload & download preserving caller buffer across transferables
  const payload = new Uint8Array([10, 20, 30, 40, 50, 60, 70]);
  assert.equal(collectTransferables({ data: payload }).length, 1);
  const upRef = await streamUploadAttachment(fs, "/data/Chats/general", "m1", {
    name: "multi.bin",
    bytes: payload,
  });
  assert.equal(upRef.size, 7);
  assert.equal(payload.byteLength, 7);
  const savedTarget = await streamSaveAttachment(fs, portal, {
    path: upRef.path,
    fileName: "multi.bin",
    expectedSize: upRef.size,
  });
  assert.equal(savedTarget?.displayName, "multi.bin");
  assert.deepEqual(Array.from(savedFiles.get("multi.bin")), Array.from(payload));

  // 2. 0-byte upload & download (0 chunk calls)
  calls.length = 0;
  const zeroRef = await streamUploadAttachment(fs, "/data/Chats/general", "m2", {
    name: "empty.bin",
    bytes: new Uint8Array(0),
  });
  assert.equal(zeroRef.size, 0);
  assert.equal(calls.some((c) => c.method === "fs.writeChunk"), false);
  await streamSaveAttachment(fs, portal, {
    path: zeroRef.path,
    fileName: "empty.bin",
    expectedSize: 0,
  });
  assert.equal(calls.some((c) => c.method === "fs.writeChunk"), false);
  assert.deepEqual(Array.from(savedFiles.get("empty.bin")), []);

  // 3. Cancelled Save-As dialog returns null without opening FS file
  calls.length = 0;
  cancelSaveDialog = true;
  const cancelledRes = await streamSaveAttachment(fs, portal, {
    path: upRef.path,
    fileName: "ignored.bin",
  });
  assert.equal(cancelledRes, null);
  assert.equal(calls.some((c) => c.method === "fs.open"), false);
  cancelSaveDialog = false;

  // 4. Mid-upload error and mid-save error trigger abort RPCs
  calls.length = 0;
  failAtUploadOffset = 3;
  await assert.rejects(
    streamUploadAttachment(fs, "/data/Chats/general", "m3", { name: "bad.bin", bytes: payload }),
    /chunk write failed/,
  );
  assert.equal(calls.some((c) => c.method === "fs.abortWrite"), true);
  failAtUploadOffset = null;

  calls.length = 0;
  failSaveWriteOffset = 3;
  await assert.rejects(
    streamSaveAttachment(fs, portal, { path: upRef.path, fileName: "bad_save.bin" }),
    /save chunk failed/,
  );
  assert.equal(calls.some((c) => c.method === "fs.abortWrite"), true);
  failSaveWriteOffset = null;

  // 5. AbortSignal cancellation calls abort without passing aborted signal
  calls.length = 0;
  const ac = new AbortController();
  const origWriteChunk = fs.writeChunk.bind(fs);
  fs.writeChunk = async (sid, off, data, opts) => {
    const out = await origWriteChunk(sid, off, data, opts);
    ac.abort();
    return out;
  };
  await assert.rejects(
    streamUploadAttachment(fs, "/data/Chats/general", "m4", { name: "abort.bin", bytes: payload }, { signal: ac.signal }),
    (err) => err.code === "Cancelled",
  );
  const abortCall = calls.find((c) => c.method === "fs.abortWrite");
  assert.ok(abortCall);
  assert.equal(abortCall.hasSignal, false);

  // 6. Reject attachment path traversal / cross-directory paths fail-closed
  await assert.rejects(
    streamSaveAttachment(fs, portal, {
      path: "/space/secret.txt",
      fileName: "secret.txt",
      conversationRootPath: "/data/Chats/general",
    }),
    (err) => err.code === "PermissionDenied",
  );
  await assert.rejects(
    streamSaveAttachment(fs, portal, {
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
  const fs = createMemoryChatFs(alice);
  let mountCalls = 0;
  const childHex = "cc".repeat(32);
  const childMount = `/domains/${childHex}`;
  fs.dirs.add(childMount);

  const domainsConn = {
    serviceId: "kernel.domains.children.manage@1",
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
  const first = await listAllConversations({ fs, domainsConn, spaceHex, canWriteSpace: true, members });
  await listAllConversations({ fs, domainsConn, spaceHex, canWriteSpace: true, members });
  assert.equal(mountCalls, 1);

  // createSpaceChannel must not overwrite existing channel metadata
  const created = await createSpaceChannel({ fs, spaceHex, rawTitle: "#Ops Team", members });
  const duplicate = await createSpaceChannel({ fs, spaceHex, rawTitle: "#Ops-Team-Overwrite", members });

  // D7: Space channel meta.json forging `conversationId: "priv:<dm>"` MUST NOT hijack DM ID!
  await fs.mkdir("/data/Chats/spoof");
  await fs.writeText(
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
    fs,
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
  const recreateSpoof = await createSpaceChannel({ fs, spaceHex, rawTitle: "spoof", members });
  assert.equal(recreateSpoof.conversationId, "channel:spoof");
  assert.equal(created.conversationId, "channel:ops-team");
  assert.equal(duplicate.conversationId, "channel:ops-team-overwrite");
  const sameSlug = await createSpaceChannel({ fs, spaceHex, rawTitle: "ops team", members });
  assert.equal(sameSlug.title, "#Ops Team");
  assert.equal(sameSlug.createdAtMs, created.createdAtMs);

  // Untrusted message attachments escaping attachments/<file> (including absolute /spaces/... paths!) must be stripped
  const dm = first.find((c) => c.domainHex === childHex);
  assert.ok(dm);
  await fs.log.create(`${dm.rootPath}/messages`);
  await fs.log.append(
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
  await fs.log.append(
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
  const msgs = await listConversationMessages(fs, dm, 50, alice);
  assert.equal(msgs.length, 1);
  assert.equal(msgs[0].deliveryStatus, "Pending");
  assert.equal(msgs[0].content.kind, "text");
  assert.deepEqual(
    msgs[0].content.attachments.map((a) => a.name),
    ["ok.txt"],
  );

  // Valid board message creates sharded bundle directory + ops log and reloads cleanly
  const boardMsg = await appendConversationMessage(fs, dm, {
    clientMessageId: "m_board_1",
    kind: "board",
    boardId: "b_sprint",
    title: "Sprint Sketch",
    background: "grid",
  });
  assert.equal(boardMsg.content.kind, "board");
  assert.equal(boardMsg.content.boardId, "b_sprint");
  assert.equal(boardMsg.content.background, "grid");
  assert.ok(fs.logs.has(`${boardMsg.content.bundlePath}/ops`));
  const reloadedWithBoard = await listConversationMessages(fs, dm, 50, alice);
  assert.equal(reloadedWithBoard.length, 2);
  assert.equal(reloadedWithBoard[1].content.kind, "board");
  assert.equal(reloadedWithBoard[1].content.title, "Sprint Sketch");

  // Forged receipt where filename does not match userHex must be rejected
  await fs.mkdir(`${dm.rootPath}/receipts`);
  await fs.writeText(
    `${dm.rootPath}/receipts/${alice}.json`,
    JSON.stringify({
      schema_version: 1,
      userHex: bob,
      upToMessageId: "m_evil",
      upToSentAtMs: 1000,
      updatedAtMs: 1001,
    }),
  );
  const receipts = await readConversationReceipts(fs, dm);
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
  const fs = createMemoryChatFs(bob);
  const dmMount = `/domains/${dmHex}`;
  const groupMount = `/domains/${groupHex}`;
  fs.dirs.add(dmMount);
  fs.dirs.add(groupMount);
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
  await fs.log.create(`${dmMount}/messages`);
  const farFuture = Date.now() + 365 * 24 * 60 * 60 * 1000;
  await fs.log.append(
    `${dmMount}/messages`,
    JSON.stringify({
      schema_version: 1,
      messageId: "m_future",
      sentAtMs: farFuture,
      content: { kind: "text", body: "future clock attack" },
    }),
  );
  const msgs = await listConversationMessages(fs, dmConv, 50, alice);
  assert.equal(msgs.length, 1);
  assert.ok(
    msgs[0].sentAtMs <= Date.now() + 6 * 60 * 1000,
    `far-future sentAtMs must be clamped, got ${msgs[0].sentAtMs}`,
  );

  // 3. Receipt with mismatched creatorUserHex is rejected even if filename == userHex
  const origReaddir = fs.readdir.bind(fs);
  fs.readdir = async (path) => {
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
  await fs.mkdir(`${dmMount}/receipts`);
  await fs.writeText(
    `${dmMount}/receipts/${bob}.json`,
    JSON.stringify({
      schema_version: 1,
      userHex: bob,
      upToMessageId: "m_future",
      upToSentAtMs: 1000,
      updatedAtMs: 1001,
    }),
  );
  const spoofedReceipts = await readConversationReceipts(fs, dmConv);
  assert.equal(
    spoofedReceipts.read.length,
    0,
    "receipt created by Alice under Bob's filename must be rejected",
  );

  // 4. Group (>2 participants) with spoofed meta.kind="Dm" stays "PrivateGroup",
  //    and 2-person DM with non-owner meta.json creator ignores spoofed meta.kind="PrivateGroup"
  await fs.writeText(
    `${groupMount}/meta.json`,
    JSON.stringify({ schema_version: 1, conversationId: `priv:${groupHex}`, kind: "Dm", title: "Team", createdAtMs: 10 }),
  );
  await fs.writeText(
    `${dmMount}/meta.json`,
    JSON.stringify({ schema_version: 1, conversationId: `priv:${dmHex}`, kind: "PrivateGroup", title: "DM", createdAtMs: 10 }),
  );
  const domainsConn = {
    serviceId: "kernel.domains.children.manage@1",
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
    fs,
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
  const fs = createMemoryChatFs(alice);
  const conv = {
    conversationId: "channel:general",
    kind: "SpaceChannel",
    parentSpaceHex: "11".repeat(32),
    rootPath: "/data/Chats/general",
    title: "#general",
    participantUserHexes: [alice, bob],
    createdAtMs: 1,
  };
  await fs.mkdir("/data/Chats/general");

  const oldMsg = { messageId: "m_old_2023", sentAtMs: Date.UTC(2023, 4, 15, 10, 0, 0) };
  const newMsg = { messageId: "m_new_2026", sentAtMs: Date.UTC(2026, 10, 27, 4, 0, 0) };
  assert.equal(formatReactionMonthBucket(oldMsg.sentAtMs), "2023-05");
  assert.equal(
    reactionShardPath(conv.rootPath, oldMsg.sentAtMs, oldMsg.messageId),
    "/data/Chats/general/reactions/2023-05/m_old_2023",
  );
  assert.equal(reactionShardPath(conv.rootPath, oldMsg.sentAtMs, "../escape"), null);

  // Missing reactions shards return empty array without creating dirs
  assert.deepEqual(await listReactionsForMessages(fs, conv, [oldMsg, newMsg]), []);

  // Upsert unicode and custom reactions on separate month shards
  const thumbsUp = { kind: "unicode", value: "👍" };
  const fire = { kind: "unicode", value: "🔥" };
  const customParrot = {
    kind: "custom",
    id: "party-parrot",
    label: ":party-parrot:",
    assetPath: "/spaces/1111/data/emojis/party-parrot.webp",
  };
  const r1 = await upsertConversationReaction(fs, conv, {
    targetMessage: oldMsg,
    reaction: thumbsUp,
    op: "add",
    selfUserHex: alice,
  });
  const r2 = await upsertConversationReaction(fs, conv, {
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
  const r1Removed = await upsertConversationReaction(fs, conv, {
    targetMessage: oldMsg,
    reaction: thumbsUp,
    op: "remove",
    selfUserHex: alice,
    existingEvent: r1,
  });
  assert.equal(r1Removed.subkeyNonceHex, r1.subkeyNonceHex);
  const r1ReAdded = await upsertConversationReaction(fs, conv, {
    targetMessage: oldMsg,
    reaction: thumbsUp,
    op: "add",
    selfUserHex: alice,
    existingEvent: r1Removed,
  });
  assert.equal(r1ReAdded.subkeyNonceHex, r1.subkeyNonceHex);

  // Even a stale-parent Conflict on mutateLog auto-refreshes and retries cleanly in-place!
  const r1Recovered = await upsertConversationReaction(fs, conv, {
    targetMessage: oldMsg,
    reaction: thumbsUp,
    op: "add",
    selfUserHex: alice,
    existingEvent: { ...r1, activeRecordHexes: ["stale_parent_hex"] },
  });
  assert.equal(r1Recovered.subkeyNonceHex, r1.subkeyNonceHex);

  const oldShardLog = fs.logs.get("/data/Chats/general/reactions/2023-05/m_old_2023");
  assert.equal(
    oldShardLog?.length,
    2,
    "Repeated toggles must mutate in place so only 2 subkeys (👍 + custom) exist in shard",
  );

  // High-volume reactions on newMsg (2026-11) NEVER evict oldMsg (2023-05) reactions!
  await upsertConversationReaction(fs, conv, {
    targetMessage: newMsg,
    reaction: fire,
    op: "add",
    selfUserHex: alice,
  });
  const oldLoaded = await listReactionsForMessages(fs, conv, [oldMsg]);
  assert.equal(oldLoaded.length, 2);
  assert.ok(findOwnReactionEvent(oldLoaded, oldMsg.messageId, "u:👍", alice));

  const bothLoaded = await listReactionsForMessages(fs, conv, [oldMsg, newMsg]);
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
  const fs = {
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
  const uploaded = await streamUploadAttachment(fs, "/data/Chats/general", "m_wav", {
    name: "voice-20261127-111605.wav",
    bytes: wavBytes,
  });
  assert.ok(uploaded.audioMeta);
  assert.equal(uploaded.audioMeta.durationMs, 500);
  assert.equal(uploaded.audioMeta.peaks.length, 48);

  const readBack = await streamReadAttachmentBytes(fs, {
    path: uploaded.path,
    conversationRootPath: "/data/Chats/general",
  });
  assert.deepEqual(Array.from(readBack), Array.from(wavBytes));

  await assert.rejects(
    streamReadAttachmentBytes(fs, {
      path: uploaded.path,
      conversationRootPath: "/data/Chats/general",
      maxBytes: 100,
    }),
    (err) => err.code === "InvalidInput",
  );
  await assert.rejects(
    streamReadAttachmentBytes(fs, {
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
  const uploadFs = {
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
    uploadFs,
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
  const fs = createMemoryChatFs(alice);
  const conv = {
    conversationId: "channel:general",
    kind: "SpaceChannel",
    parentSpaceHex: "11".repeat(32),
    rootPath: "/data/Chats/general",
    title: "#general",
    participantUserHexes: [alice],
    createdAtMs: 100,
  };
  await fs.mkdir(conv.rootPath);
  await appendConversationMessage(fs, conv, {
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
  const loaded = await listConversationMessages(fs, conv, 20, alice);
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
  const fs = createMemoryChatFs(alice);
  const domainsConn = {
    serviceId: "kernel.domains.children.manage@1",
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
    fs,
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
    fs,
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
  const guardedFs = {
    ...fs,
    async readText(path) {
      if (path.endsWith("/general/meta.json")) {
        throw new Error("PermissionDenied: transient read failure");
      }
      return fs.readText(path);
    },
    async writeText(path, text) {
      writeCount += 1;
      return fs.writeText(path, text);
    },
  };
  await listAllConversations({
    fs: guardedFs,
    domainsConn,
    spaceHex,
    canWriteSpace: true,
    members,
    defaultChannelTitle: "#general",
  });
  assert.equal(writeCount, 0);
  const storedMeta = JSON.parse(await fs.readText("/data/Chats/general/meta.json"));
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
  const fs = createMemoryChatFs(alice);
  const conv = {
    conversationId: "channel:general",
    kind: "SpaceChannel",
    parentSpaceHex: "11".repeat(32),
    rootPath: "/data/Chats/general",
    title: "#general",
    participantUserHexes: [alice],
    createdAtMs: 1,
  };
  await fs.log.create(`${conv.rootPath}/messages`);

  const totalMessages = 260;
  for (let i = 1; i <= totalMessages; i += 1) {
    const payload = JSON.stringify({
      schema_version: 1,
      messageId: `m_${String(i).padStart(4, "0")}`,
      sentAtMs: 1_700_000_000_000 + i * 1000,
      content: { kind: "text", body: `message #${i}` },
    });
    await fs.log.append(`${conv.rootPath}/messages`, payload);
    // Insert a full page of redacted entries right between m_0060 and m_0061
    if (i === 60) {
      for (let r = 0; r < 50; r += 1) {
        const ev = await fs.log.append(`${conv.rootPath}/messages`, "to-redact");
        await fs.log.mutate(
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
    const page = await listConversationMessagesPage(fs, conv, {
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

  const fs = createMemoryChatFs(alice);
  const versions = new Map();
  const policies = new Map();
  let casCalls = 0;
  let injectOneConflict = true;

  const origWriteText = fs.writeText.bind(fs);
  fs.writeText = async (path, text, opts) => {
    if (opts?.writePolicy) policies.set(path, opts.writePolicy);
    await origWriteText(path, text);
    versions.set(path, `v_${versions.size + 1}`);
  };
  fs.stat = async (path) => {
    if (!fs.files.has(path)) {
      const err = new Error(`NotFound: ${path}`);
      err.code = "NotFound";
      throw err;
    }
    return {
      path,
      kind: "File",
      size: fs.files.get(path).byteLength,
      versionHex: versions.get(path) ?? "v_1",
    };
  };
  fs.versions = {
    writeCas: async (path, content, expectedVersionHex) => {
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
    },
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
  await fs.mkdir(spaceConv.rootPath);

  // 1. Attachment & board wire payloads MUST store conversation-relative paths, NEVER /spaces/<hex>/...
  const attMsg = await appendConversationMessage(fs, spaceConv, {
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

  const boardMsg = await appendConversationMessage(fs, spaceConv, {
    clientMessageId: "m_board_rel",
    kind: "board",
    boardId: "b_rel",
    title: "Rel Board",
    background: "dot",
  });
  assert.ok(boardMsg.content.bundlePath.startsWith(`${spaceConv.rootPath}/boards/`));

  const rawEvents = fs.logs.get(`${spaceConv.rootPath}/messages`) ?? [];
  assert.equal(rawEvents.length, 2);
  const wireAtt = JSON.parse(new TextDecoder().decode(rawEvents[0].body));
  const wireBoard = JSON.parse(new TextDecoder().decode(rawEvents[1].body));
  assert.equal(wireAtt.content.attachments[0].path, "attachments/m_att_rel_spec.pdf");
  assert.ok(!wireAtt.content.attachments[0].path.includes("/spaces/"));
  assert.match(wireBoard.content.bundlePath, /^boards\/\d{4}-\d{2}\/b_rel$/);
  assert.ok(!wireBoard.content.bundlePath.includes("/spaces/"));

  // Reloading from a different mount root resolves the relative wire paths seamlessly!
  const altRootConv = { ...spaceConv, rootPath: "/data/Chats/general" };
  fs.logs.set("/data/Chats/general/messages", rawEvents);
  const reloadedAlt = await listConversationMessages(fs, altRootConv, 50, alice);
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
  await writeConversationReadReceipt(fs, dmConv, alice, "m_10", 1000);
  assert.equal(policies.get(receiptPath), "author_only");

  // Inject an additive v1 unknown field into the persisted receipt
  const seed = JSON.parse(await fs.readText(receiptPath));
  seed.deviceHint = "laptop";
  await origWriteText(receiptPath, JSON.stringify(seed));

  // Regression attempt (older timestamp 900 < 1000) MUST be a no-op!
  await writeConversationReadReceipt(fs, dmConv, alice, "m_09", 900);
  assert.equal(casCalls, 0, "regressing watermark must not trigger writeCas");
  assert.equal(JSON.parse(await fs.readText(receiptPath)).upToMessageId, "m_10");

  // Forward advance triggers CAS, retries once after Conflict, and preserves unknown v1 field
  await writeConversationReadReceipt(fs, dmConv, alice, "m_20", 2000);
  assert.equal(casCalls, 2, "must retry CAS after Conflict");
  const updated = JSON.parse(await fs.readText(receiptPath));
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
    () => writeConversationReadReceipt(fs, dmConv, alice, "m_100", 10000),
    (err) => err && err.code === "StorageVersionTooNew",
  );
  assert.equal(await fs.readText(receiptPath), v2Receipt);
});

test("chatEn and chatZh export identical top-level locale keys", () => {
  const enKeys = Object.keys(chatEn).sort();
  const zhKeys = Object.keys(chatZh).sort();
  assert.deepEqual(enKeys, zhKeys);
});

test("editConversationMessage and redactConversationMessage enforce permissions, preserve reply/attachments, and retry once on Conflict", async () => {
  const alice = "aa".repeat(32);
  const bob = "bb".repeat(32);
  const spaceHex = "11".repeat(32);
  const fs = createMemoryChatFs(alice);
  const conv = {
    conversationId: "channel:general",
    kind: "SpaceChannel",
    parentSpaceHex: spaceHex,
    rootPath: `/spaces/${spaceHex}/data/Chats/general`,
    title: "#general",
    participantUserHexes: [alice, bob],
    createdAtMs: 1,
  };
  await fs.mkdir(conv.rootPath);

  const replyRef = {
    messageId: "m_orig_0",
    authorUserHex: bob,
    excerpt: "Please check the architecture notes",
  };
  const sent = await appendConversationMessage(fs, conv, {
    clientMessageId: "m_edit_1",
    body: "Initial draft",
    replyTo: replyRef,
    mentions: [bob],
    attachments: [
      {
        name: "diagram.png",
        path: `${conv.rootPath}/attachments/m_edit_1_diagram.png`,
        size: 512,
      },
    ],
  });
  assert.ok(sent.subkeyOwnerHex && sent.subkeyNonceHex);
  assert.equal(sent.activeRecordHexes?.length, 1);
  assert.deepEqual(sent.replyTo, replyRef);
  assert.deepEqual(sent.mentions, [bob]);

  // Permission checks
  assert.equal(canEditMessage(sent, alice), true);
  assert.equal(canEditMessage(sent, bob), false);
  assert.equal(canRedactMessage(sent, alice, false), true);
  assert.equal(canRedactMessage(sent, bob, false), false);
  assert.equal(canRedactMessage(sent, bob, true), true);

  await assert.rejects(
    () =>
      editConversationMessage(fs, conv, {
        targetMessage: sent,
        body: "Hijacked edit",
        selfUserHex: bob,
      }),
    (err) => err && err.code === "PermissionDenied",
  );

  // Author edits own message cleanly
  const edited1 = await editConversationMessage(fs, conv, {
    targetMessage: sent,
    body: "Revised draft with @Bob",
    selfUserHex: alice,
    mentions: [bob],
  });
  assert.equal(edited1.messageId, "m_edit_1");
  assert.equal(edited1.sentAtMs, sent.sentAtMs);
  assert.ok(typeof edited1.editedAtMs === "number" && edited1.editedAtMs >= sent.sentAtMs);
  assert.equal(edited1.content.kind, "text");
  assert.equal(edited1.content.body, "Revised draft with @Bob");
  assert.deepEqual(edited1.replyTo, replyRef);
  assert.equal(edited1.content.attachments[0]?.path, `${conv.rootPath}/attachments/m_edit_1_diagram.png`);

  // Verify wire attachment path stayed relative (no /spaces/<hex>/ prefix!)
  const rawAfterEdit = fs.logs.get(`${conv.rootPath}/messages`) ?? [];
  const wireEdited = JSON.parse(new TextDecoder().decode(rawAfterEdit[0].body));
  assert.equal(wireEdited.content.attachments[0].path, "attachments/m_edit_1_diagram.png");
  assert.equal(wireEdited.editedAtMs, edited1.editedAtMs);
  assert.deepEqual(wireEdited.replyTo, replyRef);

  // Stale-parent Conflict on edit auto-refreshes from log and retries once cleanly!
  const edited2 = await editConversationMessage(fs, conv, {
    targetMessage: { ...sent, activeRecordHexes: ["stale_tip_hex"] },
    body: "Recovered after conflict",
    selfUserHex: alice,
  });
  assert.equal(edited2.content.kind, "text");
  assert.equal(edited2.content.body, "Recovered after conflict");
  assert.ok((edited2.editedAtMs ?? 0) > (edited1.editedAtMs ?? 0));

  // Empty body edit rejected when message has no attachments
  const textOnly = await appendConversationMessage(fs, conv, {
    clientMessageId: "m_text_only",
    body: "Plain text",
  });
  await assert.rejects(
    () =>
      editConversationMessage(fs, conv, {
        targetMessage: textOnly,
        body: "   ",
        selfUserHex: alice,
      }),
    (err) => err && err.code === "InvalidInput",
  );

  // Non-author non-manager cannot redact
  await assert.rejects(
    () =>
      redactConversationMessage(fs, conv, {
        targetMessage: edited2,
        selfUserHex: bob,
        canManageSpace: false,
      }),
    (err) => err && err.code === "PermissionDenied",
  );

  // Space manager can redact another user's message, even with stale parent tip (retries once!)
  const redactedByMgr = await redactConversationMessage(fs, conv, {
    targetMessage: { ...edited2, activeRecordHexes: ["stale_tip_for_redact"] },
    selfUserHex: bob,
    canManageSpace: true,
  });
  assert.equal(redactedByMgr.messageId, "m_edit_1");

  // Author can redact own message
  const redactedByAuthor = await redactConversationMessage(fs, conv, {
    targetMessage: textOnly,
    selfUserHex: alice,
    canManageSpace: false,
  });
  assert.equal(redactedByAuthor.messageId, "m_text_only");

  // Reloading skips redacted entries cleanly
  const remaining = await listConversationMessages(fs, conv, 50, alice);
  assert.equal(remaining.length, 0);
});

test("sanitizeMessageReplyRef and buildMessageReplyRef bound excerpt length and reject malformed inputs", () => {
  assert.equal(sanitizeMessageReplyRef(null), null);
  assert.equal(sanitizeMessageReplyRef({ messageId: "", authorUserHex: "aa", excerpt: "hi" }), null);
  assert.equal(sanitizeMessageReplyRef({ messageId: "m1\nbad", authorUserHex: "aa", excerpt: "hi" }), null);
  assert.equal(sanitizeMessageReplyRef({ messageId: "m1", authorUserHex: "aa bb", excerpt: "hi" }), null);

  const longExcerpt = `Line 1\n\t  ${"a".repeat(260)}`;
  const cleaned = sanitizeMessageReplyRef({
    messageId: "  m_42 ",
    authorUserHex: "  AA11 ",
    excerpt: longExcerpt,
  });
  assert.ok(cleaned);
  assert.equal(cleaned.messageId, "m_42");
  assert.equal(cleaned.authorUserHex, "aa11");
  assert.ok(cleaned.excerpt.length <= MAX_REPLY_EXCERPT_CHARS);
  assert.ok(cleaned.excerpt.endsWith("…"));
  assert.ok(!cleaned.excerpt.includes("\n"));

  const imgRef = buildMessageReplyRef(
    {
      messageId: "m_img",
      recordHex: "01".repeat(32),
      authorUserHex: "BB".repeat(32),
      sentAtMs: 1000,
      content: {
        kind: "text",
        body: "",
        attachments: [{ name: "shot.png", path: "/data/Chats/general/attachments/shot.png", size: 10 }],
      },
      deliveryStatus: "Delivered",
    },
    { image: "[图片]" },
  );
  assert.equal(imgRef.excerpt, "[图片]");
  assert.equal(imgRef.authorUserHex, "bb".repeat(32));
});

test("@mention detection, candidate filtering, insertion, extraction, and body link/mention tokenization work accurately", () => {
  const aliceHex = "11".repeat(32);
  const bobHex = "22".repeat(32);
  const carolHex = "33".repeat(32);
  const members = [
    { userHex: aliceHex, role: "Owner", displayName: "Alice Lin" },
    { userHex: bobHex, role: "Editor", displayName: "Bob", localAlias: "Bobby" },
    { userHex: carolHex, role: "Viewer", displayName: "张伟" },
  ];

  // Trigger detection
  assert.deepEqual(detectActiveMentionQuery("@bo", 3), { start: 0, end: 3, query: "bo" });
  assert.deepEqual(detectActiveMentionQuery("Hello @张", 8), { start: 6, end: 8, query: "张" });
  assert.deepEqual(detectActiveMentionQuery("Hi @", 4), { start: 3, end: 4, query: "" });
  assert.equal(detectActiveMentionQuery("alice@example.com", 10), null);
  assert.equal(detectActiveMentionQuery("Hello @bob world", 16), null);

  // Candidate filtering ranks others before self and matches alias/displayName/shortHex
  const allCands = filterMentionCandidates(members, "", aliceHex);
  assert.equal(allCands.length, 3);
  assert.equal(allCands[2]?.userHex, aliceHex);
  assert.equal(allCands[2]?.isSelf, true);

  const bobCands = filterMentionCandidates(members, "bobby", aliceHex);
  assert.equal(bobCands.length, 1);
  assert.equal(bobCands[0]?.userHex, bobHex);
  assert.equal(bobCands[0]?.insertLabel, "Bobby");

  // Selection insertion
  const applied = applyMentionSelection("Hey @bo check this", { start: 4, end: 7 }, "Bobby");
  assert.equal(applied.text, "Hey @Bobby check this");
  assert.equal(applied.nextCursor, 11);

  // Mention extraction
  const mentioned = extractMentionedUserHexes("Ping @Bobby and @张伟 please", members);
  assert.deepEqual(mentioned.sort(), [bobHex, carolHex].sort());

  // Rich body tokenization: links (balanced parens, stripped trailing punct), known mentions, self-mention, email safety
  const badProto = `${"java"}${"script:"}alert(1)`;
  const body = `Hey @Alice Lin and @Bobby, see https://en.wikipedia.org/wiki/Rust_(lang) and (https://example.com/a?x=1). Mail me@example.com or ${badProto}`;
  const segments = tokenizeMessageBody(body, {
    knownMentions: [
      { label: "Alice Lin", userHex: aliceHex },
      { label: "Bobby", userHex: bobHex },
    ],
    selfUserHex: aliceHex,
  });

  const mentions = segments.filter((s) => s.kind === "mention");
  assert.equal(mentions.length, 2);
  assert.equal(mentions[0]?.text, "@Alice Lin");
  assert.equal(mentions[0]?.isSelf, true);
  assert.equal(mentions[1]?.text, "@Bobby");
  assert.equal(mentions[1]?.isSelf, false);

  const links = segments.filter((s) => s.kind === "link");
  assert.deepEqual(
    links.map((l) => l.url),
    [
      "https://en.wikipedia.org/wiki/Rust_(lang)",
      "https://example.com/a?x=1",
    ],
  );
  // Email address and unsafe scheme stayed plain text
  assert.equal(
    segments.some((s) => s.kind === "mention" && s.text.includes("example.com")),
    false,
  );
  assert.equal(
    segments.some((s) => s.kind === "link" && s.url.startsWith("java")),
    false,
  );

  // Search highlight splitting & matching
  const hl = splitSearchHighlight("Hello World world", "world");
  assert.deepEqual(hl, [
    { text: "Hello ", hit: false },
    { text: "World", hit: true },
    { text: " ", hit: false },
    { text: "world", hit: true },
  ]);
  const searchableMsgs = [
    {
      messageId: "m1",
      recordHex: "01",
      authorUserHex: aliceHex,
      sentAtMs: 1000,
      content: { kind: "text", body: "Deploy release notes", attachments: [] },
      deliveryStatus: "Delivered",
    },
    {
      messageId: "m2",
      recordHex: "02",
      authorUserHex: bobHex,
      sentAtMs: 2000,
      content: { kind: "board", boardId: "b1", title: "Release Plan", bundlePath: "/x", background: "dot" },
      deliveryStatus: "Delivered",
    },
  ];
  assert.deepEqual(findMatchingMessageIds(searchableMsgs, "release"), ["m1", "m2"]);
});

test("date dividers, unread counts, previews, read watermarks, latest-activity sorting, and sidebar search work together", async () => {
  const alice = "aa".repeat(32);
  const bob = "bb".repeat(32);
  const day1Late = new Date(2026, 10, 20, 23, 59, 30).getTime();
  const day2Early = new Date(2026, 10, 21, 0, 0, 10).getTime();
  const day2Later = new Date(2026, 10, 21, 12, 30, 0).getTime();

  assert.notEqual(localCalendarDayKey(day1Late), localCalendarDayKey(day2Early));
  assert.equal(
    formatDateDividerLabel(day2Later, day2Later, "en", { today: "Today", yesterday: "Yesterday" }),
    "Today",
  );
  assert.equal(
    formatDateDividerLabel(day1Late, day2Later, "zh", { today: "今天", yesterday: "昨天" }),
    "昨天",
  );
  assert.equal(
    formatConversationListTime(day1Late, day2Later, "en", { yesterday: "Yesterday" }),
    "Yesterday",
  );

  // Midnight boundary breaks message grouping even within 40 seconds and inserts 2 date dividers
  const crossDayMsgs = [
    {
      messageId: "m_d1",
      recordHex: "01",
      authorUserHex: bob,
      sentAtMs: day1Late,
      content: { kind: "text", body: "Almost midnight", attachments: [] },
      deliveryStatus: "Delivered",
    },
    {
      messageId: "m_d2",
      recordHex: "02",
      authorUserHex: bob,
      sentAtMs: day2Early,
      content: { kind: "text", body: "Happy new day", attachments: [] },
      deliveryStatus: "Delivered",
    },
  ];
  const rowsWithDates = buildChatThreadRows({
    conversationId: "channel:general",
    messages: crossDayMsgs,
    failedDrafts: [],
    selfUserHex: alice,
    hasOlderMessages: false,
    includeDateDividers: true,
  });
  assert.deepEqual(
    rowsWithDates.map((r) => r.kind),
    ["dateDivider", "message", "dateDivider", "message"],
  );
  assert.equal(rowsWithDates[1].isLastInGroup, true);
  assert.equal(rowsWithDates[3].isGrouped, false);
  assert.equal(estimateChatThreadRowHeight(rowsWithDates[0], 0, 0), 38);

  // Previews for text/image/voice/file/board/recalled
  assert.equal(
    formatMessagePreviewText({
      messageId: "p1",
      recordHex: "01",
      authorUserHex: bob,
      sentAtMs: 1,
      content: {
        kind: "text",
        body: "",
        attachments: [{ name: "voice-20261120-120000.wav", path: "/x", size: 100 }],
      },
      deliveryStatus: "Delivered",
    }),
    "[Voice]",
  );
  assert.equal(
    formatMessagePreviewText({
      messageId: "p2",
      recordHex: "02",
      authorUserHex: bob,
      sentAtMs: 2,
      content: { kind: "board", boardId: "b1", title: "Roadmap", bundlePath: "/x", background: "dot" },
      deliveryStatus: "Delivered",
    }),
    "[Board] Roadmap",
  );
  assert.equal(
    formatMessagePreviewText({
      messageId: "p3",
      recordHex: "03",
      authorUserHex: bob,
      sentAtMs: 3,
      redacted: true,
      content: { kind: "text", body: "hidden", attachments: [] },
      deliveryStatus: "Delivered",
    }),
    "[Recalled]",
  );

  // Unread counting skips self and respects read watermark
  const mixedMsgs = [
    { messageId: "u1", recordHex: "1", authorUserHex: bob, sentAtMs: 100, content: { kind: "text", body: "one", attachments: [] }, deliveryStatus: "Delivered" },
    { messageId: "u2", recordHex: "2", authorUserHex: alice, sentAtMs: 200, content: { kind: "text", body: "two", attachments: [] }, deliveryStatus: "Pending" },
    { messageId: "u3", recordHex: "3", authorUserHex: bob, sentAtMs: 300, content: { kind: "text", body: "three", attachments: [] }, deliveryStatus: "Delivered" },
    { messageId: "u4", recordHex: "4", authorUserHex: bob, sentAtMs: 400, content: { kind: "text", body: "four", attachments: [] }, deliveryStatus: "Delivered" },
  ];
  assert.equal(countUnreadMessages(mixedMsgs, alice, null), 3);
  assert.equal(countUnreadMessages(mixedMsgs, alice, { upToMessageId: "u1", upToSentAtMs: 100 }), 2);
  assert.equal(countUnreadMessages(mixedMsgs, alice, { upToMessageId: "u4", upToSentAtMs: 400 }), 0);

  const chGen = { conversationId: "channel:general", kind: "SpaceChannel", parentSpaceHex: "sp", rootPath: "/data/Chats/general", title: "#general", participantUserHexes: [alice, bob], createdAtMs: 10 };
  const chAlpha = { conversationId: "channel:alpha", kind: "SpaceChannel", parentSpaceHex: "sp", rootPath: "/data/Chats/alpha", title: "#alpha", participantUserHexes: [alice, bob], createdAtMs: 20 };
  const chZeta = { conversationId: "channel:zeta", kind: "SpaceChannel", parentSpaceHex: "sp", rootPath: "/data/Chats/zeta", title: "#zeta", participantUserHexes: [alice, bob], createdAtMs: 30 };
  const dmOld = { conversationId: "priv:dm1", kind: "Dm", domainHex: "dm1", parentSpaceHex: "sp", rootPath: "/domains/dm1", title: "Alice", participantUserHexes: [alice, bob], createdAtMs: 100, parentAccessBlocked: false, removedParticipantHexes: [] };
  const dmNew = { conversationId: "priv:dm2", kind: "Dm", domainHex: "dm2", parentSpaceHex: "sp", rootPath: "/domains/dm2", title: "Bob", participantUserHexes: [alice, bob], createdAtMs: 50, parentAccessBlocked: false, removedParticipantHexes: [] };

  const summaryZeta = computeConversationActivitySummary({
    conv: chZeta,
    messages: mixedMsgs,
    selfUserHex: alice,
    readWatermark: { upToMessageId: "u1", upToSentAtMs: 100 },
    isActiveAtBottom: false,
  });
  assert.equal(summaryZeta.unreadCount, 2);
  assert.equal(summaryZeta.lastMessagePreview, "four");
  assert.equal(summaryZeta.lastActivityAtMs, 400);

  const sorted = groupConversations([chAlpha, chZeta, chGen, dmOld, dmNew], {
    "channel:general": { lastActivityAtMs: 10 },
    "channel:alpha": { lastActivityAtMs: 100 },
    "channel:zeta": { lastActivityAtMs: 500 },
    "priv:dm1": { lastActivityAtMs: 200 },
    "priv:dm2": { lastActivityAtMs: 900 },
  });
  assert.deepEqual(
    sorted.channels.map((c) => c.conversationId),
    ["channel:general", "channel:zeta", "channel:alpha"],
  );
  assert.deepEqual(
    sorted.dms.map((c) => c.conversationId),
    ["priv:dm2", "priv:dm1"],
  );

  // Sidebar conversation filtering matches title or last-message preview
  const filtered = filterConversationsByQuery([chGen, chZeta, dmNew], "roadmap", {
    getTitle: (c) => c.title,
    getPreview: (c) => (c.conversationId === "channel:zeta" ? "[Board] Roadmap" : ""),
  });
  assert.deepEqual(
    filtered.map((c) => c.conversationId),
    ["channel:zeta"],
  );

  // Local read watermarks persistence is monotonic and fails closed on schema_version: 2
  const fs = createMemoryChatFs(alice);
  await saveLocalReadWatermark(fs, "sp:channel:zeta", { upToMessageId: "u3", upToSentAtMs: 300 });
  await saveLocalReadWatermark(fs, "sp:channel:zeta", { upToMessageId: "u1", upToSentAtMs: 100 });
  const loadedWms = await loadLocalReadWatermarks(fs);
  assert.deepEqual(loadedWms["sp:channel:zeta"], { upToMessageId: "u3", upToSentAtMs: 300 });

  await fs.writeText(
    READ_WATERMARKS_PATH,
    JSON.stringify({ schema_version: 2, watermarks: {}, updatedAtMs: 1 }),
  );
  await assert.rejects(
    () => saveLocalReadWatermark(fs, "sp:channel:zeta", { upToMessageId: "u9", upToSentAtMs: 900 }),
    (err) => err && err.code === "StorageVersionTooNew",
  );
});

test("multi-attachment draftStore queue and streamUploadAttachment progress + AbortController cancel work cleanly", async () => {
  const fs = createMemoryChatFs();
  const convId = "channel:multi";
  const f1 = { name: "a.png", bytes: new Uint8Array([1, 2, 3, 4, 5]) };
  const f2 = { name: "b.pdf", bytes: new Uint8Array([10, 20, 30, 40, 50, 60]) };
  const f3 = { name: "c.txt", bytes: new Uint8Array([7, 8, 9]) };
  const replyTo = { messageId: "m_ref", authorUserHex: "aa".repeat(32), excerpt: "Quoted line" };

  const draft = withDraftAttachments(
    { text: "Three files", attachment: { kind: "none" }, replyTo },
    [
      { kind: "ready", file: f1 },
      { kind: "ready", file: f2 },
      { kind: "ready", file: f3 },
    ],
  );
  assert.equal(normalizeDraftAttachments(draft).length, 3);
  await saveComposerDraft(fs, convId, draft, 4);

  const reloaded = await loadAllPersistedDrafts(fs);
  const restored = reloaded.composerByConv[convId];
  assert.ok(restored);
  assert.equal(restored.text, "Three files");
  assert.deepEqual(restored.replyTo, replyTo);
  const restoredAtts = normalizeDraftAttachments(restored);
  assert.equal(restoredAtts.length, 3);
  assert.equal(restoredAtts[0].kind, "persisted");
  assert.equal(restoredAtts[1].kind, "persisted");
  assert.equal(restoredAtts[2].kind, "persisted");
  assert.deepEqual(
    Array.from(await readPersistedDraftAttachmentBytes(fs, restoredAtts[0].ref)),
    [1, 2, 3, 4, 5],
  );
  assert.deepEqual(
    Array.from(await readPersistedDraftAttachmentBytes(fs, restoredAtts[1].ref)),
    [10, 20, 30, 40, 50, 60],
  );
  assert.deepEqual(
    Array.from(await readPersistedDraftAttachmentBytes(fs, restoredAtts[2].ref)),
    [7, 8, 9],
  );

  // Removing middle attachment cleans up its obsolete chunk files on save without rewriting survivors
  const shrunk = withDraftAttachments(restored, [restoredAtts[0], restoredAtts[2]]);
  await saveComposerDraft(fs, convId, shrunk, 4);
  const reloadedShrunk = await loadAllPersistedDrafts(fs);
  const shrunkAtts = normalizeDraftAttachments(reloadedShrunk.composerByConv[convId]);
  assert.equal(shrunkAtts.length, 2);
  assert.deepEqual(
    shrunkAtts.map((a) => draftAttachmentName(a)),
    ["a.png", "c.txt"],
  );

  // Caps at MAX_PENDING_ATTACHMENTS
  const tooMany = Array.from({ length: MAX_PENDING_ATTACHMENTS + 4 }, (_, i) => ({
    kind: "ready",
    file: { name: `f${i}.bin`, bytes: new Uint8Array([i]) },
  }));
  assert.equal(
    normalizeDraftAttachments(withDraftAttachments({ text: "", attachment: { kind: "none" } }, tooMany)).length,
    MAX_PENDING_ATTACHMENTS,
  );

  // streamUploadAttachment emits monotonic onProgress, disambiguates duplicate names via fileIndex, and aborts cleanly
  const sessions = new Map();
  let seq = 1;
  let abortedSessions = 0;
  const uploadFs = {
    async mkdir() {},
    async beginWrite(path) {
      const id = `u_${seq++}`;
      sessions.set(id, { path, total: 0 });
      return { sessionId: id, maxChunkBytes: 4, chunkBytesHint: 3 };
    },
    async writeChunk(sessionId, _off, data, opts) {
      if (opts?.signal?.aborted) {
        const err = new Error("cancelled");
        err.code = "Cancelled";
        throw err;
      }
      const s = sessions.get(sessionId);
      s.total += data.byteLength;
      return { sessionId, receivedBytes: s.total };
    },
    async commitWrite(sessionId) {
      sessions.delete(sessionId);
      return "v1";
    },
    async abortWrite(sessionId) {
      abortedSessions += 1;
      sessions.delete(sessionId);
    },
  };

  const seenPercents = [];
  const up0 = await streamUploadAttachment(
    uploadFs,
    "/data/Chats/general",
    "m_multi",
    { name: "photo.png", bytes: new Uint8Array(10) },
    {
      fileIndex: 0,
      onProgress: (p) => seenPercents.push(p.percent),
    },
  );
  const up1 = await streamUploadAttachment(
    uploadFs,
    "/data/Chats/general",
    "m_multi",
    { name: "photo.png", bytes: new Uint8Array(6) },
    { fileIndex: 1 },
  );
  assert.equal(up0.path, "/data/Chats/general/attachments/m_multi_photo.png");
  assert.equal(up1.path, "/data/Chats/general/attachments/m_multi_1_photo.png");
  assert.equal(seenPercents[0], 0);
  assert.equal(seenPercents[seenPercents.length - 1], 100);
  for (let i = 1; i < seenPercents.length; i += 1) {
    assert.ok(seenPercents[i] >= seenPercents[i - 1], `progress must be monotonic: ${JSON.stringify(seenPercents)}`);
  }

  // Abort mid-upload cancels and triggers abortWrite
  const ac = new AbortController();
  await assert.rejects(
    () =>
      streamUploadAttachment(
        uploadFs,
        "/data/Chats/general",
        "m_abort",
        { name: "big.bin", bytes: new Uint8Array(12) },
        {
          signal: ac.signal,
          onProgress: (p) => {
            if (p.loadedBytes > 0) ac.abort();
          },
        },
      ),
    (err) => err && err.code === "Cancelled",
  );
  assert.equal(abortedSessions, 1);
});

test("draftStore isolates composer drafts and failed outgoing drafts across Spaces sharing channel:general", async () => {
  const fs = createMemoryChatFs();
  const spaceA = { parentSpaceHex: "aaaa1111bbbb2222", conversationId: "channel:general" };
  const spaceB = { parentSpaceHex: "cccc3333dddd4444", conversationId: "channel:general" };
  const keyA = conversationDraftKey(spaceA);
  const keyB = conversationDraftKey(spaceB);
  assert.notEqual(keyA, keyB);

  await saveComposerDraft(fs, keyA, {
    text: "confidential space A draft",
    attachment: { kind: "ready", file: { name: "secret.txt", bytes: new Uint8Array([1, 2, 3]) } },
  });
  await saveComposerDraft(fs, keyB, {
    text: "public space B draft",
    attachment: { kind: "none" },
  });

  await commitOutgoingSendIntent(fs, {
    domainHex: spaceA.parentSpaceHex,
    conversationId: spaceA.conversationId,
    clientMessageId: "m_space_a_failed",
    body: "failed in space A",
    attachment: { kind: "none" },
    errorMessage: "offline",
  });

  const reloaded = await loadAllPersistedDrafts(fs);
  assert.equal(reloaded.composerByConv[keyA], undefined);
  assert.equal(reloaded.composerByConv[keyB]?.text, "public space B draft");
  assert.equal(reloaded.failedDrafts.length, 1);
  assert.equal(reloaded.failedDrafts[0]?.domainHex, spaceA.parentSpaceHex);
  assert.equal(failedDraftMatchesConversation(reloaded.failedDrafts[0], spaceA), true);
  assert.equal(failedDraftMatchesConversation(reloaded.failedDrafts[0], spaceB), false);
});

test("classifyChatFsWatchEvent routes paths incrementally without reloading members on chat writes", () => {
  const spHex = "a".repeat(64);
  const channelsRoot = `/spaces/${spHex}/data/Chats`;
  const conversations = [
    {
      conversationId: "channel:general",
      kind: "SpaceChannel",
      rootPath: `${channelsRoot}/general`,
    },
    {
      conversationId: "priv:1234",
      kind: "Dm",
      rootPath: "/domains/1234",
    },
  ];
  const ctx = { activeSpaceHex: spHex, channelsRoot, conversations };

  // Lagged watch triggers full refresh
  assert.deepEqual(
    classifyChatFsWatchEvent({ path: `${channelsRoot}/general/messages`, lagged: true }, ctx),
    { kind: "full_refresh" },
  );
  // Member profile update refreshes ONLY members
  assert.deepEqual(
    classifyChatFsWatchEvent({ path: `/spaces/${spHex}/.meta/members/profiles`, lagged: false }, ctx),
    { kind: "refresh_members", spaceHex: spHex },
  );
  // Message, reaction, receipt, meta, attachment, and board events route narrowly
  assert.deepEqual(
    classifyChatFsWatchEvent({ path: `${channelsRoot}/general/messages`, lagged: false }, ctx),
    { kind: "refresh_conversation_messages", conversationId: "channel:general" },
  );
  assert.deepEqual(
    classifyChatFsWatchEvent({ path: `${channelsRoot}/general/reactions/log`, lagged: false }, ctx),
    { kind: "refresh_conversation_reactions", conversationId: "channel:general" },
  );
  assert.deepEqual(
    classifyChatFsWatchEvent({ path: "/domains/1234/receipts/alice.json", lagged: false }, ctx),
    { kind: "refresh_conversation_receipts", conversationId: "priv:1234" },
  );
  assert.deepEqual(
    classifyChatFsWatchEvent({ path: `${channelsRoot}/general/meta.json`, lagged: false }, ctx),
    { kind: "refresh_conversation_meta", conversationId: "channel:general" },
  );
  assert.deepEqual(
    classifyChatFsWatchEvent({ path: `${channelsRoot}/general/attachments/m1_pic.png`, lagged: false }, ctx),
    { kind: "bump_attachments", conversationId: "channel:general" },
  );
  assert.deepEqual(
    classifyChatFsWatchEvent({ path: `${channelsRoot}/general/boards/brd_42/deltas`, lagged: false }, ctx),
    { kind: "bump_board", conversationId: "channel:general", boardId: "brd_42" },
  );
  // Unknown channel directory triggers conversation-list refresh (still no member reload)
  assert.deepEqual(
    classifyChatFsWatchEvent({ path: `${channelsRoot}/random/meta.json`, lagged: false }, ctx),
    { kind: "refresh_conversations" },
  );
  // Unrelated path is ignored
  assert.deepEqual(
    classifyChatFsWatchEvent({ path: `/spaces/${spHex}/data/Notes/todo.md`, lagged: false }, ctx),
    { kind: "ignore" },
  );
});

test("createOnDemandAvatarHydrator skips eager 10k-member loads, deduplicates on-demand loads, and invalidates changed digests", async () => {
  const spHex = "b".repeat(64);
  const loadCalls = [];
  const pendingResolvers = new Map();
  const cachedUrls = new Map();
  const loader = {
    peek(path, digest) {
      return cachedUrls.get(`${path}:${digest}`) ?? null;
    },
    load(req) {
      loadCalls.push(`${req.expectedUserHex}:${req.avatar.digest}`);
      return new Promise((resolve) => {
        pendingResolvers.set(`${req.expectedUserHex}:${req.avatar.digest}`, (url) => {
          if (url) cachedUrls.set(`${req.path}:${req.avatar.digest}`, url);
          resolve(url);
        });
      });
    },
  };

  const published = {};
  const hydrator = createOnDemandAvatarHydrator({
    loader,
    maxCachedEntries: 32,
    onChange(updates) {
      for (const [k, v] of Object.entries(updates)) {
        if (v === null) delete published[k];
        else published[k] = v;
      }
    },
  });

  // Indexing 10,000 members with avatars must issue ZERO loader.load calls
  const hugeMembers = Array.from({ length: 10_000 }, (_, i) => ({
    userHex: i.toString(16).padStart(64, "0"),
    role: "Editor",
    avatar: {
      fileName: `av_${i}.png`,
      digest: `dg_${i}`,
      mimeType: "image/png",
      sizeBytes: 128,
    },
  }));
  hydrator.indexMembers(spHex, hugeMembers);
  assert.equal(loadCalls.length, 0);

  // Requesting 1 visible user triggers exactly 1 deduplicated load
  const targetHex = hugeMembers[42].userHex;
  assert.equal(hydrator.request(spHex, targetHex), null);
  assert.equal(hydrator.request(spHex, targetHex), null);
  assert.deepEqual(loadCalls, [`${targetHex}:dg_42`]);

  pendingResolvers.get(`${targetHex}:dg_42`)("blob:avatar-42-v1");
  await Promise.resolve();
  assert.equal(published[`${spHex}:${targetHex}`], "blob:avatar-42-v1");
  assert.equal(hydrator.request(spHex, targetHex), "blob:avatar-42-v1");

  // Updating digest for member 42 revalidates ONLY member 42 (not the other 9,999 members)
  hugeMembers[42] = {
    ...hugeMembers[42],
    avatar: {
      fileName: "av_42_v2.png",
      digest: "dg_42_v2",
      mimeType: "image/png",
      sizeBytes: 256,
    },
  };
  hydrator.indexMembers(spHex, hugeMembers);
  assert.deepEqual(loadCalls, [`${targetHex}:dg_42`, `${targetHex}:dg_42_v2`]);
  pendingResolvers.get(`${targetHex}:dg_42_v2`)("blob:avatar-42-v2");
  await Promise.resolve();
  assert.equal(published[`${spHex}:${targetHex}`], "blob:avatar-42-v2");
  hydrator.dispose();
});

test("SpaceChannel conversations do not clone Space memberHexes into every channel", async () => {
  const fs = createMemoryChatFs();
  const spHex = "c".repeat(64);
  const members = Array.from({ length: 500 }, (_, i) => ({
    userHex: i.toString(16).padStart(64, "0"),
    role: "Editor",
  }));
  const domainsConn = {
    async call(method) {
      if (method === "listChildren") return { domains: [] };
      throw new Error(`unexpected ${method}`);
    },
  };

  const created = await createSpaceChannel({
    fs,
    spaceHex: spHex,
    rawTitle: "engineering",
    members,
  });
  assert.deepEqual(created.participantUserHexes, []);

  const listed = await listAllConversations({
    fs,
    domainsConn,
    spaceHex: spHex,
    canWriteSpace: true,
    members,
  });
  const channels = listed.filter((c) => c.kind === "SpaceChannel");
  assert.equal(channels.length, 2);
  for (const ch of channels) {
    assert.deepEqual(ch.participantUserHexes, []);
  }
});

test("draftStore reuses persisted attachment chunks across typing, send intent, failed updates, and lazy streaming upload without triple-writing", async () => {
  const baseFs = createMemoryChatFs();
  let writeBytesCalls = 0;
  let readBytesCalls = 0;
  const fs = {
    ...baseFs,
    async writeBytes(path, bytes) {
      writeBytesCalls += 1;
      return baseFs.writeBytes(path, bytes);
    },
    async readBytes(path) {
      readBytesCalls += 1;
      return baseFs.readBytes(path);
    },
  };

  const convKey = "sp1:channel:general";
  const payload = new Uint8Array(10);
  for (let i = 0; i < payload.length; i += 1) payload[i] = 100 + i;
  const file = { name: "clip.bin", bytes: payload };

  // 1) Initial attach writes chunks ONCE (chunkBytes = 4 -> 3 chunks)
  await saveComposerDraft(
    fs,
    convKey,
    { text: "h", attachment: { kind: "ready", file } },
    4,
  );
  assert.equal(writeBytesCalls, 3);

  // 2) Typing additional characters updates only JSON metadata (0 extra chunk writes!)
  await saveComposerDraft(
    fs,
    convKey,
    { text: "hello world", attachment: { kind: "ready", file } },
    4,
  );
  assert.equal(writeBytesCalls, 3);

  // 3) commitOutgoingSendIntent transitions d_ -> f_ reusing the EXACT SAME shared chunks (0 extra chunk writes!)
  await commitOutgoingSendIntent(
    fs,
    {
      domainHex: "sp1",
      conversationId: "channel:general",
      clientMessageId: "m_single_write",
      body: "hello world",
      attachment: { kind: "ready", file },
      errorMessage: "",
    },
    4,
  );
  assert.equal(writeBytesCalls, 3);

  // 4) Updating failed draft errorMessage reuses chunks again (0 extra chunk writes!)
  await saveFailedDraft(
    fs,
    {
      domainHex: "sp1",
      conversationId: "channel:general",
      clientMessageId: "m_single_write",
      body: "hello world",
      attachment: { kind: "ready", file },
      errorMessage: "network timeout",
    },
    4,
  );
  assert.equal(writeBytesCalls, 3);

  // 5) Boot reload reads ZERO attachment bytes into JS RAM and returns a lazy persisted ref
  readBytesCalls = 0;
  const booted = await loadAllPersistedDrafts(fs);
  assert.equal(readBytesCalls, 0);
  assert.equal(booted.failedDrafts.length, 1);
  const lazyAtt = booted.failedDrafts[0].attachment;
  assert.equal(lazyAtt.kind, "persisted");
  assert.equal(lazyAtt.ref.name, "clip.bin");
  assert.equal(lazyAtt.ref.size, 10);

  // 6) Streaming upload from lazy persisted ref writes directly to conversation attachments/
  const uploadedChunks = [];
  const uploadFs = {
    readBytes: fs.readBytes,
    async mkdir() {},
    async beginWrite() {
      return { sessionId: "s1", maxChunkBytes: 4, chunkBytesHint: 4 };
    },
    async writeChunk(_sid, offset, data) {
      uploadedChunks.push({ offset, bytes: Array.from(data) });
      return { sessionId: "s1", receivedBytes: offset + data.byteLength };
    },
    async commitWrite() {
      return "v1";
    },
    async abortWrite() {},
  };
  const uploadedRef = await streamUploadDraftAttachment(
    uploadFs,
    "/data/Chats/general",
    "m_single_write",
    lazyAtt,
  );
  assert.equal(uploadedRef.size, 10);
  assert.deepEqual(
    uploadedChunks.flatMap((c) => c.bytes),
    Array.from(payload),
  );
  assert.equal(writeBytesCalls, 3);

  // 7) Deleting the failed draft garbage-collects all shared attachment chunks cleanly
  await deleteFailedDraft(fs, "m_single_write");
  assert.equal(
    Array.from(baseFs.files.keys()).some((k) => k.includes(".part.")),
    false,
  );
});

function makeHexId(n) {
  return n.toString(16).padStart(64, "0");
}

function makeTextMessage(overrides = {}) {
  return {
    messageId: "msg_1",
    recordHex: makeHexId(999),
    authorUserHex: makeHexId(1),
    sentAtMs: 1_700_000_000_000,
    content: {
      kind: "text",
      body: "hello team",
      attachments: [],
    },
    deliveryStatus: "Pending",
    ...overrides,
  };
}

function isSafeRouteRef(ref) {
  if (typeof ref !== "string" || ref.length === 0 || ref.length > 128) {
    return false;
  }
  if (!ref.startsWith("/") || ref.includes("//") || ref.includes("..")) {
    return false;
  }
  return /^\/[A-Za-z0-9/._?=&-]+$/.test(ref);
}

test("chat notifications: DM emits direct_message hint strictly to peer and skips self", async () => {
  const selfHex = makeHexId(1);
  const peerHex = makeHexId(2);
  const dmDomainHex = makeHexId(100);
  const spaceHex = makeHexId(50);
  const conv = {
    kind: "Dm",
    conversationId: `priv:${dmDomainHex}`,
    parentSpaceHex: spaceHex,
    domainHex: dmDomainHex,
    rootPath: `/spaces/${dmDomainHex}/data/Chats/direct`,
    title: "Peer",
    participantUserHexes: [selfHex, peerHex, selfHex],
    removedParticipantHexes: [],
    parentAccessBlocked: false,
    createdAtMs: 1,
  };

  const calls = [];
  const client = {
    async call(method, payload) {
      calls.push({ method, payload });
      return { sentCount: payload.recipients.length, skippedSelf: false };
    },
  };

  await emitChatNotificationHints(client, {
    conv,
    message: makeTextMessage({ authorUserHex: selfHex, content: { kind: "text", body: "hi peer", attachments: [] } }),
    selfUserHex: selfHex,
    spaceMembers: [{ userHex: selfHex }, { userHex: peerHex }, { userHex: makeHexId(3) }],
    spaceTitle: "Direct",
    senderLabel: "Alice",
  });

  assert.equal(calls.length, 1);
  assert.equal(calls[0].method, "send_hint");
  assert.equal(calls[0].payload.kind, "direct_message");
  assert.equal(calls[0].payload.domainId, dmDomainHex);
  assert.deepEqual(calls[0].payload.recipients, [peerHex]);
  assert.equal(calls[0].payload.channelTitle, undefined);
  assert.equal(calls[0].payload.senderLabel, "Alice");
  assert.equal(calls[0].payload.excerpt, "hi peer");
  assert.ok(isSafeRouteRef(calls[0].payload.routeRef));
  assert.equal(calls[0].payload.routeRef, `/chat/${dmDomainHex}`);
});

test("chat notifications: small group (<= 64 members) emits group_message and mention hints without self or duplicates", () => {
  const selfHex = makeHexId(1);
  const spaceHex = makeHexId(51);
  const members = Array.from({ length: LARGE_GROUP_MEMBER_THRESHOLD }, (_, idx) => ({
    userHex: makeHexId(idx + 1),
  }));
  const mentionedHex = makeHexId(5);
  const repliedHex = makeHexId(9);

  const conv = {
    kind: "SpaceChannel",
    conversationId: "channel:general",
    parentSpaceHex: spaceHex,
    rootPath: `/spaces/${spaceHex}/data/Chats/general`,
    title: "general",
    participantUserHexes: [],
    createdAtMs: 1,
  };

  const plans = planChatNotificationHints({
    conv,
    message: makeTextMessage({
      authorUserHex: selfHex,
      mentions: [mentionedHex, selfHex],
      replyTo: {
        messageId: "prev_1",
        authorUserHex: repliedHex,
        excerpt: "earlier",
      },
      content: { kind: "text", body: "@bob check this", attachments: [] },
    }),
    selfUserHex: selfHex,
    spaceMembers: members,
    spaceTitle: "Product",
    senderLabel: "Alice",
  });

  assert.equal(plans.length, 2);
  const mentionHint = plans.find((p) => p.kind === "mention");
  const groupHint = plans.find((p) => p.kind === "group_message");
  assert.ok(mentionHint);
  assert.ok(groupHint);
  assert.deepEqual(mentionHint.recipients, [mentionedHex, repliedHex]);
  assert.equal(groupHint.recipients.length, LARGE_GROUP_MEMBER_THRESHOLD - 3);
  assert.equal(groupHint.recipients.includes(selfHex), false);
  assert.equal(groupHint.recipients.includes(mentionedHex), false);
  assert.equal(groupHint.recipients.includes(repliedHex), false);
  assert.equal(mentionHint.channelTitle, "general");
  assert.ok(isSafeRouteRef(mentionHint.routeRef));
  assert.equal(mentionHint.routeRef, `/space/${spaceHex}/chat/general`);
});

test("chat notifications: large group (> 64 members) emits zero hints for plain messages and mention-only for @mentions / replies", () => {
  const selfHex = makeHexId(1);
  const spaceHex = makeHexId(52);
  const members = Array.from({ length: LARGE_GROUP_MEMBER_THRESHOLD + 1 }, (_, idx) => ({
    userHex: makeHexId(idx + 1),
  }));
  const conv = {
    kind: "SpaceChannel",
    conversationId: "channel:announcements",
    parentSpaceHex: spaceHex,
    rootPath: `/spaces/${spaceHex}/data/Chats/announcements`,
    title: "announcements",
    participantUserHexes: [],
    createdAtMs: 1,
  };

  // Plain message in large group emits ZERO hints.
  const plainPlans = planChatNotificationHints({
    conv,
    message: makeTextMessage({ authorUserHex: selfHex }),
    selfUserHex: selfHex,
    spaceMembers: members,
    spaceTitle: "Company",
    senderLabel: "Alice",
  });
  assert.deepEqual(plainPlans, []);

  // Self-mention / self-reply in large group emits ZERO hints.
  const selfOnlyPlans = planChatNotificationHints({
    conv,
    message: makeTextMessage({
      authorUserHex: selfHex,
      mentions: [selfHex],
      replyTo: { messageId: "m0", authorUserHex: selfHex, excerpt: "self" },
    }),
    selfUserHex: selfHex,
    spaceMembers: members,
    spaceTitle: "Company",
    senderLabel: "Alice",
  });
  assert.deepEqual(selfOnlyPlans, []);

  // @mention + reply to non-self members emits mention hint strictly to those members.
  const mentionedHex = makeHexId(12);
  const repliedHex = makeHexId(44);
  const targetedPlans = planChatNotificationHints({
    conv,
    message: makeTextMessage({
      authorUserHex: selfHex,
      mentions: [mentionedHex, selfHex],
      replyTo: { messageId: "m1", authorUserHex: repliedHex, excerpt: "question" },
    }),
    selfUserHex: selfHex,
    spaceMembers: members,
    spaceTitle: "Company",
    senderLabel: "Alice",
  });
  assert.equal(targetedPlans.length, 1);
  assert.equal(targetedPlans[0].kind, "mention");
  assert.deepEqual(targetedPlans[0].recipients, [mentionedHex, repliedHex]);
});

test("chat notifications: reactions, read receipts, edits, and deletes emit zero notification hints", async () => {
  const selfHex = makeHexId(1);
  const peerHex = makeHexId(2);
  const spaceHex = makeHexId(53);
  const conv = {
    kind: "SpaceChannel",
    conversationId: "channel:general",
    parentSpaceHex: spaceHex,
    rootPath: `/spaces/${spaceHex}/data/Chats/general`,
    title: "general",
    participantUserHexes: [],
    createdAtMs: 1,
  };

  // Redacted messages never plan notification hints.
  assert.deepEqual(
    planChatNotificationHints({
      conv,
      message: makeTextMessage({ authorUserHex: selfHex, redacted: true }),
      selfUserHex: selfHex,
      spaceMembers: [{ userHex: selfHex }, { userHex: peerHex }],
      spaceTitle: "Team",
      senderLabel: "Alice",
    }),
    [],
  );

  // Best-effort emission swallows service errors cleanly without rejecting.
  let called = 0;
  await emitChatNotificationHints(
    {
      async call() {
        called += 1;
        throw new Error("PermissionDenied");
      },
    },
    {
      conv,
      message: makeTextMessage({ authorUserHex: selfHex }),
      selfUserHex: selfHex,
      spaceMembers: [{ userHex: selfHex }, { userHex: peerHex }],
      spaceTitle: "Team",
      senderLabel: "Alice",
    },
  );
  assert.equal(called, 1);

  // Verify route sanitization never contains ':' or '..' and respects 128-byte cap.
  const longRoute = buildChatRouteRef({
    kind: "SpaceChannel",
    conversationId: `channel:../bad:name/${"x".repeat(120)}`,
    parentSpaceHex: spaceHex,
    rootPath: `/spaces/${spaceHex}/data/Chats/bad`,
    title: "bad",
    participantUserHexes: [],
    createdAtMs: 1,
  });
  assert.ok(isSafeRouteRef(longRoute));

  // Verify chatStore non-message mutations (edit, redact, reaction, read receipt)
  // never touch notification services and succeed with pure FS only.
  const baseFs = createMemoryChatFs(selfHex);
  const dmConv = {
    kind: "Dm",
    conversationId: `priv:${makeHexId(105)}`,
    parentSpaceHex: spaceHex,
    domainHex: makeHexId(105),
    rootPath: `/spaces/${makeHexId(105)}/data/Chats/direct`,
    title: "Peer",
    participantUserHexes: [selfHex, peerHex],
    removedParticipantHexes: [],
    parentAccessBlocked: false,
    createdAtMs: 1,
  };
  const msg = await appendConversationMessage(baseFs, dmConv, {
    clientMessageId: "m_notif_guard",
    body: "original",
  });
  const edited = await editConversationMessage(baseFs, dmConv, {
    targetMessage: msg,
    body: "edited",
    selfUserHex: selfHex,
  });
  await upsertConversationReaction(baseFs, dmConv, {
    targetMessage: edited,
    reaction: { kind: "unicode", value: "👍" },
    op: "add",
    selfUserHex: selfHex,
  });
  await writeConversationReadReceipt(
    baseFs,
    dmConv,
    selfHex,
    edited.messageId,
    edited.sentAtMs,
  );
  await redactConversationMessage(baseFs, dmConv, {
    targetMessage: edited,
    selfUserHex: selfHex,
  });

  // Guardrail check on App.tsx: emitChatNotificationHints is wired only to send paths,
  // never inside edit, redact, reaction, or read-receipt handlers.
  const { readFileSync } = await import("node:fs");
  const appSource = readFileSync(new URL("../src/App.tsx", import.meta.url), "utf8");
  const emitMatches = appSource.match(/emitChatNotificationHints\(/g) ?? [];
  assert.equal(emitMatches.length, 2);
  const storeSource = readFileSync(new URL("../src/chatStore.ts", import.meta.url), "utf8");
  assert.equal(storeSource.includes("sendNotificationHint"), false);
  assert.equal(storeSource.includes("emitChatNotificationHints"), false);
});

test("chat notifications: strict membership boundaries prevent stale or empty participant leakage", () => {
  const selfHex = makeHexId(1);
  const activePeerHex = makeHexId(2);
  const removedPeerHex = makeHexId(3);
  const spaceOnlyMemberHex = makeHexId(4);
  const spaceHex = makeHexId(60);
  const dmDomainHex = makeHexId(61);
  const groupDomainHex = makeHexId(62);

  // 1. Private DM with empty participantUserHexes MUST NOT fall back to parent spaceMembers.
  const emptyDmPlans = planChatNotificationHints({
    conv: {
      kind: "Dm",
      conversationId: `priv:${dmDomainHex}`,
      parentSpaceHex: spaceHex,
      domainHex: dmDomainHex,
      rootPath: `/domains/${dmDomainHex}`,
      title: "Private DM",
      participantUserHexes: [],
      removedParticipantHexes: [],
      parentAccessBlocked: false,
      createdAtMs: 1,
    },
    message: makeTextMessage({ authorUserHex: selfHex }),
    selfUserHex: selfHex,
    spaceMembers: [{ userHex: selfHex }, { userHex: spaceOnlyMemberHex }],
    spaceTitle: "Team",
    senderLabel: "Alice",
  });
  assert.deepEqual(emptyDmPlans, []);

  // 2. PrivateGroup with empty participantUserHexes MUST NOT fall back to parent spaceMembers.
  const emptyGroupPlans = planChatNotificationHints({
    conv: {
      kind: "PrivateGroup",
      conversationId: `priv:${groupDomainHex}`,
      parentSpaceHex: spaceHex,
      domainHex: groupDomainHex,
      rootPath: `/domains/${groupDomainHex}`,
      title: "Secret Group",
      participantUserHexes: [],
      removedParticipantHexes: [],
      parentAccessBlocked: false,
      createdAtMs: 1,
    },
    message: makeTextMessage({ authorUserHex: selfHex }),
    selfUserHex: selfHex,
    spaceMembers: [{ userHex: selfHex }, { userHex: spaceOnlyMemberHex }],
    spaceTitle: "Team",
    senderLabel: "Alice",
  });
  assert.deepEqual(emptyGroupPlans, []);

  // 3. SpaceChannel uses current spaceMembers only and excludes stale conv.participantUserHexes.
  const channelPlans = planChatNotificationHints({
    conv: {
      kind: "SpaceChannel",
      conversationId: "channel:general",
      parentSpaceHex: spaceHex,
      rootPath: `/spaces/${spaceHex}/data/Chats/general`,
      title: "general",
      participantUserHexes: [selfHex, activePeerHex, removedPeerHex],
      createdAtMs: 1,
    },
    message: makeTextMessage({ authorUserHex: selfHex }),
    selfUserHex: selfHex,
    spaceMembers: [{ userHex: selfHex }, { userHex: activePeerHex }],
    spaceTitle: "Team",
    senderLabel: "Alice",
  });
  assert.equal(channelPlans.length, 1);
  assert.deepEqual(channelPlans[0].recipients, [activePeerHex]);
  assert.equal(channelPlans[0].recipients.includes(removedPeerHex), false);
});

test("extractMentionedUserHexes enforces leading and trailing token boundaries around @label", () => {
  const alHex = makeHexId(70);
  const alexHex = makeHexId(71);
  const members = [
    { userHex: alHex, role: "Editor", displayName: "al" },
    { userHex: alexHex, role: "Editor", displayName: "alex" },
  ];

  // Email addresses and prefix substrings MUST NOT false-match `@al`.
  assert.deepEqual(
    extractMentionedUserHexes("contact alice@al.example.com for access", members),
    [],
  );
  assert.deepEqual(extractMentionedUserHexes("ping @alex about the PR", members), [alexHex]);

  // Exact bounded mentions match cleanly at start, punctuation, or whitespace.
  assert.deepEqual(extractMentionedUserHexes("@al check this", members), [alHex]);
  assert.deepEqual(extractMentionedUserHexes("hi @al, please review", members), [alHex]);
  assert.deepEqual(extractMentionedUserHexes("(@al) and @alex!", members), [alHex, alexHex]);
});

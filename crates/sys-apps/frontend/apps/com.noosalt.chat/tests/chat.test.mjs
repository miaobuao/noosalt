import assert from "node:assert/strict";
import { test } from "node:test";
import { collectTransferables } from "../../../packages/sdk/src/transferables.ts";
import {
  DEFAULT_MESSAGE_PAGE_LIMIT,
  MAX_MESSAGE_PAGE_LIMIT,
  buildMemberChannelRecipients,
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
  sortMessagesChronologically,
} from "../src/chatModel.ts";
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
});

test("findExistingUnblockedDm skips parentAccessBlocked conversations", () => {
  const selfHex = "11".repeat(32);
  const bobHex = "22".repeat(32);
  const blockedDm = {
    conversationId: "priv:old",
    kind: "Dm",
    domainHex: "old",
    parentSpaceHex: "sp",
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

test("buildMemberChannelRecipients excludes self and deduplicates", () => {
  const self = "aa".repeat(32);
  const bob = "bb".repeat(32);
  const conv = {
    conversationId: "priv:111",
    kind: "PrivateGroup",
    domainHex: "111",
    parentSpaceHex: "sp",
    title: "G",
    participantUserHexes: [self.toUpperCase(), bob, bob.toUpperCase()],
    createdAtMs: 1,
    parentAccessBlocked: false,
    removedParticipantHexes: [],
  };
  assert.deepEqual(buildMemberChannelRecipients(conv, self), [bob]);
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
    resourceHex: "00".repeat(32),
    authorUserHex: self,
    authorDeviceHex: "11".repeat(32),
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

function createMemoryDraftVfs() {
  const dirs = new Set(["/var"]);
  const files = new Map();
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  return {
    files,
    async mkdir(path) {
      dirs.add(path);
    },
    async readdir(path) {
      if (!dirs.has(path)) {
        throw new Error(`NotFound: ${path}`);
      }
      const prefix = path.endsWith("/") ? path : `${path}/`;
      const out = [];
      for (const key of files.keys()) {
        if (!key.startsWith(prefix)) continue;
        const rest = key.slice(prefix.length);
        if (!rest || rest.includes("/")) continue;
        out.push({ name: rest, kind: "File" });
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
  };
}

test("draftStore isolates per-conversation drafts across DM and channel and survives reload", async () => {
  const vfs = createMemoryDraftVfs();
  const dmId = "priv:deadbeef0000111122223333444455556666777788889999aaaabbbbccccdddd";
  const channelId = "channel:general";

  // Initially empty without crashing when /var/drafts does not yet exist.
  const initial = await loadAllPersistedDrafts(vfs);
  assert.deepEqual(initial, { composerByConv: {}, failedDrafts: [] });

  const privateBytes = new Uint8Array(25);
  for (let i = 0; i < privateBytes.length; i += 1) privateBytes[i] = i + 1;

  // Save multi-chunk attachment in DM draft + separate text-only draft in #general.
  await saveComposerDraft(
    vfs,
    dmId,
    {
      text: "top secret dm text",
      attachment: { name: "confidential.bin", bytes: privateBytes },
    },
    10,
  );
  await saveComposerDraft(
    vfs,
    channelId,
    { text: "public hello", attachment: null },
    10,
  );

  // Simulate full reopen/reload reading only from persisted /var/drafts.
  const reloaded = await loadAllPersistedDrafts(vfs);
  assert.equal(reloaded.composerByConv[dmId]?.text, "top secret dm text");
  assert.equal(reloaded.composerByConv[dmId]?.attachment?.name, "confidential.bin");
  assert.deepEqual(reloaded.composerByConv[dmId]?.attachment?.bytes, privateBytes);
  assert.equal(reloaded.composerByConv[channelId]?.text, "public hello");
  assert.equal(reloaded.composerByConv[channelId]?.attachment, null);
  assert.equal(hasDraftContent(reloaded.composerByConv[dmId]), true);
  assert.equal(hasDraftContent({ text: "   ", attachment: null }), false);

  // Shrinking or clearing the DM attachment cleans up stale chunk files.
  await saveComposerDraft(vfs, dmId, { text: "text only now", attachment: null }, 10);
  const afterClearAtt = await loadAllPersistedDrafts(vfs);
  assert.equal(afterClearAtt.composerByConv[dmId]?.text, "text only now");
  assert.equal(afterClearAtt.composerByConv[dmId]?.attachment, null);
  assert.equal(
    Array.from(vfs.files.keys()).some((k) => k.includes(".part.")),
    false,
  );

  // Deleting on send removes persisted draft files completely.
  await deleteComposerDraft(vfs, dmId);
  const afterSend = await loadAllPersistedDrafts(vfs);
  assert.equal(afterSend.composerByConv[dmId], undefined);
  assert.equal(afterSend.composerByConv[channelId]?.text, "public hello");
});

test("draftStore persists failed outgoing drafts with attachments and tolerates corrupt files", async () => {
  const vfs = createMemoryDraftVfs();
  const payload = new Uint8Array([9, 8, 7, 6, 5, 4, 3, 2, 1]);
  await saveFailedDraft(
    vfs,
    {
      conversationId: "priv:abc",
      clientMessageId: "m_retry_1",
      body: "offline message",
      attachment: { name: "doc.pdf", bytes: payload },
      errorMessage: "temporary failure",
    },
    4,
  );
  // Inject a corrupt JSON file alongside valid drafts to confirm load resilience.
  await vfs.writeText(`${DRAFTS_DIR}/d_corrupt.json`, "{not valid json");

  const reloaded = await loadAllPersistedDrafts(vfs);
  assert.equal(reloaded.failedDrafts.length, 1);
  assert.equal(reloaded.failedDrafts[0]?.clientMessageId, "m_retry_1");
  assert.equal(reloaded.failedDrafts[0]?.body, "offline message");
  assert.equal(reloaded.failedDrafts[0]?.attachment?.name, "doc.pdf");
  assert.deepEqual(reloaded.failedDrafts[0]?.attachment?.bytes, payload);

  await deleteFailedDraft(vfs, "m_retry_1");
  const afterDismiss = await loadAllPersistedDrafts(vfs);
  assert.equal(afterDismiss.failedDrafts.length, 0);
  assert.equal(
    Array.from(vfs.files.keys()).some((k) => k.includes("f_")),
    false,
  );
});

test("draftStore interrupted attachment replacement preserves original bytes without hybrid corruption", async () => {
  const baseVfs = createMemoryDraftVfs();
  const dmId = "priv:generational_test";
  const originalBytes = new Uint8Array([1, 2, 3, 4, 5, 6]);
  await saveComposerDraft(
    baseVfs,
    dmId,
    { text: "keep original", attachment: { name: "original.bin", bytes: originalBytes } },
    3,
  );

  // Fault-injecting wrapper: fail on the 2nd chunk write during replacement.
  let writeBytesCalls = 0;
  const faultVfs = {
    ...baseVfs,
    async writeBytes(path, bytes) {
      writeBytesCalls += 1;
      if (writeBytesCalls === 2) {
        throw new Error("simulated crash mid-replacement");
      }
      return baseVfs.writeBytes(path, bytes);
    },
  };

  await assert.rejects(
    saveComposerDraft(
      faultVfs,
      dmId,
      {
        text: "replacing",
        attachment: {
          name: "replacement.bin",
          bytes: new Uint8Array([9, 9, 9, 8, 8, 8]),
        },
      },
      3,
    ),
    /simulated crash mid-replacement/,
  );

  const restored = await loadAllPersistedDrafts(baseVfs);
  assert.equal(restored.composerByConv[dmId]?.text, "keep original");
  assert.equal(restored.composerByConv[dmId]?.attachment?.name, "original.bin");
  assert.deepEqual(restored.composerByConv[dmId]?.attachment?.bytes, originalBytes);
});

test("commitOutgoingSendIntent persists retryable send intent before clearing composer", async () => {
  const vfs = createMemoryDraftVfs();
  const convId = "priv:send_intent_test";
  const att = { name: "invoice.pdf", bytes: new Uint8Array([10, 20, 30, 40, 50]) };
  await saveComposerDraft(vfs, convId, { text: "send this safely", attachment: att }, 2);

  // Transition composer draft into durable outgoing intent BEFORE RPC executes.
  await commitOutgoingSendIntent(
    vfs,
    {
      conversationId: convId,
      clientMessageId: "m_stable_42",
      body: "send this safely",
      attachment: att,
      errorMessage: "",
    },
    2,
  );

  // Simulate abrupt crash/reload right after composer clear and before RPC completes.
  const reloaded = await loadAllPersistedDrafts(vfs);
  assert.equal(reloaded.composerByConv[convId], undefined);
  assert.equal(reloaded.failedDrafts.length, 1);
  assert.equal(reloaded.failedDrafts[0]?.clientMessageId, "m_stable_42");
  assert.equal(reloaded.failedDrafts[0]?.body, "send this safely");
  assert.deepEqual(reloaded.failedDrafts[0]?.attachment?.bytes, att.bytes);

  // Once RPC commits, deleting the intent cleans both metadata and chunks.
  await deleteFailedDraft(vfs, "m_stable_42");
  const clean = await loadAllPersistedDrafts(vfs);
  assert.equal(clean.failedDrafts.length, 0);
  assert.equal(vfs.files.size, 0);
});

test("draftStore preserves live attachment bytes across real MessageChannel Transferable postMessage", async () => {
  const baseVfs = createMemoryDraftVfs();
  const { port1, port2 } = new MessageChannel();

  // Route writeBytes and simulated sendMessage RPC through a real MessageChannel using
  // the production SDK's collectTransferables(), which detaches transferred ArrayBuffers.
  let nextReqId = 1;
  const pending = new Map();
  port1.onmessage = (ev) => {
    const msg = ev.data;
    const entry = pending.get(msg.id);
    if (!entry) return;
    pending.delete(msg.id);
    if (msg.ok) entry.resolve(msg.result);
    else entry.reject(new Error(msg.error));
  };
  const uploadedParts = [];
  port2.onmessage = async (ev) => {
    const msg = ev.data;
    try {
      if (msg.method === "vfs.writeBytes") {
        await baseVfs.writeBytes(msg.params.path, msg.params.bytes);
        port2.postMessage({ id: msg.id, ok: true, result: null });
      } else if (msg.method === "uploadAttachmentBegin") {
        port2.postMessage({
          id: msg.id,
          ok: true,
          result: { uploadId: "up_mc_1", maxChunkBytes: 4, chunkBytesHint: 2 },
        });
      } else if (msg.method === "uploadAttachmentChunk") {
        uploadedParts.push({ offset: msg.params.offset, bytes: Array.from(msg.params.bytes) });
        port2.postMessage({
          id: msg.id,
          ok: true,
          result: { uploadId: msg.params.uploadId, receivedBytes: msg.params.offset + msg.params.bytes.byteLength },
        });
      } else if (msg.method === "uploadAttachmentCommit") {
        port2.postMessage({
          id: msg.id,
          ok: true,
          result: { name: "tiny.bin", resourceHex: "77".repeat(32), size: 3 },
        });
      } else if (msg.method === "sendMessage") {
        assert.deepEqual(msg.params.attachments, [{ resourceHex: "77".repeat(32), name: "tiny.bin" }]);
        port2.postMessage({ id: msg.id, ok: false, error: "offline send failure" });
      }
    } catch (err) {
      port2.postMessage({ id: msg.id, ok: false, error: String(err) });
    }
  };

  function postRpc(method, params) {
    const id = nextReqId;
    nextReqId += 1;
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject });
      const payload = { id, method, params };
      const transfer = collectTransferables(payload);
      port1.postMessage(payload, transfer);
    });
  }

  const channelVfs = {
    ...baseVfs,
    async writeBytes(path, bytes) {
      await postRpc("vfs.writeBytes", { path, bytes });
    },
  };
  const channelConn = {
    serviceId: "com.noosalt.conversations@1",
    connectionId: "conn_mc",
    call: (method, params) => postRpc(method, params),
    onEvent: () => () => {},
    close: async () => {},
  };

  try {
    const convId = "priv:message_channel_transfer";
    // 3-byte attachment chunked across MessageChannel Transferables.
    const att = { name: "tiny.bin", bytes: new Uint8Array([7, 8, 9]) };

    await saveComposerDraft(channelVfs, convId, { text: "hello", attachment: att });
    assert.equal(att.bytes.byteLength, 3, "saveComposerDraft must not detach live attachment");
    assert.deepEqual(Array.from(att.bytes), [7, 8, 9]);

    const intent = {
      conversationId: convId,
      clientMessageId: "m_mc_transfer_1",
      body: "hello",
      attachment: att,
      errorMessage: "",
    };
    await commitOutgoingSendIntent(channelVfs, intent);
    assert.equal(att.bytes.byteLength, 3, "commitOutgoingSendIntent must not detach live attachment");

    const uploaded = await streamUploadAttachment(channelConn, convId, att);
    assert.equal(uploaded.resourceHex, "77".repeat(32));
    assert.deepEqual(uploadedParts, [
      { offset: 0, bytes: [7, 8] },
      { offset: 2, bytes: [9] },
    ]);
    assert.equal(att.bytes.byteLength, 3, "streamUploadAttachment must not detach live attachment");

    await assert.rejects(
      channelConn.call("sendMessage", {
        conversationId: convId,
        clientMessageId: intent.clientMessageId,
        body: intent.body,
        attachments: [{ resourceHex: uploaded.resourceHex, name: att.name }],
      }),
      /offline send failure/,
    );
    assert.equal(att.bytes.byteLength, 3, "failed RPC must not detach live attachment");
    await saveFailedDraft(channelVfs, {
      ...intent,
      errorMessage: "offline send failure",
    });

    const reloaded = await loadAllPersistedDrafts(baseVfs);
    assert.equal(reloaded.failedDrafts.length, 1);
    assert.deepEqual(
      Array.from(reloaded.failedDrafts[0]?.attachment?.bytes ?? []),
      [7, 8, 9],
    );
  } finally {
    port1.close();
    port2.close();
  }
});

test("draftStore cleans up chunks on metadata write failure, reconciles interrupted send transition, and flags corrupt attachments", async () => {
  const baseVfs = createMemoryDraftVfs();
  const convId = "priv:recovery_boundaries";
  const origBytes = new Uint8Array([1, 2, 3, 4]);
  await saveComposerDraft(
    baseVfs,
    convId,
    { text: "v1", attachment: { name: "v1.bin", bytes: origBytes } },
    2,
  );
  const filesAfterV1 = new Set(baseVfs.files.keys());

  // 1. Metadata writeText failure must clean up newly written v2 chunks and leave v1 intact.
  const metaFaultVfs = {
    ...baseVfs,
    async writeText(path, text) {
      if (path.endsWith(".json")) {
        throw new Error("disk full on metadata write");
      }
      return baseVfs.writeText(path, text);
    },
  };
  await assert.rejects(
    saveComposerDraft(
      metaFaultVfs,
      convId,
      { text: "v2", attachment: { name: "v2.bin", bytes: new Uint8Array([9, 8, 7, 6]) } },
      2,
    ),
    /disk full on metadata write/,
  );
  assert.deepEqual(new Set(baseVfs.files.keys()), filesAfterV1);

  // 2. Crash between saveFailedDraft and deleteComposerDraft leaves both d_ and f_ on disk.
  // loadAllPersistedDrafts must reconcile by removing stale d_ and returning ONLY f_!
  const crashBeforeDeleteVfs = {
    ...baseVfs,
    async remove(path) {
      if (path.includes("/d_")) {
        throw new Error("simulated crash before composer delete");
      }
      return baseVfs.remove(path);
    },
  };
  await commitOutgoingSendIntent(
    crashBeforeDeleteVfs,
    {
      conversationId: convId,
      clientMessageId: "m_crash_window_1",
      body: "v1",
      attachment: { name: "v1.bin", bytes: origBytes },
      errorMessage: "",
    },
    2,
  );
  // Confirm BOTH d_ and f_ JSON files currently sit on disk before reload reconciliation.
  assert.ok(
    Array.from(baseVfs.files.keys()).some((k) => k.includes("/d_") && k.endsWith(".json")),
    "expected surviving composer metadata on disk prior to reconciliation",
  );
  assert.ok(
    Array.from(baseVfs.files.keys()).some((k) => k.includes("/f_") && k.endsWith(".json")),
    "expected persisted send intent metadata on disk prior to reconciliation",
  );
  const reconciled = await loadAllPersistedDrafts(baseVfs);
  assert.equal(reconciled.composerByConv[convId], undefined);
  assert.equal(
    Array.from(baseVfs.files.keys()).some((k) => k.includes("/d_")),
    false,
    "reconciliation must clean up superseded composer draft and chunks on disk",
  );
  assert.equal(reconciled.failedDrafts.length, 1);
  assert.equal(reconciled.failedDrafts[0]?.clientMessageId, "m_crash_window_1");
  assert.deepEqual(reconciled.failedDrafts[0]?.attachment?.bytes, origBytes);

  // Writing a brand new composer draft later (new draftNonce) coexists cleanly with failed draft.
  await saveComposerDraft(baseVfs, convId, { text: "brand new message", attachment: null }, 2);
  const withNewDraft = await loadAllPersistedDrafts(baseVfs);
  assert.equal(withNewDraft.composerByConv[convId]?.text, "brand new message");
  assert.equal(withNewDraft.failedDrafts.length, 1);

  // 3. Delete one attachment chunk of the failed draft: reload MUST surface attachmentCorrupt=true
  // instead of silently dropping the attachment to null and allowing a stripped retry.
  const failedChunkKey = Array.from(baseVfs.files.keys()).find(
    (k) => k.includes("/f_") && k.includes(".part.0"),
  );
  assert.ok(failedChunkKey, "expected persisted failed draft chunk file");
  baseVfs.files.delete(failedChunkKey);
  const corrupted = await loadAllPersistedDrafts(baseVfs);
  assert.equal(corrupted.failedDrafts.length, 1);
  assert.equal(corrupted.failedDrafts[0]?.attachment, null);
  assert.equal(corrupted.failedDrafts[0]?.attachmentCorrupt, true);
  assert.equal(corrupted.failedDrafts[0]?.corruptAttachmentName, "v1.bin");

  // 4. Editing or clearing text on a corrupt composer draft must preserve attachmentCorrupt
  // and surviving chunks until the user explicitly removes/replaces the corrupt attachment.
  const corruptConvId = "priv:corrupt_composer_guard";
  await saveComposerDraft(
    baseVfs,
    corruptConvId,
    { text: "initial", attachment: { name: "report.pdf", bytes: new Uint8Array([11, 22, 33, 44]) } },
    2,
  );
  const compChunk1 = Array.from(baseVfs.files.keys()).find(
    (k) => k.includes("/d_") && k.includes(".part.1"),
  );
  const compChunk0 = Array.from(baseVfs.files.keys()).find(
    (k) => k.includes("/d_") && k.includes(".part.0"),
  );
  assert.ok(compChunk0 && compChunk1, "expected 2 composer attachment chunks");
  baseVfs.files.delete(compChunk1);

  const loadedCorrupt = await loadAllPersistedDrafts(baseVfs);
  const corruptDraft = loadedCorrupt.composerByConv[corruptConvId];
  assert.equal(corruptDraft?.attachmentCorrupt, true);
  assert.equal(corruptDraft?.corruptAttachmentName, "report.pdf");

  // Edit text AND then clear text to "" while keeping attachmentCorrupt=true:
  // surviving part.0 and corrupt flag MUST persist across reload!
  await saveComposerDraft(baseVfs, corruptConvId, { ...corruptDraft, text: "edited text" }, 2);
  await saveComposerDraft(baseVfs, corruptConvId, { ...corruptDraft, text: "" }, 2);
  assert.ok(baseVfs.files.has(compChunk0), "surviving chunk must not be deleted while corrupt guard active");
  const afterEdits = await loadAllPersistedDrafts(baseVfs);
  assert.equal(afterEdits.composerByConv[corruptConvId]?.text, "");
  assert.equal(afterEdits.composerByConv[corruptConvId]?.attachmentCorrupt, true);
  assert.equal(afterEdits.composerByConv[corruptConvId]?.corruptAttachmentName, "report.pdf");

  // Explicitly removing the corrupt attachment (`attachmentCorrupt: false`, empty text) cleans everything.
  await saveComposerDraft(
    baseVfs,
    corruptConvId,
    { text: "", attachment: null, attachmentCorrupt: false },
    2,
  );
  const afterDismissCorrupt = await loadAllPersistedDrafts(baseVfs);
  assert.equal(afterDismissCorrupt.composerByConv[corruptConvId], undefined);
  assert.equal(baseVfs.files.has(compChunk0), false);
});

test("streamUploadAttachment and streamSaveAttachment support chunking, 0-byte payloads, cancellation, and error abort cleanup", async () => {
  const store = new Map();
  const calls = [];
  let seq = 1;
  let failAtUploadOffset = null;
  let cancelSaveDialog = false;
  let failSaveWriteOffset = null;

  const conn = {
    serviceId: "com.noosalt.conversations@1",
    connectionId: "conn_stream",
    onEvent: () => () => {},
    close: async () => {},
    async call(method, params, opts) {
      if (opts?.signal?.aborted) {
        const err = new Error("operation cancelled");
        err.name = "NoosaltError";
        err.code = "Cancelled";
        throw err;
      }
      calls.push({ method, params, hasSignal: Boolean(opts?.signal) });
      if (method === "uploadAttachmentBegin") {
        const uploadId = `attup_${seq++}`;
        store.set(uploadId, { name: params.name, chunks: [], total: 0 });
        return { uploadId, maxChunkBytes: 4, chunkBytesHint: 3 };
      }
      if (method === "uploadAttachmentChunk") {
        if (failAtUploadOffset !== null && params.offset === failAtUploadOffset) {
          throw new Error("chunk write failed");
        }
        const sess = store.get(params.uploadId);
        assert.equal(params.offset, sess.total);
        sess.chunks.push(new Uint8Array(params.bytes));
        sess.total += params.bytes.byteLength;
        return { uploadId: params.uploadId, receivedBytes: sess.total };
      }
      if (method === "uploadAttachmentCommit") {
        const sess = store.get(params.uploadId);
        store.delete(params.uploadId);
        const out = new Uint8Array(sess.total);
        let p = 0;
        for (const c of sess.chunks) {
          out.set(c, p);
          p += c.byteLength;
        }
        const resourceHex = `${seq}`.padStart(64, "a");
        store.set(resourceHex, out);
        return { name: sess.name, resourceHex, size: out.byteLength };
      }
      if (method === "uploadAttachmentAbort") {
        store.delete(params.uploadId);
        return {};
      }
      if (method === "readAttachmentRange") {
        const bytes = store.get(params.resourceHex);
        const end = Math.min(bytes.byteLength, params.offset + params.len);
        return {
          offset: params.offset,
          totalSize: bytes.byteLength,
          eof: end >= bytes.byteLength,
          data: bytes.slice(params.offset, end),
        };
      }
      throw new Error(`unexpected ${method}`);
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
      return { handleId: "h1", path: `/space/${s.name}`, displayPath: `/${s.name}`, name: s.name, mime: "application/octet-stream", action: "edit", writable: true };
    },
    async abortSaveAs(sessionId, opts) {
      calls.push({ method: "sys.abortSaveAs", params: { sessionId }, hasSignal: Boolean(opts?.signal) });
      saveSessions.delete(sessionId);
    },
  };

  // 1. Multi-chunk upload & download
  const payload = new Uint8Array([10, 20, 30, 40, 50, 60, 70]);
  const upRef = await streamUploadAttachment(conn, "channel:general", { name: "multi.bin", bytes: payload });
  assert.equal(upRef.size, 7);
  const savedTarget = await streamSaveAttachment(conn, sys, {
    conversationId: "channel:general",
    resourceHex: upRef.resourceHex,
    fileName: "multi.bin",
    expectedSize: upRef.size,
  });
  assert.equal(savedTarget?.name, "multi.bin");
  assert.deepEqual(Array.from(savedFiles.get("multi.bin")), Array.from(payload));

  // 2. 0-byte upload & download (0 chunk calls)
  calls.length = 0;
  const zeroRef = await streamUploadAttachment(conn, "channel:general", { name: "empty.bin", bytes: new Uint8Array(0) });
  assert.equal(zeroRef.size, 0);
  assert.equal(calls.some((c) => c.method === "uploadAttachmentChunk"), false);
  await streamSaveAttachment(conn, sys, {
    conversationId: "channel:general",
    resourceHex: zeroRef.resourceHex,
    fileName: "empty.bin",
    expectedSize: 0,
  });
  assert.equal(calls.some((c) => c.method === "sys.writeSaveAsChunk"), false);
  assert.deepEqual(Array.from(savedFiles.get("empty.bin")), []);

  // 3. Cancelled Save-As dialog returns null without reading chunks
  calls.length = 0;
  cancelSaveDialog = true;
  const cancelledRes = await streamSaveAttachment(conn, sys, {
    conversationId: "channel:general",
    resourceHex: upRef.resourceHex,
    fileName: "ignored.bin",
  });
  assert.equal(cancelledRes, null);
  assert.equal(calls.some((c) => c.method === "readAttachmentRange"), false);
  cancelSaveDialog = false;

  // 4. Mid-upload error and mid-save error trigger abort RPCs
  calls.length = 0;
  failAtUploadOffset = 3;
  await assert.rejects(
    streamUploadAttachment(conn, "channel:general", { name: "bad.bin", bytes: payload }),
    /chunk write failed/,
  );
  assert.equal(calls.some((c) => c.method === "uploadAttachmentAbort"), true);
  failAtUploadOffset = null;

  calls.length = 0;
  failSaveWriteOffset = 3;
  await assert.rejects(
    streamSaveAttachment(conn, sys, {
      conversationId: "channel:general",
      resourceHex: upRef.resourceHex,
      fileName: "bad_save.bin",
    }),
    /save chunk failed/,
  );
  assert.equal(calls.some((c) => c.method === "sys.abortSaveAs"), true);
  failSaveWriteOffset = null;

  // 5. AbortSignal cancellation calls abort without passing aborted signal
  calls.length = 0;
  const ac = new AbortController();
  const origCall = conn.call.bind(conn);
  conn.call = async (method, params, opts) => {
    const out = await origCall(method, params, opts);
    if (method === "uploadAttachmentChunk") ac.abort();
    return out;
  };
  await assert.rejects(
    streamUploadAttachment(conn, "channel:general", { name: "abort.bin", bytes: payload }, { signal: ac.signal }),
    (err) => err.code === "Cancelled",
  );
  const abortCall = calls.find((c) => c.method === "uploadAttachmentAbort");
  assert.ok(abortCall);
  assert.equal(abortCall.hasSignal, false);
});

import {
  For,
  Show,
  createMemo,
  createSignal,
  onCleanup,
  onMount,
} from "solid-js";
import {
  CAP_CONVERSATIONS,
  CAP_MEMBER_CHANNEL,
  noosalt,
  type ConversationMessage,
  type ConversationReceiptsResult,
  type ConversationSummary,
  type CreatePrivateConversationResult,
  type EffectiveMessageDeliveryStatus,
  type MemberInfo,
  type NoosaltServiceConnection,
  type PickedFilePayload,
  type SendConversationMessageResult,
  type ServiceEvent,
} from "@noosalt/sdk";
import { useLocale, useNoosaltEnv } from "@noosalt/sdk-solid";
import { EmptyState, PromptModal } from "@noosalt/ui";
import {
  DEFAULT_MESSAGE_PAGE_LIMIT,
  MAX_MESSAGE_PAGE_LIMIT,
  buildMemberChannelRecipients,
  clampMessageLimit,
  findExistingUnblockedDm,
  findLatestPeerMessage,
  formatByteSize,
  formatMessageTime,
  generateClientMessageId,
  groupConversations,
  mergeConversationMessage,
  pruneExpiredTyping,
  resolveConversationDisplayTitle,
  resolveEffectiveDeliveryStatus,
  shortHex,
  sortMessagesChronologically,
} from "./chatModel";
import { streamSaveAttachment, streamUploadAttachment } from "./chatTransfer";
import { getChatDict } from "./locales";
import {
  EMPTY_CONVERSATION_DRAFT,
  commitOutgoingSendIntent,
  deleteComposerDraft,
  deleteFailedDraft,
  hasDraftContent,
  loadAllPersistedDrafts,
  saveComposerDraft,
  saveFailedDraft,
  type ConversationDraft,
  type FailedOutgoingDraft,
} from "./draftStore";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const DRAFT_SAVE_DEBOUNCE_MS = 250;

export function App() {
  const locale = useLocale();
  const env = useNoosaltEnv();
  const dict = createMemo(() => getChatDict(locale()));

  const [conversations, setConversations] = createSignal<ConversationSummary[]>([]);
  const [members, setMembers] = createSignal<MemberInfo[]>([]);
  const [activeId, setActiveId] = createSignal<string | null>(null);
  const [messagesByConv, setMessagesByConv] = createSignal<
    Record<string, ConversationMessage[]>
  >({});
  const [receiptsByConv, setReceiptsByConv] = createSignal<
    Record<string, ConversationReceiptsResult>
  >({});
  const [failedDrafts, setFailedDrafts] = createSignal<FailedOutgoingDraft[]>([]);
  const [inFlightMessageIds, setInFlightMessageIds] = createSignal<string[]>([]);
  const [typingByConv, setTypingByConv] = createSignal<
    Record<string, Record<string, number>>
  >({});
  const [draftsByConv, setDraftsByConv] = createSignal<
    Record<string, ConversationDraft>
  >({});
  const [limitByConv, setLimitByConv] = createSignal<Record<string, number>>({});
  const [sending, setSending] = createSignal(false);
  const [loading, setLoading] = createSignal(true);
  const [errorMsg, setErrorMsg] = createSignal<string | null>(null);
  const [mobilePane, setMobilePane] = createSignal<"list" | "thread">("thread");

  const [channelModalOpen, setChannelModalOpen] = createSignal(false);
  const [dmModalOpen, setDmModalOpen] = createSignal(false);
  const [groupModalOpen, setGroupModalOpen] = createSignal(false);
  const [groupTitle, setGroupTitle] = createSignal("");
  const [groupSelectedPeers, setGroupSelectedPeers] = createSignal<string[]>([]);
  const [modalBusy, setModalBusy] = createSignal(false);

  let convConn: NoosaltServiceConnection | null = null;
  let mcConn: NoosaltServiceConnection | null = null;
  let refreshTimer: ReturnType<typeof setTimeout> | null = null;
  let typingCleanupTimer: ReturnType<typeof setInterval> | null = null;
  let messagesScrollEl: HTMLDivElement | undefined;
  let lastTypingSentAt = 0;
  let lastTypingConvId = "";
  const lastMarkedReadByConv = new Map<string, { sentAtMs: number; messageId: string }>();
  const draftDebounceTimers = new Map<string, ReturnType<typeof setTimeout>>();
  const draftWriteQueue = new Map<string, Promise<void>>();
  const locallyTouchedDrafts = new Set<string>();
  const locallyTouchedFailedIds = new Set<string>();
  const lifecycleAbort = new AbortController();
  let vfsReady = false;
  let disposed = false;

  const selfHex = createMemo(() =>
    String(env().userHex || "").trim().toLowerCase(),
  );
  const grouped = createMemo(() => groupConversations(conversations()));
  const otherMembers = createMemo(() => {
    const self = selfHex();
    return members().filter(
      (m) => String(m.userHex || "").trim().toLowerCase() !== self,
    );
  });
  const activeConv = createMemo(() => {
    const id = activeId();
    return conversations().find((c) => c.conversationId === id) || null;
  });
  const activeDraft = createMemo<ConversationDraft>(() => {
    const id = activeId();
    if (!id) return EMPTY_CONVERSATION_DRAFT;
    return draftsByConv()[id] ?? EMPTY_CONVERSATION_DRAFT;
  });
  const composerText = createMemo(() => activeDraft().text);
  const pendingAttachment = createMemo(() => activeDraft().attachment);
  const activeMessages = createMemo(() => {
    const id = activeId();
    if (!id) return [];
    return messagesByConv()[id] || [];
  });
  const activeMessageLimit = createMemo(() => {
    const id = activeId();
    return clampMessageLimit(id ? limitByConv()[id] : undefined);
  });
  const activeFailedDrafts = createMemo(() => {
    const id = activeId();
    if (!id) return [];
    const inflight = inFlightMessageIds();
    return failedDrafts().filter(
      (d) =>
        d.conversationId === id && !inflight.includes(d.clientMessageId),
    );
  });
  const activeTypingUsers = createMemo(() => {
    const id = activeId();
    if (!id) return [];
    const perUser = typingByConv()[id];
    if (!perUser) return [];
    return Object.keys(pruneExpiredTyping(perUser, Date.now()));
  });
  const canSendInActive = createMemo(() => {
    const conv = activeConv();
    if (!conv) return false;
    if (conv.parentAccessBlocked) return false;
    if (conv.kind === "SpaceChannel" && !env().canWriteSpace) return false;
    return true;
  });

  function conversationHasDraft(conversationId: string): boolean {
    if (hasDraftContent(draftsByConv()[conversationId])) {
      return true;
    }
    return failedDrafts().some((d) => d.conversationId === conversationId);
  }

  function enqueueVfsOp(key: string, op: () => Promise<void>): Promise<void> {
    if (!vfsReady) return Promise.resolve();
    const prev = draftWriteQueue.get(key) ?? Promise.resolve();
    const next = prev
      .catch(() => {})
      .then(op);
    draftWriteQueue.set(
      key,
      next.catch(() => {}),
    );
    return next;
  }

  function persistComposerDraftNow(conversationId: string, draft: ConversationDraft) {
    const existingTimer = draftDebounceTimers.get(conversationId);
    if (existingTimer) {
      clearTimeout(existingTimer);
      draftDebounceTimers.delete(conversationId);
    }
    const snapshot: ConversationDraft = {
      text: draft.text,
      attachment: draft.attachment,
      ...(draft.attachmentCorrupt
        ? {
            attachmentCorrupt: true,
            corruptAttachmentName: draft.corruptAttachmentName,
          }
        : {}),
    };
    enqueueVfsOp(`c:${conversationId}`, () =>
      snapshot.text.length === 0 &&
      snapshot.attachment === null &&
      !snapshot.attachmentCorrupt
        ? deleteComposerDraft(noosalt.vfs, conversationId)
        : saveComposerDraft(noosalt.vfs, conversationId, snapshot),
    ).catch(() => {});
  }

  function scheduleComposerDraftPersist(conversationId: string) {
    const existingTimer = draftDebounceTimers.get(conversationId);
    if (existingTimer) {
      clearTimeout(existingTimer);
    }
    const timer = setTimeout(() => {
      draftDebounceTimers.delete(conversationId);
      const latest = draftsByConv()[conversationId] ?? EMPTY_CONVERSATION_DRAFT;
      persistComposerDraftNow(conversationId, latest);
    }, DRAFT_SAVE_DEBOUNCE_MS);
    draftDebounceTimers.set(conversationId, timer);
  }

  function flushComposerDraft(conversationId: string | null) {
    if (!conversationId) return;
    const pendingTimer = draftDebounceTimers.get(conversationId);
    if (!pendingTimer) return;
    clearTimeout(pendingTimer);
    draftDebounceTimers.delete(conversationId);
    const latest = draftsByConv()[conversationId] ?? EMPTY_CONVERSATION_DRAFT;
    persistComposerDraftNow(conversationId, latest);
  }

  function flushAllPendingComposerDrafts() {
    for (const convId of Array.from(draftDebounceTimers.keys())) {
      flushComposerDraft(convId);
    }
  }

  function setConversationDraft(
    conversationId: string,
    updater: (prev: ConversationDraft) => ConversationDraft,
    immediate: boolean,
  ) {
    locallyTouchedDrafts.add(conversationId);
    let updatedDraft: ConversationDraft = EMPTY_CONVERSATION_DRAFT;
    setDraftsByConv((prev) => {
      const current = prev[conversationId] ?? EMPTY_CONVERSATION_DRAFT;
      updatedDraft = updater(current);
      if (
        updatedDraft.text.length === 0 &&
        updatedDraft.attachment === null &&
        !updatedDraft.attachmentCorrupt
      ) {
        if (!(conversationId in prev)) return prev;
        const copy = { ...prev };
        delete copy[conversationId];
        return copy;
      }
      return {
        ...prev,
        [conversationId]: updatedDraft,
      };
    });
    if (immediate) {
      persistComposerDraftNow(conversationId, updatedDraft);
    } else {
      scheduleComposerDraftPersist(conversationId);
    }
  }

  function persistFailedDraftNow(draft: FailedOutgoingDraft): Promise<void> {
    locallyTouchedFailedIds.add(draft.clientMessageId);
    return enqueueVfsOp(`f:${draft.clientMessageId}`, () =>
      saveFailedDraft(noosalt.vfs, draft),
    );
  }

  function removePersistedFailedDraftNow(clientMessageId: string): Promise<void> {
    locallyTouchedFailedIds.add(clientMessageId);
    return enqueueVfsOp(`f:${clientMessageId}`, () =>
      deleteFailedDraft(noosalt.vfs, clientMessageId),
    );
  }

  function errText(err: unknown, fallback: string): string {
    if (err instanceof Error && err.message.trim().length > 0) {
      return err.message;
    }
    return fallback;
  }

  function displayTitle(conv: ConversationSummary): string {
    const d = dict();
    return resolveConversationDisplayTitle(
      conv,
      selfHex(),
      d.directMessageFallback,
      d.privateGroupFallback,
    );
  }

  function scrollToBottom() {
    requestAnimationFrame(() => {
      if (messagesScrollEl) {
        messagesScrollEl.scrollTop = messagesScrollEl.scrollHeight;
      }
    });
  }

  function maybeMarkConversationRead(
    conversationId: string,
    messages: ConversationMessage[],
  ) {
    if (!convConn || disposed || conversationId.startsWith("channel:")) return;
    const latest = findLatestPeerMessage(messages, selfHex());
    if (!latest) return;
    const prev = lastMarkedReadByConv.get(conversationId);
    if (
      prev &&
      (prev.sentAtMs > latest.sentAtMs ||
        (prev.sentAtMs === latest.sentAtMs &&
          prev.messageId >= latest.messageId))
    ) {
      return;
    }
    lastMarkedReadByConv.set(conversationId, {
      sentAtMs: latest.sentAtMs,
      messageId: latest.messageId,
    });
    convConn
      .call("markRead", {
        conversationId,
        upToMessageId: latest.messageId,
        upToSentAtMs: latest.sentAtMs,
      })
      .catch(() => {
        lastMarkedReadByConv.delete(conversationId);
      });
  }

  async function refreshMessages(
    conversationId: string,
    opts?: { scroll?: boolean; limitOverride?: number },
  ) {
    if (!convConn || disposed) return;
    const isPrivate = !conversationId.startsWith("channel:");
    const limit = clampMessageLimit(
      opts?.limitOverride ?? limitByConv()[conversationId],
    );
    const [list, receiptRes] = await Promise.all([
      convConn.call<ConversationMessage[]>("listMessages", {
        conversationId,
        limit,
      }),
      isPrivate
        ? convConn
            .call<ConversationReceiptsResult>("receipts", { conversationId })
            .catch(() => null)
        : Promise.resolve(null),
    ]);
    if (disposed) return;
    const items = sortMessagesChronologically(Array.isArray(list) ? list : []);
    setMessagesByConv((prev) => ({
      ...prev,
      [conversationId]: items,
    }));
    // Reconcile any persisted send intent whose sendMessage RPC already committed
    // before an abrupt reload/crash prevented deleteFailedDraft from finishing.
    const self = selfHex();
    const committedOwnIds = new Set(
      items
        .filter(
          (m) =>
            !self ||
            String(m.authorUserHex || "")
              .trim()
              .toLowerCase() === self,
        )
        .map((m) => m.messageId),
    );
    if (committedOwnIds.size > 0) {
      const staleIntents = failedDrafts().filter(
        (d) =>
          d.conversationId === conversationId &&
          committedOwnIds.has(d.clientMessageId),
      );
      if (staleIntents.length > 0) {
        const staleSet = new Set(staleIntents.map((d) => d.clientMessageId));
        setFailedDrafts((prev) =>
          prev.filter((d) => !staleSet.has(d.clientMessageId)),
        );
        for (const stale of staleIntents) {
          removePersistedFailedDraftNow(stale.clientMessageId).catch(() => {});
        }
      }
    }
    if (receiptRes) {
      setReceiptsByConv((prev) => ({
        ...prev,
        [conversationId]: receiptRes,
      }));
    }
    if (activeId() === conversationId) {
      maybeMarkConversationRead(conversationId, items);
      if (opts?.scroll !== false) {
        scrollToBottom();
      }
    }
  }

  async function loadOlderMessages() {
    const convId = activeId();
    if (!convId || !convConn) return;
    const current = clampMessageLimit(limitByConv()[convId]);
    if (current >= MAX_MESSAGE_PAGE_LIMIT) return;
    const nextLimit = clampMessageLimit(current + DEFAULT_MESSAGE_PAGE_LIMIT);
    setLimitByConv((prev) => ({ ...prev, [convId]: nextLimit }));
    try {
      await refreshMessages(convId, { scroll: false, limitOverride: nextLimit });
    } catch (err) {
      if (!disposed) {
        setErrorMsg(errText(err, dict().loadFailed));
      }
    }
  }

  async function refreshAll(quiet = false) {
    if (!convConn || disposed) return;
    try {
      const [convList, memberList] = await Promise.all([
        convConn.call<ConversationSummary[]>("list", {}),
        noosalt.members.list().catch(() => [] as MemberInfo[]),
      ]);
      if (disposed) return;
      const items = Array.isArray(convList) ? convList : [];
      setConversations(items);
      if (Array.isArray(memberList)) {
        setMembers(memberList);
      }

      const current = activeId();
      const validCurrent =
        current && items.some((c) => c.conversationId === current)
          ? current
          : null;
      const nextId =
        validCurrent ??
        items.find((c) => c.conversationId === "channel:general")?.conversationId ??
        items[0]?.conversationId ??
        null;

      if (nextId !== current) {
        setActiveId(nextId);
      }
      if (nextId) {
        await refreshMessages(nextId);
      }
      if (!quiet) setErrorMsg(null);
    } catch (err) {
      if (!quiet) {
        setErrorMsg(errText(err, dict().loadFailed));
      }
    } finally {
      setLoading(false);
    }
  }

  function scheduleRefresh() {
    if (disposed) return;
    if (refreshTimer) clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => {
      refreshTimer = null;
      refreshAll(true).catch(() => {});
    }, 200);
  }

  function handleMemberChannelEvent(ev: ServiceEvent) {
    if (!ev.channel) return;
    let parsed: { conversationId?: unknown } = {};
    if (ev.payload && ev.payload.byteLength > 0) {
      try {
        parsed = JSON.parse(textDecoder.decode(ev.payload)) as {
          conversationId?: unknown;
        };
      } catch {
        // Ignore malformed advisory JSON.
      }
    }
    const convId =
      typeof parsed.conversationId === "string" ? parsed.conversationId : "";

    if (ev.channel === "chat.typing" && convId && ev.senderUserHex) {
      const sender = ev.senderUserHex.trim().toLowerCase();
      if (sender && sender !== selfHex()) {
        setTypingByConv((prev) => ({
          ...prev,
          [convId]: {
            ...prev[convId],
            [sender]: Date.now(),
          },
        }));
      }
      return;
    }

    if (ev.channel === "chat.notify") {
      scheduleRefresh();
    }
  }

  function sendMemberSignal(
    conv: ConversationSummary,
    channel: string,
    payloadObj: Record<string, unknown>,
  ) {
    if (!mcConn || conv.parentAccessBlocked) return;
    const recipients = buildMemberChannelRecipients(conv, selfHex());
    if (recipients.length === 0) return;
    const payload = textEncoder.encode(JSON.stringify(payloadObj));
    mcConn
      .call("send", {
        recipientUserHexes: recipients,
        channel,
        payload,
      })
      .catch(() => {});
  }

  function handleComposerInput(nextValue: string) {
    const conv = activeConv();
    if (!conv) return;
    setConversationDraft(
      conv.conversationId,
      (prev) => ({ ...prev, text: nextValue }),
      nextValue.length === 0,
    );
    if (!nextValue.trim() || !canSendInActive()) return;
    const now = Date.now();
    if (
      lastTypingConvId === conv.conversationId &&
      now - lastTypingSentAt < 2000
    ) {
      return;
    }
    lastTypingConvId = conv.conversationId;
    lastTypingSentAt = now;
    sendMemberSignal(conv, "chat.typing", {
      conversationId: conv.conversationId,
    });
  }

  async function selectConversation(convId: string) {
    const prevId = activeId();
    if (prevId && prevId !== convId) {
      flushComposerDraft(prevId);
    }
    setActiveId(convId);
    setMobilePane("thread");
    try {
      await refreshMessages(convId);
    } catch (err) {
      setErrorMsg(errText(err, dict().loadFailed));
    }
  }

  async function createChannel(rawTitle: string) {
    if (!convConn || modalBusy()) return;
    setModalBusy(true);
    try {
      const created = await convConn.call<ConversationSummary>(
        "createChannel",
        { title: rawTitle },
      );
      setChannelModalOpen(false);
      await refreshAll(true);
      if (created?.conversationId) {
        await selectConversation(created.conversationId);
        sendMemberSignal(created, "chat.notify", {
          conversationId: created.conversationId,
        });
      }
      setErrorMsg(null);
    } catch (err) {
      setErrorMsg(errText(err, dict().actionFailed));
    } finally {
      setModalBusy(false);
    }
  }

  async function openOrCreateDm(peerUserHex: string) {
    if (!convConn || modalBusy()) return;
    const existing = findExistingUnblockedDm(
      conversations(),
      peerUserHex,
      selfHex(),
    );
    if (existing) {
      setDmModalOpen(false);
      await selectConversation(existing.conversationId);
      return;
    }
    setModalBusy(true);
    try {
      const res = await convConn.call<CreatePrivateConversationResult>(
        "createPrivate",
        {
          kind: "Dm",
          participantUserHexes: [peerUserHex],
        },
      );
      setDmModalOpen(false);
      await refreshAll(true);
      if (res?.conversation?.conversationId) {
        await selectConversation(res.conversation.conversationId);
        sendMemberSignal(res.conversation, "chat.notify", {
          conversationId: res.conversation.conversationId,
        });
      }
      setErrorMsg(null);
    } catch (err) {
      setErrorMsg(errText(err, dict().actionFailed));
    } finally {
      setModalBusy(false);
    }
  }

  function openNewGroupModal(preselectPeers: string[]) {
    setGroupTitle("");
    const self = selfHex();
    const cleaned = preselectPeers
      .map((u) => u.trim().toLowerCase())
      .filter((u) => Boolean(u) && u !== self);
    setGroupSelectedPeers(Array.from(new Set(cleaned)));
    setGroupModalOpen(true);
  }

  function toggleGroupPeer(userHex: string) {
    const clean = userHex.trim().toLowerCase();
    setGroupSelectedPeers((prev) =>
      prev.includes(clean) ? prev.filter((p) => p !== clean) : [...prev, clean],
    );
  }

  async function createPrivateGroup() {
    if (!convConn || modalBusy()) return;
    const peers = groupSelectedPeers();
    if (peers.length === 0) return;
    setModalBusy(true);
    try {
      const cleanTitle = groupTitle().trim();
      const res = await convConn.call<CreatePrivateConversationResult>(
        "createPrivate",
        {
          kind: "PrivateGroup",
          title: cleanTitle || null,
          participantUserHexes: peers,
        },
      );
      setGroupModalOpen(false);
      await refreshAll(true);
      if (res?.conversation?.conversationId) {
        await selectConversation(res.conversation.conversationId);
        sendMemberSignal(res.conversation, "chat.notify", {
          conversationId: res.conversation.conversationId,
        });
      }
      setErrorMsg(null);
    } catch (err) {
      setErrorMsg(errText(err, dict().actionFailed));
    } finally {
      setModalBusy(false);
    }
  }

  async function pickAttachment() {
    const conv = activeConv();
    if (!conv) return;
    try {
      const picked = await noosalt.sys.pickFiles();
      const first = Array.isArray(picked) ? picked[0] : undefined;
      if (!first) return;
      setConversationDraft(
        conv.conversationId,
        (prev) => ({
          ...prev,
          attachment: first,
          attachmentCorrupt: false,
          corruptAttachmentName: undefined,
        }),
        true,
      );
      setErrorMsg(null);
    } catch (err) {
      setErrorMsg(errText(err, dict().actionFailed));
    }
  }

  function clearActivePendingAttachment() {
    const conv = activeConv();
    if (!conv) return;
    setConversationDraft(
      conv.conversationId,
      (prev) => ({
        ...prev,
        attachment: null,
        attachmentCorrupt: false,
        corruptAttachmentName: undefined,
      }),
      true,
    );
  }

  async function executeSend(
    conv: ConversationSummary,
    clientMessageId: string,
    body: string,
    attachment: PickedFilePayload | null,
  ) {
    if (!convConn) return;
    setSending(true);
    setInFlightMessageIds((prev) =>
      prev.includes(clientMessageId) ? prev : [...prev, clientMessageId],
    );
    try {
      let attachmentRefs: Array<{ resourceHex: string; name: string }> | undefined;
      if (attachment) {
        const uploaded = await streamUploadAttachment(
          convConn,
          conv.conversationId,
          attachment,
          { signal: lifecycleAbort.signal },
        );
        attachmentRefs = [
          {
            resourceHex: uploaded.resourceHex,
            name: attachment.name,
          },
        ];
      }
      const params: Record<string, unknown> = {
        conversationId: conv.conversationId,
        clientMessageId,
        body,
      };
      if (attachmentRefs) {
        params.attachments = attachmentRefs;
      }
      const res = await convConn.call<SendConversationMessageResult>(
        "sendMessage",
        params,
        { signal: lifecycleAbort.signal },
      );
      if (disposed) return;
      setFailedDrafts((prev) =>
        prev.filter((d) => d.clientMessageId !== clientMessageId),
      );
      await removePersistedFailedDraftNow(clientMessageId).catch(() => {});
      if (res?.message) {
        setMessagesByConv((prev) => ({
          ...prev,
          [conv.conversationId]: mergeConversationMessage(
            prev[conv.conversationId] || [],
            res.message,
          ),
        }));
        scrollToBottom();
      } else {
        await refreshMessages(conv.conversationId);
      }
      sendMemberSignal(conv, "chat.notify", {
        conversationId: conv.conversationId,
      });
      setErrorMsg(null);
    } catch (err) {
      if (disposed) return;
      const msg = errText(err, dict().actionFailed);
      const failedRecord: FailedOutgoingDraft = {
        conversationId: conv.conversationId,
        clientMessageId,
        body,
        attachment,
        errorMessage: msg,
      };
      setFailedDrafts((prev) => {
        const rest = prev.filter((d) => d.clientMessageId !== clientMessageId);
        return [...rest, failedRecord];
      });
      persistFailedDraftNow(failedRecord).catch(() => {});
    } finally {
      setInFlightMessageIds((prev) =>
        prev.filter((id) => id !== clientMessageId),
      );
      setSending(false);
    }
  }

  async function submitComposer() {
    const conv = activeConv();
    if (!conv || !canSendInActive() || sending()) return;
    const draft = draftsByConv()[conv.conversationId] ?? EMPTY_CONVERSATION_DRAFT;
    if (draft.attachmentCorrupt) {
      setErrorMsg(
        dict().draftAttachmentCorrupt(draft.corruptAttachmentName || ""),
      );
      return;
    }
    const body = draft.text.trim();
    const att = draft.attachment;
    if (!body && !att) return;

    const clientMessageId = generateClientMessageId();
    const existingTimer = draftDebounceTimers.get(conv.conversationId);
    if (existingTimer) {
      clearTimeout(existingTimer);
      draftDebounceTimers.delete(conv.conversationId);
    }
    const outgoingIntent: FailedOutgoingDraft = {
      conversationId: conv.conversationId,
      clientMessageId,
      body,
      attachment: att,
      errorMessage: "",
    };

    // Persist the durable outgoing intent (with its stable idempotent clientMessageId)
    // BEFORE removing the persisted composer draft or dispatching the RPC.
    setSending(true);
    setInFlightMessageIds((prev) =>
      prev.includes(clientMessageId) ? prev : [...prev, clientMessageId],
    );
    locallyTouchedDrafts.add(conv.conversationId);
    locallyTouchedFailedIds.add(clientMessageId);
    try {
      await enqueueVfsOp(`c:${conv.conversationId}`, () =>
        enqueueVfsOp(`f:${clientMessageId}`, () =>
          commitOutgoingSendIntent(noosalt.vfs, outgoingIntent),
        ),
      );
    } catch (err) {
      setInFlightMessageIds((prev) =>
        prev.filter((id) => id !== clientMessageId),
      );
      setSending(false);
      setErrorMsg(errText(err, dict().actionFailed));
      return;
    }

    setDraftsByConv((prev) => {
      if (!(conv.conversationId in prev)) return prev;
      const copy = { ...prev };
      delete copy[conv.conversationId];
      return copy;
    });
    await executeSend(conv, clientMessageId, body, att);
  }

  async function retryDraft(draft: FailedOutgoingDraft) {
    if (draft.attachmentCorrupt) {
      setErrorMsg(
        dict().draftAttachmentCorrupt(draft.corruptAttachmentName || ""),
      );
      return;
    }
    const conv = conversations().find(
      (c) => c.conversationId === draft.conversationId,
    );
    if (!conv || sending()) return;
    await executeSend(
      conv,
      draft.clientMessageId,
      draft.body,
      draft.attachment,
    );
  }

  function dismissDraft(clientMessageId: string) {
    setFailedDrafts((prev) =>
      prev.filter((d) => d.clientMessageId !== clientMessageId),
    );
    removePersistedFailedDraftNow(clientMessageId).catch(() => {});
  }

  async function saveAttachment(
    conversationId: string,
    resourceHex: string,
    fileName: string,
    expectedSize?: number,
  ) {
    if (!convConn) return;
    try {
      await streamSaveAttachment(
        convConn,
        noosalt.sys,
        { conversationId, resourceHex, fileName, expectedSize },
        { signal: lifecycleAbort.signal },
      );
    } catch (err) {
      if (!disposed) {
        setErrorMsg(errText(err, dict().actionFailed));
      }
    }
  }

  function deliveryLabel(status: EffectiveMessageDeliveryStatus): string {
    const d = dict();
    if (status === "Read") return d.statusRead;
    if (status === "Delivered") return d.statusDelivered;
    if (status === "CustodianStored") return d.statusCustodian;
    return d.statusPending;
  }

  function typingSummary(): string {
    const users = activeTypingUsers();
    if (users.length === 0) return "";
    if (users.length === 1) {
      return dict().typingOne(shortHex(users[0] || ""));
    }
    return dict().typingMany;
  }

  onMount(() => {
    let offMcEvent: (() => void) | null = null;
    const offSpace = noosalt.onSpaceChange(() => {
      scheduleRefresh();
    });

    typingCleanupTimer = setInterval(() => {
      const now = Date.now();
      setTypingByConv((prev) => {
        let changed = false;
        const next: Record<string, Record<string, number>> = {};
        for (const [cid, perUser] of Object.entries(prev)) {
          const pruned = pruneExpiredTyping(perUser, now);
          if (Object.keys(pruned).length !== Object.keys(perUser).length) {
            changed = true;
          }
          if (Object.keys(pruned).length > 0) {
            next[cid] = pruned;
          }
        }
        return changed ? next : prev;
      });
    }, 1000);

    const handlePageHide = () => {
      flushAllPendingComposerDrafts();
    };
    window.addEventListener("pagehide", handlePageHide);

    noosalt
      .ready()
      .then(async () => {
        if (disposed) return;
        vfsReady = true;
        const [cConn, mConn, persisted] = await Promise.all([
          noosalt.connect(CAP_CONVERSATIONS, "1"),
          noosalt.connect(CAP_MEMBER_CHANNEL, "1"),
          loadAllPersistedDrafts(noosalt.vfs).catch(() => ({
            composerByConv: {},
            failedDrafts: [],
          })),
        ]);
        if (disposed) {
          cConn.close().catch(() => {});
          mConn.close().catch(() => {});
          return;
        }
        setDraftsByConv((prev) => {
          const merged: Record<string, ConversationDraft> = { ...prev };
          for (const [cid, draft] of Object.entries(persisted.composerByConv)) {
            if (!locallyTouchedDrafts.has(cid)) {
              merged[cid] = draft;
            }
          }
          return merged;
        });
        if (persisted.failedDrafts.length > 0) {
          setFailedDrafts((prev) => {
            const seen = new Set(prev.map((d) => d.clientMessageId));
            const restored = persisted.failedDrafts.filter(
              (d) =>
                !seen.has(d.clientMessageId) &&
                !locallyTouchedFailedIds.has(d.clientMessageId),
            );
            return restored.length > 0 ? [...restored, ...prev] : prev;
          });
        }
        convConn = cConn;
        mcConn = mConn;
        offMcEvent = mConn.onEvent(handleMemberChannelEvent);
        await refreshAll(false);
      })
      .catch((err) => {
        if (!disposed) {
          setLoading(false);
          setErrorMsg(errText(err, dict().loadFailed));
        }
      });

    onCleanup(() => {
      flushAllPendingComposerDrafts();
      disposed = true;
      lifecycleAbort.abort();
      window.removeEventListener("pagehide", handlePageHide);
      if (refreshTimer) clearTimeout(refreshTimer);
      if (typingCleanupTimer) clearInterval(typingCleanupTimer);
      offSpace();
      offMcEvent?.();
      convConn?.close().catch(() => {});
      mcConn?.close().catch(() => {});
      convConn = null;
      mcConn = null;
    });
  });

  return (
    <div class="chat-shell" data-mobile-pane={mobilePane()}>
      <aside class="chat-sidebar">
        <div class="ns-bar">
          <span class="bar-title">{dict().title}</span>
          <span class="bar-spacer" />
          <button
            type="button"
            class="ns-icon-btn"
            id="refreshChatsBtn"
            title={dict().refresh}
            aria-label={dict().refresh}
            onClick={() => {
              refreshAll(false).catch(() => {});
            }}
          >
            <svg
              width="16"
              height="16"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              stroke-linecap="round"
              stroke-linejoin="round"
            >
              <polyline points="23 4 23 10 17 10" />
              <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10" />
            </svg>
          </button>
        </div>

        <div class="chat-sidebar-scroll">
          <div class="chat-section">
            <div class="chat-section-head">
              <span class="chat-section-label">{dict().channelsSection}</span>
              <Show when={env().canWriteSpace}>
                <button
                  type="button"
                  class="chat-mini-btn"
                  id="newChannelBtn"
                  title={dict().newChannel}
                  aria-label={dict().newChannel}
                  onClick={() => setChannelModalOpen(true)}
                >
                  +
                </button>
              </Show>
            </div>
            <For each={grouped().channels}>
              {(conv) => (
                <button
                  type="button"
                  class={`ns-list-item conv-item${activeId() === conv.conversationId ? " active" : ""}`}
                  data-conv-id={conv.conversationId}
                  onClick={() => {
                    selectConversation(conv.conversationId).catch(() => {});
                  }}
                >
                  <span class="conv-item-main">
                    <span class="conv-glyph">#</span>
                    <span class="ns-truncate">
                      {displayTitle(conv).replace(/^#/, "")}
                    </span>
                  </span>
                  <Show
                    when={
                      activeId() !== conv.conversationId &&
                      conversationHasDraft(conv.conversationId)
                    }
                  >
                    <span class="ns-pill conv-draft-pill">
                      {dict().draftBadge}
                    </span>
                  </Show>
                </button>
              )}
            </For>
          </div>

          <Show when={otherMembers().length > 0 || grouped().dms.length > 0}>
            <div class="chat-section">
              <div class="chat-section-head">
                <span class="chat-section-label">{dict().dmsSection}</span>
                <Show when={otherMembers().length > 0}>
                  <button
                    type="button"
                    class="chat-mini-btn"
                    id="newDmBtn"
                    title={dict().newDm}
                    aria-label={dict().newDm}
                    onClick={() => setDmModalOpen(true)}
                  >
                    +
                  </button>
                </Show>
              </div>
              <For each={grouped().dms}>
                {(conv) => (
                  <button
                    type="button"
                    class={`ns-list-item conv-item${activeId() === conv.conversationId ? " active" : ""}`}
                    data-conv-id={conv.conversationId}
                    onClick={() => {
                      selectConversation(conv.conversationId).catch(() => {});
                    }}
                  >
                    <span class="conv-item-main">
                      <span class="conv-glyph">@</span>
                      <span class="ns-truncate">{displayTitle(conv)}</span>
                    </span>
                    <span class="conv-item-badges">
                      <Show
                        when={
                          activeId() !== conv.conversationId &&
                          conversationHasDraft(conv.conversationId)
                        }
                      >
                        <span class="ns-pill conv-draft-pill">
                          {dict().draftBadge}
                        </span>
                      </Show>
                      <Show when={conv.parentAccessBlocked}>
                        <span class="ns-pill ns-pill-warn">!</span>
                      </Show>
                    </span>
                  </button>
                )}
              </For>
            </div>
          </Show>

          <Show when={otherMembers().length > 0 || grouped().groups.length > 0}>
            <div class="chat-section">
              <div class="chat-section-head">
                <span class="chat-section-label">{dict().groupsSection}</span>
                <Show when={otherMembers().length > 0}>
                  <button
                    type="button"
                    class="chat-mini-btn"
                    id="newGroupBtn"
                    title={dict().newGroup}
                    aria-label={dict().newGroup}
                    onClick={() => openNewGroupModal([])}
                  >
                    +
                  </button>
                </Show>
              </div>
              <For each={grouped().groups}>
                {(conv) => (
                  <button
                    type="button"
                    class={`ns-list-item conv-item${activeId() === conv.conversationId ? " active" : ""}`}
                    data-conv-id={conv.conversationId}
                    onClick={() => {
                      selectConversation(conv.conversationId).catch(() => {});
                    }}
                  >
                    <span class="conv-item-main">
                      <span class="conv-glyph">G</span>
                      <span class="ns-truncate">{displayTitle(conv)}</span>
                    </span>
                    <span class="conv-item-badges">
                      <Show
                        when={
                          activeId() !== conv.conversationId &&
                          conversationHasDraft(conv.conversationId)
                        }
                      >
                        <span class="ns-pill conv-draft-pill">
                          {dict().draftBadge}
                        </span>
                      </Show>
                      <span class="ns-pill">
                        {String((conv.participantUserHexes || []).length)}
                      </span>
                    </span>
                  </button>
                )}
              </For>
            </div>
          </Show>
        </div>
      </aside>

      <main class="chat-thread">
        <Show
          when={activeConv()}
          fallback={
            <Show when={!loading()}>
              <EmptyState title={dict().noConversations} />
            </Show>
          }
        >
          {(conv) => (
            <>
              <div class="ns-bar">
                <button
                  type="button"
                  class="ns-btn ns-btn-text mobile-back-btn"
                  onClick={() => setMobilePane("list")}
                >
                  {dict().back}
                </button>
                <div class="thread-header-meta">
                  <span class="bar-title ns-truncate" id="activeConvTitle">
                    {displayTitle(conv())}
                  </span>
                  <span class="ns-pill">
                    {conv().kind === "SpaceChannel"
                      ? dict().channelKindLabel
                      : conv().kind === "Dm"
                        ? dict().dmKindLabel
                        : dict().groupKindLabel(
                            (conv().participantUserHexes || []).length,
                          )}
                  </span>
                </div>
                <span class="bar-spacer" />
                <Show when={conv().kind === "Dm" && otherMembers().length > 1}>
                  <button
                    type="button"
                    class="ns-btn ns-btn-tonal"
                    id="dmToGroupBtn"
                    onClick={() =>
                      openNewGroupModal(conv().participantUserHexes || [])
                    }
                  >
                    {dict().addMemberGroup}
                  </button>
                </Show>
              </div>

              <Show when={errorMsg()}>
                {(err) => <div class="ns-banner warn">{err()}</div>}
              </Show>

              <Show when={conv().parentAccessBlocked}>
                <div class="ns-banner warn" id="parentBlockedBanner">
                  {dict().parentBlockedBanner}
                </div>
              </Show>

              <Show
                when={
                  conv().kind !== "SpaceChannel" &&
                  !conv().parentAccessBlocked &&
                  conv().inviteDeliveryStatus === "Pending"
                }
              >
                <div class="ns-banner" id="invitePendingBanner">
                  {dict().invitePendingBanner}
                </div>
              </Show>

              <Show
                when={conv().kind === "SpaceChannel" && !env().canWriteSpace}
              >
                <div class="ns-banner">{dict().viewerReadOnly}</div>
              </Show>

              <div class="thread-messages" ref={messagesScrollEl}>
                <Show
                  when={
                    activeMessages().length > 0 ||
                    activeFailedDrafts().length > 0
                  }
                  fallback={
                    <div class="ns-empty">
                      <div class="ns-empty-title">{dict().noMessages}</div>
                    </div>
                  }
                >
                  <Show
                    when={
                      activeMessages().length >= activeMessageLimit() &&
                      activeMessageLimit() < MAX_MESSAGE_PAGE_LIMIT
                    }
                  >
                    <div class="load-older-wrap">
                      <button
                        type="button"
                        class="ns-btn ns-btn-text"
                        id="loadOlderBtn"
                        onClick={() => {
                          loadOlderMessages().catch(() => {});
                        }}
                      >
                        {dict().loadOlderMessages}
                      </button>
                    </div>
                  </Show>
                  <For each={activeMessages()}>
                    {(msg) => {
                      const isOwn = () =>
                        Boolean(selfHex()) &&
                        msg.authorUserHex.trim().toLowerCase() === selfHex();
                      return (
                        <div
                          class={`msg-row${isOwn() ? " own" : ""}`}
                          data-message-id={msg.messageId}
                        >
                          <div class="msg-meta">
                            <span class="msg-author">
                              {isOwn()
                                ? dict().you
                                : shortHex(msg.authorUserHex)}
                            </span>
                            <span>{formatMessageTime(msg.sentAtMs)}</span>
                          </div>
                          <div class="msg-bubble">
                            <Show when={msg.body.length > 0}>
                              <div>{msg.body}</div>
                            </Show>
                            <Show when={msg.attachments.length > 0}>
                              <div class="msg-attachments">
                                <For each={msg.attachments}>
                                  {(att) => (
                                    <button
                                      type="button"
                                      class="att-chip"
                                      title={dict().downloadAttachment}
                                      onClick={() => {
                                        saveAttachment(
                                          conv().conversationId,
                                          att.resourceHex,
                                          att.name,
                                          att.size,
                                        ).catch(() => {});
                                      }}
                                    >
                                      <span class="att-name">{att.name}</span>
                                      <span class="att-size">
                                        {formatByteSize(att.size)} ·{" "}
                                        {dict().downloadAttachment}
                                      </span>
                                    </button>
                                  )}
                                </For>
                              </div>
                            </Show>
                          </div>
                          <Show when={isOwn()}>
                            {(() => {
                              const status = () =>
                                resolveEffectiveDeliveryStatus(
                                  msg,
                                  receiptsByConv()[conv().conversationId],
                                  selfHex(),
                                );
                              return (
                                <div class="msg-foot">
                                  <span
                                    class={`msg-status-dot${
                                      status() === "Read"
                                        ? " read"
                                        : status() === "Delivered"
                                          ? " delivered"
                                          : status() === "CustodianStored"
                                            ? " custodian"
                                            : ""
                                    }`}
                                  >
                                    {deliveryLabel(status())}
                                  </span>
                                </div>
                              );
                            })()}
                          </Show>
                        </div>
                      );
                    }}
                  </For>

                  <For each={activeFailedDrafts()}>
                    {(draft) => (
                      <div
                        class="msg-row own failed"
                        data-failed-id={draft.clientMessageId}
                      >
                        <div class="msg-bubble">
                          <Show when={draft.body.length > 0}>
                            <div>{draft.body}</div>
                          </Show>
                          <Show when={draft.attachment}>
                            {(att) => (
                              <span class="ns-pill">{att().name}</span>
                            )}
                          </Show>
                          <Show when={draft.attachmentCorrupt}>
                            <span class="ns-pill ns-pill-warn">
                              {draft.corruptAttachmentName
                                ? `${draft.corruptAttachmentName} · ${dict().draftAttachmentCorruptShort}`
                                : dict().draftAttachmentCorruptShort}
                            </span>
                          </Show>
                        </div>
                        <div class="msg-foot">
                          <span>{dict().failedToSend}</span>
                          <Show when={!draft.attachmentCorrupt}>
                            <button
                              type="button"
                              class="ns-btn ns-btn-text"
                              onClick={() => {
                                retryDraft(draft).catch(() => {});
                              }}
                            >
                              {dict().retry}
                            </button>
                          </Show>
                          <button
                            type="button"
                            class="ns-btn ns-btn-text"
                            onClick={() => dismissDraft(draft.clientMessageId)}
                          >
                            {dict().dismiss}
                          </button>
                        </div>
                      </div>
                    )}
                  </For>
                </Show>
              </div>

              <Show when={activeTypingUsers().length > 0}>
                <div class="typing-strip" id="typingIndicator">
                  {typingSummary()}
                </div>
              </Show>

              <div class="composer-wrap">
                <Show when={activeDraft().attachmentCorrupt}>
                  <div class="pending-att-bar">
                    <span class="ns-pill ns-pill-warn">
                      {activeDraft().corruptAttachmentName
                        ? `${activeDraft().corruptAttachmentName} · ${dict().draftAttachmentCorruptShort}`
                        : dict().draftAttachmentCorruptShort}
                    </span>
                    <button
                      type="button"
                      class="ns-btn ns-btn-text"
                      onClick={clearActivePendingAttachment}
                    >
                      {dict().removeAttachment}
                    </button>
                  </div>
                </Show>
                <Show when={pendingAttachment()}>
                  {(att) => (
                    <div class="pending-att-bar">
                      <span class="ns-pill ns-pill-primary">
                        {att().name} · {formatByteSize(att().bytes.byteLength)}
                      </span>
                      <button
                        type="button"
                        class="ns-btn ns-btn-text"
                        onClick={clearActivePendingAttachment}
                      >
                        {dict().removeAttachment}
                      </button>
                    </div>
                  )}
                </Show>
                <div class="composer-bar">
                  <button
                    type="button"
                    class="ns-icon-btn"
                    id="attachBtn"
                    title={dict().attachFile}
                    aria-label={dict().attachFile}
                    disabled={!canSendInActive() || sending()}
                    onClick={() => {
                      pickAttachment().catch(() => {});
                    }}
                  >
                    <svg
                      width="18"
                      height="18"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      stroke-width="2"
                      stroke-linecap="round"
                      stroke-linejoin="round"
                    >
                      <path d="M21.44 11.05l-9.19 9.19a6 6 0 0 1-8.49-8.49l9.19-9.19a4 4 0 0 1 5.66 5.66l-9.2 9.19a2 2 0 0 1-2.83-2.83l8.49-8.48" />
                    </svg>
                  </button>
                  <textarea
                    id="composerInput"
                    class="composer-input"
                    rows={1}
                    placeholder={dict().composerPlaceholder}
                    disabled={!canSendInActive() || sending()}
                    value={composerText()}
                    onInput={(e) => handleComposerInput(e.currentTarget.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && !e.shiftKey) {
                        e.preventDefault();
                        submitComposer().catch(() => {});
                      }
                    }}
                  />
                  <button
                    type="button"
                    class="ns-btn ns-btn-primary"
                    id="sendBtn"
                    disabled={
                      !canSendInActive() ||
                      sending() ||
                      (!composerText().trim() && !pendingAttachment())
                    }
                    onClick={() => {
                      submitComposer().catch(() => {});
                    }}
                  >
                    {sending() ? dict().sending : dict().send}
                  </button>
                </div>
              </div>
            </>
          )}
        </Show>
      </main>

      <PromptModal
        open={channelModalOpen()}
        title={dict().newChannelTitle}
        hasInput={true}
        placeholder={dict().newChannelPlaceholder}
        confirmLabel={dict().create}
        cancelLabel={dict().cancel}
        onResult={(res) => {
          if (typeof res === "string" && res.trim().length > 0) {
            createChannel(res.trim()).catch(() => {});
          } else {
            setChannelModalOpen(false);
          }
        }}
      />

      <Show when={dmModalOpen()}>
        <div
          class="ns-modal-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) setDmModalOpen(false);
          }}
        >
          <div class="ns-modal" role="dialog" aria-modal="true">
            <h3 class="ns-modal-title">{dict().newDmTitle}</h3>
            <div class="modal-member-list">
              <Show
                when={otherMembers().length > 0}
                fallback={<div class="modal-notice">{dict().noOtherMembers}</div>}
              >
                <For each={otherMembers()}>
                  {(m) => (
                    <button
                      type="button"
                      class="modal-member-row"
                      disabled={modalBusy()}
                      onClick={() => {
                        openOrCreateDm(m.userHex).catch(() => {});
                      }}
                    >
                      <span class="ns-mono">{shortHex(m.userHex)}</span>
                      <span class="ns-pill">
                        {dict().roleLabels[m.role] || m.role}
                      </span>
                    </button>
                  )}
                </For>
              </Show>
            </div>
            <div class="ns-modal-actions">
              <button
                type="button"
                class="ns-btn ns-btn-text"
                onClick={() => setDmModalOpen(false)}
              >
                {dict().cancel}
              </button>
            </div>
          </div>
        </div>
      </Show>

      <Show when={groupModalOpen()}>
        <div
          class="ns-modal-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) setGroupModalOpen(false);
          }}
        >
          <div class="ns-modal" role="dialog" aria-modal="true">
            <h3 class="ns-modal-title">{dict().newGroupTitle}</h3>
            <div class="modal-notice">{dict().groupHistoryNotice}</div>
            <input
              type="text"
              class="ns-input"
              placeholder={dict().groupTitlePlaceholder}
              value={groupTitle()}
              onInput={(e) => setGroupTitle(e.currentTarget.value)}
            />
            <div class="chat-section-label">{dict().selectMembers}</div>
            <div class="modal-member-list">
              <Show
                when={otherMembers().length > 0}
                fallback={<div class="modal-notice">{dict().noOtherMembers}</div>}
              >
                <For each={otherMembers()}>
                  {(m) => {
                    const normalized = () => m.userHex.trim().toLowerCase();
                    const isSelected = () =>
                      groupSelectedPeers().includes(normalized());
                    return (
                      <button
                        type="button"
                        class={`modal-member-row${isSelected() ? " selected" : ""}`}
                        onClick={() => toggleGroupPeer(m.userHex)}
                      >
                        <span class="ns-mono">{shortHex(m.userHex)}</span>
                        <span class="ns-pill">
                          {dict().roleLabels[m.role] || m.role}
                        </span>
                      </button>
                    );
                  }}
                </For>
              </Show>
            </div>
            <div class="ns-modal-actions">
              <button
                type="button"
                class="ns-btn ns-btn-text"
                onClick={() => setGroupModalOpen(false)}
              >
                {dict().cancel}
              </button>
              <button
                type="button"
                class="ns-btn ns-btn-primary"
                disabled={modalBusy() || groupSelectedPeers().length === 0}
                onClick={() => {
                  createPrivateGroup().catch(() => {});
                }}
              >
                {dict().create}
              </button>
            </div>
          </div>
        </div>
      </Show>
    </div>
  );
}

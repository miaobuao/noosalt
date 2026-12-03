import {
  For,
  Show,
  Suspense,
  batch,
  createMemo,
  createSignal,
  lazy,
  onCleanup,
  onMount,
} from "solid-js";
import type {
  BoardBackground,
  BoardLabels,
  BoardSyncAdapter,
} from "@spacekernel/board";
import { createSpaceKernelBoardAdapter } from "@spacekernel/board/adapters/spacekernel";
import {
  extensionForImageMime,
  isImageFileName,
  probeImageDimensions,
} from "@spacekernel/media-viewer";
import {
  AttachmentPreviewModal,
  type AttachmentPreviewLabels,
  type PreviewAttachmentItem,
} from "./AttachmentPreviewModal";
import {
  SRV_DOMAINS,
  SRV_PUBSUB,
  createAvatarLoader,
  formatMemberDisplayParts,
  localizeError,
  memberAvatarPath,
  spacekernel,
  type DomainsServiceConnection,
  type MemberInfo,
  type PubsubServiceConnection,
  type PubsubServiceEvent,
  type SpaceStatusSummary,
} from "@spacekernel/sdk";
import { useLocale, useSpaceKernelEnv } from "@spacekernel/sdk-solid";
import {
  ArrowLeftIcon,
  EmptyState,
  MemberAvatar,
  PromptModal,
  UsersIcon,
  XIcon,
} from "@spacekernel/ui";
import {
  DEFAULT_MESSAGE_PAGE_LIMIT,
  findExistingUnblockedDm,
  findLatestPeerMessage,
  findOwnReactionEvent,
  formatMessageTime,
  generateBoardId,
  generateClientMessageId,
  groupConversations,
  isConversationBlocked,
  mergeConversationMessage,
  mergeConversationMessages,
  mergeReactionEventsForMessages,
  pruneExpiredTyping,
  reactionTokenKey,
  reduceMessageReactions,
  resolveConversationDisplayTitle,
  shortHex,
  type AggregatedReaction,
  type BoardMessageContent,
  type ConversationAttachmentRef,
  type ConversationMessage,
  type ConversationReactionEvent,
  type ConversationReceiptsResult,
  type ConversationSummary,
  type EffectiveMessageDeliveryStatus,
  type ReactionToken,
} from "./chatModel";
import {
  appendConversationMessage,
  createPrivateConversation,
  createSpaceChannel,
  listAllConversations,
  listConversationMessagesPage,
  listDirectMessageSpaces,
  listReactionsForMessages,
  readConversationReceipts,
  upsertConversationReaction,
  writeConversationReadReceipt,
} from "./chatStore";
import {
  MessageThread,
  type MessageThreadHandle,
} from "./MessageThread";
import {
  streamReadAttachmentBytes,
  streamSaveAttachment,
  streamUploadAttachment,
} from "./chatTransfer";
import { AudioCard, type AudioCardLabels } from "./AudioCard";
import {
  FileAttachmentCard,
  type FileAttachmentCardLabels,
} from "./FileAttachmentCard";
import { ImageCard, type ImageCardLabels } from "./ImageCard";
import {
  formatAudioDuration,
  isAudioFileName,
  isVoiceMessageFileName,
} from "./audioCodec";
import { VoiceRecorderController } from "./voiceRecorder";
import { getChatDict } from "./locales";
import {
  EMPTY_CONVERSATION_DRAFT,
  NO_DRAFT_ATTACHMENT,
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

type CreateModalState =
  | { kind: "none" }
  | { kind: "channel"; busy: boolean }
  | { kind: "dm"; busy: boolean }
  | { kind: "group"; title: string; selectedPeers: string[]; busy: boolean }
  | { kind: "board"; title: string; background: BoardBackground; busy: boolean };

interface ActiveBoardModalState {
  board: BoardMessageContent;
  adapter: BoardSyncAdapter;
}

const LazyBoardModal = lazy(() =>
  import("@spacekernel/board/solid").then((m) => ({ default: m.BoardModal })),
);

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const DRAFT_SAVE_DEBOUNCE_MS = 250;

export function App() {
  const locale = useLocale();
  const env = useSpaceKernelEnv();
  const dict = createMemo(() => getChatDict(locale()));

  const [spaces, setSpaces] = createSignal<SpaceStatusSummary[]>([]);
  const [selectedSpaceHex, setSelectedSpaceHex] = createSignal<string>("");
  const [conversations, setConversations] = createSignal<ConversationSummary[]>([]);
  const [members, setMembers] = createSignal<MemberInfo[]>([]);
  const [activeId, setActiveId] = createSignal<string | null>(null);
  const [messagesByConv, setMessagesByConv] = createSignal<
    Record<string, ConversationMessage[]>
  >({});
  const [reactionsByConv, setReactionsByConv] = createSignal<
    Record<string, ConversationReactionEvent[]>
  >({});
  const [openPickerMsgId, setOpenPickerMsgId] = createSignal<string | null>(null);
  const [insertMenuOpen, setInsertMenuOpen] = createSignal(false);
  const [recording, setRecording] = createSignal(false);
  const [recordingElapsedMs, setRecordingElapsedMs] = createSignal(0);
  const [recordingLevels, setRecordingLevels] = createSignal<number[]>([]);
  const [liveBarSlots, setLiveBarSlots] = createSignal<number>(24);
  const visibleRecordingLevels = createMemo(() => {
    const all = recordingLevels();
    const count = Math.max(6, Math.min(64, liveBarSlots()));
    if (all.length >= count) return all.slice(all.length - count);
    return [
      ...Array.from({ length: count - all.length }, () => 0.18),
      ...all,
    ];
  });
  let liveBarsRo: ResizeObserver | null = null;
  function attachLiveBarsObserver(el: HTMLDivElement) {
    liveBarsRo?.disconnect();
    const update = (w: number) => {
      if (w > 0) setLiveBarSlots(Math.max(6, Math.min(64, Math.floor(w / 5.5))));
    };
    update(el.clientWidth || 132);
    if (typeof ResizeObserver !== "undefined") {
      liveBarsRo = new ResizeObserver((entries) => {
        update(entries[0]?.contentRect?.width ?? el.clientWidth);
      });
      liveBarsRo.observe(el);
    }
  }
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
  const [olderCursorByConv, setOlderCursorByConv] = createSignal<
    Record<string, string | null>
  >({});
  const [loadedOlderByConv, setLoadedOlderByConv] = createSignal<
    Record<string, boolean>
  >({});
  const [loadingOlderByConv, setLoadingOlderByConv] = createSignal<
    Record<string, boolean>
  >({});
  const [sending, setSending] = createSignal(false);
  const [loading, setLoading] = createSignal(true);
  const [errorMsg, setErrorMsg] = createSignal<string | null>(null);
  const [mobilePane, setMobilePane] = createSignal<"list" | "thread">("thread");

  const [createModal, setCreateModal] = createSignal<CreateModalState>({
    kind: "none",
  });
  const [activeBoardModal, setActiveBoardModal] =
    createSignal<ActiveBoardModalState | null>(null);
  const [boardRefreshById, setBoardRefreshById] = createSignal<
    Record<string, number>
  >({});
  const [syncGeneration, setSyncGeneration] = createSignal(0);
  const [previewState, setPreviewState] = createSignal<{
    target: PreviewAttachmentItem;
    useConversationGallery: boolean;
  } | null>(null);

  let domainsConn: DomainsServiceConnection | null = null;
  let pubsubConn: PubsubServiceConnection | null = null;
  const activeVfsWatches = new Map<string, () => Promise<void>>();
  const activeTypingSubs = new Map<string, string>();
  let pubsubSyncQueue: Promise<void> = Promise.resolve();
  let refreshTimer: ReturnType<typeof setTimeout> | null = null;
  let refreshInFlightPromise: Promise<void> | null = null;
  let refreshPending = false;
  let refreshPendingQuiet = true;
  const localMessageWriteSeq = new Map<string, number>();
  let typingCleanupTimer: ReturnType<typeof setInterval> | null = null;
  let threadApi: MessageThreadHandle | null = null;
  let lastTypingSentAt = 0;
  let lastTypingConvId = "";
  const lastMarkedReadByConv = new Map<string, { sentAtMs: number; messageId: string }>();
  const draftDebounceTimers = new Map<string, ReturnType<typeof setTimeout>>();
  const draftWriteQueue = new Map<string, Promise<void>>();
  const locallyTouchedDrafts = new Set<string>();
  const locallyTouchedFailedIds = new Set<string>();
  const lifecycleAbort = new AbortController();
  const voiceRecorder = new VoiceRecorderController();
  let vfsReady = false;
  let disposed = false;

  const activeSpace = createMemo<SpaceStatusSummary | null>(() => {
    const list = spaces();
    const cur = selectedSpaceHex().trim().toLowerCase();
    if (cur) {
      const matched = list.find((s) => s.spaceHex.toLowerCase() === cur);
      if (matched) return matched;
    }
    return list.find((s) => !s.isPersonal) ?? list[0] ?? null;
  });
  const activeSpaceHex = createMemo(
    () => activeSpace()?.spaceHex ?? env().spaceHex ?? "",
  );
  const canWriteActiveSpace = createMemo(() => {
    const sp = activeSpace();
    return sp ? sp.canWrite : env().canWriteSpace;
  });
  const canManageActiveSpace = createMemo(() => {
    const role = activeSpace()?.role;
    return role === "Owner" || role === "Manager";
  });
  const activeChannelsRoot = createMemo(() => {
    const hex = activeSpaceHex().trim().toLowerCase();
    return hex ? `/spaces/${hex}/data/Chats` : "/data/Chats";
  });

  const avatarLoader = createAvatarLoader(spacekernel);
  const [avatarUrlMap, setAvatarUrlMap] = createSignal<Record<string, string>>({});

  function hydrateSpaceMemberAvatars(spaceHex: string, memberList: MemberInfo[]) {
    const spHex = spaceHex.trim().toLowerCase();
    if (!spHex) return;
    const immediateUpdates: Record<string, string> = {};
    const clearedKeys: string[] = [];
    for (const m of memberList) {
      const uid = String(m.userHex || "").trim().toLowerCase();
      if (!uid) continue;
      const key = `${spHex}:${uid}`;
      const avatar = m.avatar;
      if (!avatar) {
        clearedKeys.push(key);
        continue;
      }
      const path = memberAvatarPath(spHex, avatar.fileName);
      const cached = avatarLoader.peek(path, avatar.digest);
      if (cached) {
        immediateUpdates[key] = cached;
        continue;
      }
      void avatarLoader
        .load({
          path,
          avatar,
          expectedUserHex: m.userHex,
          signal: lifecycleAbort.signal,
        })
        .then((url) => {
          if (disposed || !url) return;
          setAvatarUrlMap((prev) =>
            prev[key] === url ? prev : { ...prev, [key]: url },
          );
        });
    }
    if (Object.keys(immediateUpdates).length > 0 || clearedKeys.length > 0) {
      setAvatarUrlMap((prev) => {
        let changed = false;
        const next = { ...prev };
        for (const k of clearedKeys) {
          if (k in next) {
            delete next[k];
            changed = true;
          }
        }
        for (const [k, v] of Object.entries(immediateUpdates)) {
          if (next[k] !== v) {
            next[k] = v;
            changed = true;
          }
        }
        return changed ? next : prev;
      });
    }
  }

  function memberAvatarUrl(
    userHex: string,
    spaceHexOverride?: string | null,
  ): string | null {
    const uid = String(userHex || "").trim().toLowerCase();
    if (!uid) return null;
    const map = avatarUrlMap();
    const explicitSpace = spaceHexOverride?.trim().toLowerCase();
    if (explicitSpace) {
      const direct = map[`${explicitSpace}:${uid}`];
      if (direct) return direct;
    }
    const activeSp = activeSpaceHex().trim().toLowerCase();
    return activeSp ? (map[`${activeSp}:${uid}`] ?? null) : null;
  }

  function dmPeerHex(conv: { participantUserHexes?: string[] }): string | null {
    const participants = conv.participantUserHexes || [];
    const self = selfHex();
    const other = participants.find(
      (u) => String(u || "").trim().toLowerCase() !== self,
    );
    return other ?? participants[0] ?? null;
  }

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
  const pendingAttachment = createMemo(() => {
    const att = activeDraft().attachment;
    return att.kind === "ready" ? att.file : null;
  });
  const activeCorruptAttachmentName = createMemo(() => {
    const att = activeDraft().attachment;
    return att.kind === "corrupt" ? att.name : null;
  });
  const activeMessages = createMemo(() => {
    const id = activeId();
    if (!id) return [];
    return messagesByConv()[id] || [];
  });
  const activeReactionsByMsg = createMemo<Record<string, AggregatedReaction[]>>(() => {
    const id = activeId();
    if (!id) return {};
    return reduceMessageReactions(reactionsByConv()[id] || [], selfHex());
  });
  const audioLabels = createMemo<AudioCardLabels>(() => {
    const d = dict();
    return {
      play: d.audioPlay,
      pause: d.audioPause,
      rewind: d.audioRewind,
      forward: d.audioForward,
      speed: d.audioSpeed,
      save: d.downloadAttachment,
      discard: d.audioDiscard,
      loading: d.audioLoading,
      loadError: d.audioLoadError,
      sliderLabel: d.audioSeekSlider,
    };
  });
  const imageLabels = createMemo<ImageCardLabels>(() => {
    const d = dict();
    return {
      openPreview: d.imageOpenPreview,
      save: d.downloadAttachment,
      remove: d.removeAttachment,
      retry: d.retry,
      loading: d.imageLoading,
      loadError: d.imageLoadError,
      tooLarge: d.imageTooLarge,
      longBadge: d.imageLongBadge,
      wideBadge: d.imageWideBadge,
      liveBadge: d.imageLiveBadge,
    };
  });
  const fileCardLabels = createMemo<FileAttachmentCardLabels>(() => {
    const d = dict();
    return {
      preview: d.filePreviewAction,
      save: d.downloadAttachment,
      remove: d.removeAttachment,
    };
  });
  const previewLabels = createMemo<AttachmentPreviewLabels>(() => {
    const d = dict();
    return {
      close: d.previewClose,
      zoomIn: d.previewZoomIn,
      zoomOut: d.previewZoomOut,
      fitView: d.previewFitView,
      actualSize: d.previewActualSize,
      rotate: d.previewRotate,
      download: d.downloadAttachment,
      prev: d.previewPrev,
      next: d.previewNext,
      loading: d.imageLoading,
      loadFailed: d.imageLoadError,
      livePlay: d.previewLivePlay,
      liveMute: d.previewLiveMute,
      liveUnmute: d.previewLiveUnmute,
      loadingPreview: d.previewLoading,
      previewTooLarge: d.previewTooLarge,
      previewUnavailable: d.previewUnavailable,
    };
  });

  const membersByHex = createMemo(() => {
    const map = new Map<string, MemberInfo>();
    for (const m of members()) {
      map.set(String(m.userHex || "").trim().toLowerCase(), m);
    }
    return map;
  });

  function memberDisplay(userHex: string) {
    const key = String(userHex || "").trim().toLowerCase();
    return formatMemberDisplayParts(key, membersByHex().get(key));
  }

  function formatMessageSenderMeta(msg: ConversationMessage): string {
    const isSelf =
      Boolean(selfHex()) &&
      msg.authorUserHex.trim().toLowerCase() === selfHex();
    const who = isSelf ? dict().you : memberDisplay(msg.authorUserHex).fullLabel;
    const time = formatMessageTime(msg.sentAtMs);
    return time ? `${who} · ${time}` : who;
  }

  const activeConversationImageGallery = createMemo<PreviewAttachmentItem[]>(() => {
    const conv = activeConv();
    if (!conv) return [];
    const items: PreviewAttachmentItem[] = [];
    for (const msg of activeMessages()) {
      if (msg.content.kind !== "text") continue;
      const senderLabel = formatMessageSenderMeta(msg);
      const caption = msg.content.body.trim() || undefined;
      for (const att of msg.content.attachments) {
        if (!isImageFileName(att.name)) continue;
        const attPath = att.path;
        const convRoot = conv.rootPath;
        items.push({
          id: attPath,
          name: att.name,
          sizeBytes: att.size,
          width: att.imageMeta?.width,
          height: att.imageMeta?.height,
          senderLabel,
          caption,
          loadBytes: (signal, maxBytes) =>
            streamReadAttachmentBytes(
              spacekernel.vfs,
              { path: attPath, conversationRootPath: convRoot, maxBytes },
              { signal },
            ),
        });
      }
    }
    return items;
  });
  const boardLabels = createMemo<BoardLabels>(() => {
    const d = dict();
    return {
      defaultTitle: d.boardDefaultTitle,
      open: d.boardOpen,
      emptyHint: d.boardEmptyHint,
      objectsCount: d.boardObjectsCount,
      collaboratorsCount: d.boardCollaboratorsCount,
      readOnly: d.boardReadOnly,
      toolSelect: d.boardToolSelect,
      toolPan: d.boardToolPan,
      toolPen: d.boardToolPen,
      toolMarker: d.boardToolMarker,
      toolHighlighter: d.boardToolHighlighter,
      toolCalligraphy: d.boardToolCalligraphy,
      toolEraser: d.boardToolEraser,
      toolText: d.boardToolText,
      toolSticker: d.boardToolSticker,
      undo: d.boardUndo,
      redo: d.boardRedo,
      fitView: d.boardFitView,
      zoomIn: d.boardZoomIn,
      zoomOut: d.boardZoomOut,
      exportPng: d.boardExportPng,
      close: d.boardClose,
      textPlaceholder: d.boardTextPlaceholder,
      deleteSelected: d.boardDeleteSelected,
      sizeLabel: d.boardSizeLabel,
      colorLabel: d.boardColorLabel,
      backgroundLabel: d.boardBackgroundLabel,
      bgDot: d.boardBgDot,
      bgGrid: d.boardBgGrid,
      bgPlain: d.boardBgPlain,
    };
  });
  const activeHasOlderMessages = createMemo(() => {
    const id = activeId();
    if (!id) return false;
    const cursor = olderCursorByConv()[id];
    return typeof cursor === "string" && cursor.length > 0;
  });
  const activeLoadingOlderMessages = createMemo(() => {
    const id = activeId();
    return Boolean(id && loadingOlderByConv()[id]);
  });
  const activeThreadMountKey = createMemo(() => {
    const conv = activeConv();
    if (!conv) return "";
    return `${activeSpaceHex().trim().toLowerCase()}:${conv.conversationId}`;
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
    if (isConversationBlocked(conv)) return false;
    if (conv.kind === "SpaceChannel" && !canWriteActiveSpace()) return false;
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
    };
    enqueueVfsOp(`c:${conversationId}`, () =>
      snapshot.text.length === 0 && snapshot.attachment.kind === "none"
        ? deleteComposerDraft(spacekernel.vfs, conversationId)
        : saveComposerDraft(spacekernel.vfs, conversationId, snapshot),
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
        updatedDraft.attachment.kind === "none"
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
      saveFailedDraft(spacekernel.vfs, draft),
    );
  }

  function removePersistedFailedDraftNow(clientMessageId: string): Promise<void> {
    locallyTouchedFailedIds.add(clientMessageId);
    return enqueueVfsOp(`f:${clientMessageId}`, () =>
      deleteFailedDraft(spacekernel.vfs, clientMessageId),
    );
  }

  function errText(err: unknown, fallback: string): string {
    return localizeError(err, locale(), fallback);
  }

  function displayTitle(conv: ConversationSummary): string {
    const d = dict();
    return resolveConversationDisplayTitle(
      conv,
      selfHex(),
      d.directMessageFallback,
      d.privateGroupFallback,
      (peerHex) => memberDisplay(peerHex).fullLabel,
    );
  }

  function scrollToBottom(force = false) {
    threadApi?.scrollToBottom(force);
  }

  function maybeMarkConversationRead(
    conv: ConversationSummary,
    messages: ConversationMessage[],
  ) {
    if (disposed || conv.kind === "SpaceChannel" || conv.parentAccessBlocked) return;
    const latest = findLatestPeerMessage(messages, selfHex());
    if (!latest) return;
    const prev = lastMarkedReadByConv.get(conv.conversationId);
    if (
      prev &&
      (prev.sentAtMs > latest.sentAtMs ||
        (prev.sentAtMs === latest.sentAtMs &&
          prev.messageId >= latest.messageId))
    ) {
      return;
    }
    lastMarkedReadByConv.set(conv.conversationId, {
      sentAtMs: latest.sentAtMs,
      messageId: latest.messageId,
    });
    writeConversationReadReceipt(
      spacekernel.vfs,
      conv,
      selfHex(),
      latest.messageId,
      latest.sentAtMs,
    ).catch(() => {
      lastMarkedReadByConv.delete(conv.conversationId);
    });
  }

  async function refreshMessages(
    conversationId: string,
    opts?: {
      scroll?: "force" | "follow" | "none";
      convOverride?: ConversationSummary;
    },
  ) {
    if (disposed) return;
    const expectedSpaceHex = activeSpaceHex().trim().toLowerCase();
    const startWriteSeq = localMessageWriteSeq.get(conversationId) ?? 0;
    const conv =
      opts?.convOverride ??
      conversations().find((c) => c.conversationId === conversationId);
    if (!conv) return;
    const isPrivate = conv.kind !== "SpaceChannel";
    const [page, receiptRes] = await Promise.all([
      listConversationMessagesPage(spacekernel.vfs, conv, {
        limit: DEFAULT_MESSAGE_PAGE_LIMIT,
        selfUserHex: selfHex(),
      }),
      isPrivate
        ? readConversationReceipts(spacekernel.vfs, conv).catch(() => null)
        : Promise.resolve(null),
    ]);
    if (disposed || activeSpaceHex().trim().toLowerCase() !== expectedSpaceHex) return;
    const freshItems = page.messages;
    const reactionEvents = await listReactionsForMessages(
      spacekernel.vfs,
      conv,
      freshItems,
    ).catch(() => [] as ConversationReactionEvent[]);
    if (disposed || activeSpaceHex().trim().toLowerCase() !== expectedSpaceHex) return;

    const hasLoadedOlder = Boolean(loadedOlderByConv()[conversationId]);
    const isDetachedActive =
      activeId() === conversationId &&
      threadApi !== null &&
      !threadApi.isStickingToBottom();
    const hadConcurrentLocalWrite =
      (localMessageWriteSeq.get(conversationId) ?? 0) !== startWriteSeq;
    const preserveLoadedHistory =
      hasLoadedOlder || isDetachedActive || hadConcurrentLocalWrite;
    const refreshedIds = new Set(freshItems.map((m) => m.messageId));
    let mergedItems: ConversationMessage[] = freshItems;

    batch(() => {
      setMessagesByConv((prev) => {
        const existing = prev[conversationId] || [];
        mergedItems = preserveLoadedHistory
          ? mergeConversationMessages(existing, freshItems)
          : freshItems;
        return {
          ...prev,
          [conversationId]: mergedItems,
        };
      });
      setOlderCursorByConv((prev) => {
        if (preserveLoadedHistory && conversationId in prev) {
          return prev;
        }
        return {
          ...prev,
          [conversationId]: page.nextCursor,
        };
      });
      setReactionsByConv((prev) => {
        const nextReactions = preserveLoadedHistory
          ? mergeReactionEventsForMessages(
              prev[conversationId] || [],
              reactionEvents,
              refreshedIds,
            )
          : reactionEvents;
        return {
          ...prev,
          [conversationId]: nextReactions,
        };
      });
      if (receiptRes) {
        setReceiptsByConv((prev) => ({
          ...prev,
          [conversationId]: receiptRes,
        }));
      }
    });

    const self = selfHex();
    const committedOwnIds = new Set(
      mergedItems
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
    if (activeId() === conversationId) {
      maybeMarkConversationRead(conv, mergedItems);
      if (opts?.scroll === "force") {
        scrollToBottom(true);
      } else if (opts?.scroll !== "none") {
        scrollToBottom(false);
      }
    }
  }

  async function loadOlderMessages() {
    const convId = activeId();
    const conv = activeConv();
    if (!convId || !conv || loadingOlderByConv()[convId]) return;
    const cursor = olderCursorByConv()[convId];
    if (!cursor) return;
    setLoadingOlderByConv((prev) => ({ ...prev, [convId]: true }));
    try {
      const page = await listConversationMessagesPage(spacekernel.vfs, conv, {
        limit: DEFAULT_MESSAGE_PAGE_LIMIT,
        cursor,
        selfUserHex: selfHex(),
      });
      if (disposed) return;
      const olderReactions = await listReactionsForMessages(
        spacekernel.vfs,
        conv,
        page.messages,
      ).catch(() => [] as ConversationReactionEvent[]);
      if (disposed) return;
      const loadedIds = new Set(page.messages.map((m) => m.messageId));
      const stillActive = activeId() === convId;
      if (stillActive) {
        threadApi?.capturePrependAnchor();
      }
      batch(() => {
        setOlderCursorByConv((prev) => ({
          ...prev,
          [convId]: page.nextCursor,
        }));
        if (page.messages.length > 0) {
          setLoadedOlderByConv((prev) => ({ ...prev, [convId]: true }));
          setMessagesByConv((prev) => ({
            ...prev,
            [convId]: mergeConversationMessages(
              prev[convId] || [],
              page.messages,
            ),
          }));
          setReactionsByConv((prev) => ({
            ...prev,
            [convId]: mergeReactionEventsForMessages(
              prev[convId] || [],
              olderReactions,
              loadedIds,
            ),
          }));
        }
      });
    } catch (err) {
      threadApi?.clearPrependAnchor();
      if (!disposed) {
        setErrorMsg(errText(err, dict().loadFailed));
      }
    } finally {
      if (!disposed) {
        setLoadingOlderByConv((prev) => {
          if (!prev[convId]) return prev;
          const next = { ...prev };
          delete next[convId];
          return next;
        });
      }
    }
  }

  function syncPubsubSubscriptions(items: ConversationSummary[]): Promise<void> {
    pubsubSyncQueue = pubsubSyncQueue
      .catch(() => {})
      .then(async () => {
        if (disposed) return;
        const spHex = activeSpaceHex().trim().toLowerCase();
        const desiredWatchPaths = new Set<string>();
        const desiredTypingPaths = new Set<string>();
        if (spHex) {
          desiredWatchPaths.add(`/spaces/${spHex}/data/Chats`);
          desiredWatchPaths.add(`/spaces/${spHex}/.meta/members`);
        }
        for (const c of items) {
          const root = c.rootPath.trim().replace(/\/+$/, "");
          if (!root) continue;
          if (c.kind !== "SpaceChannel") {
            desiredWatchPaths.add(root);
          }
          if (!isConversationBlocked(c)) {
            desiredTypingPaths.add(root);
          }
        }

        // Remove stale VFS watches
        for (const [path, unwatch] of Array.from(activeVfsWatches.entries())) {
          if (!desiredWatchPaths.has(path)) {
            activeVfsWatches.delete(path);
            await unwatch().catch(() => {});
          }
        }
        // Register new VFS watches
        for (const path of desiredWatchPaths) {
          if (disposed) return;
          if (activeVfsWatches.has(path)) continue;
          try {
            const unwatch = await spacekernel.vfs.watch(
              path,
              () => {
                scheduleRefresh();
              },
              { recursive: true, signal: lifecycleAbort.signal },
            );
            if (disposed) {
              await unwatch().catch(() => {});
              return;
            }
            activeVfsWatches.set(path, unwatch);
          } catch {
            // Retry on next sync pass if mount or directory is not yet ready.
          }
        }

        if (!pubsubConn || disposed) return;
        // Remove stale path-anchored typing subscriptions
        for (const [path, subId] of Array.from(activeTypingSubs.entries())) {
          if (!desiredTypingPaths.has(path)) {
            activeTypingSubs.delete(path);
            await pubsubConn.call("unsubscribe", { subId }).catch(() => {});
          }
        }
        // Subscribe to path-anchored chat.typing ephemeral channels
        for (const path of desiredTypingPaths) {
          if (disposed || !pubsubConn) return;
          if (activeTypingSubs.has(path)) continue;
          try {
            const res = await pubsubConn.call("subscribe", {
              path,
              channel: "chat.typing",
            });
            if (disposed) {
              await pubsubConn.call("unsubscribe", { subId: res.subId }).catch(() => {});
              return;
            }
            activeTypingSubs.set(path, res.subId);
          } catch {
            // Retry on next sync pass instead of marking subscribed prematurely.
          }
        }
      });
    return pubsubSyncQueue;
  }

  const REFRESH_COALESCE_COOLDOWN_MS = 40;

  async function runRefreshOnce(quiet: boolean) {
    if (!domainsConn || disposed) return;
    const spHex = activeSpaceHex().trim();
    if (!spHex) {
      setConversations([]);
      setMembers([]);
      setLoading(false);
      return;
    }
    try {
      const [memberList, dmSpaces] = await Promise.all([
        spacekernel.members
          .list({ spaceHex: spHex })
          .catch(() => [] as MemberInfo[]),
        listDirectMessageSpaces({
          vfs: spacekernel.vfs,
          spaces: spaces(),
          listSpaceMembers: async (hex) => {
            const list = await spacekernel.members.list({ spaceHex: hex });
            const safe = Array.isArray(list) ? list : [];
            hydrateSpaceMemberAvatars(hex, safe);
            return safe;
          },
          defaultChannelTitle: dict().defaultChannelTitle,
        }).catch(() => []),
      ]);
      if (disposed || activeSpaceHex().trim() !== spHex) return;
      const safeMembers = Array.isArray(memberList) ? memberList : [];
      setMembers(safeMembers);
      hydrateSpaceMemberAvatars(spHex, safeMembers);

      const items = await listAllConversations({
        vfs: spacekernel.vfs,
        domainsConn,
        spaceHex: spHex,
        canWriteSpace: canWriteActiveSpace(),
        members: safeMembers,
        channelsRoot: activeChannelsRoot(),
        defaultChannelTitle: dict().defaultChannelTitle,
        dmSpaces,
      });
      if (disposed || activeSpaceHex().trim() !== spHex) return;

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

      batch(() => {
        setConversations(items);
        if (nextId !== current) {
          setActiveId(nextId);
        }
      });
      syncPubsubSubscriptions(items).catch(() => {});

      if (nextId) {
        const nextConv = items.find((c) => c.conversationId === nextId);
        await refreshMessages(nextId, {
          scroll: nextId !== current ? "force" : "follow",
          convOverride: nextConv,
        });
      }
      if (!quiet) setErrorMsg(null);
      setSyncGeneration((n) => n + 1);
    } catch (err) {
      if (!quiet) {
        setErrorMsg(errText(err, dict().loadFailed));
      }
    } finally {
      setLoading(false);
    }
  }

  async function refreshAll(quiet = false): Promise<void> {
    if (!domainsConn || disposed) return;
    if (refreshTimer) {
      clearTimeout(refreshTimer);
      refreshTimer = null;
    }
    if (refreshInFlightPromise) {
      refreshPending = true;
      if (!quiet) refreshPendingQuiet = false;
      await refreshInFlightPromise;
      return;
    }
    const run = runRefreshOnce(quiet).finally(() => {
      if (refreshInFlightPromise === run) {
        refreshInFlightPromise = null;
      }
      if (disposed || !refreshPending) return;
      const nextQuiet = refreshPendingQuiet;
      refreshPending = false;
      refreshPendingQuiet = true;
      if (refreshTimer) clearTimeout(refreshTimer);
      if (!nextQuiet) {
        refreshAll(false).catch(() => {});
        return;
      }
      refreshTimer = setTimeout(() => {
        refreshTimer = null;
        refreshAll(true).catch(() => {});
      }, REFRESH_COALESCE_COOLDOWN_MS);
    });
    refreshInFlightPromise = run;
    await run;
  }

  function scheduleRefresh() {
    if (disposed || !domainsConn) return;
    setSyncGeneration((n) => n + 1);
    if (refreshInFlightPromise || refreshTimer) {
      refreshPending = true;
      return;
    }
    refreshAll(true).catch(() => {});
  }

  function handlePubsubEvent(ev: PubsubServiceEvent) {
    if (ev.raw.kind === "ephemeral" && ev.raw.channel === "chat.typing") {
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
      const evPath = ev.raw.path.trim().replace(/\/+$/, "");
      const sender = (ev.raw.authorUserHex || ev.senderUserHex || "")
        .trim()
        .toLowerCase();
      const targetConv = convId
        ? conversations().find((c) => c.conversationId === convId)
        : undefined;
      const pathMatches =
        targetConv !== undefined &&
        evPath.length > 0 &&
        targetConv.rootPath.trim().replace(/\/+$/, "") === evPath;
      if (convId && pathMatches && sender && sender !== selfHex()) {
        setTypingByConv((prev) => ({
          ...prev,
          [convId]: {
            ...prev[convId],
            [sender]: Date.now(),
          },
        }));
      }
    }
  }

  function publishTypingSignal(conv: ConversationSummary) {
    if (!pubsubConn || isConversationBlocked(conv)) return;
    const rootPath = conv.rootPath.trim().replace(/\/+$/, "");
    if (!rootPath) return;
    const payload = textEncoder.encode(
      JSON.stringify({ conversationId: conv.conversationId }),
    );
    pubsubConn
      .call("publish", {
        path: rootPath,
        channel: "chat.typing",
        mode: "read",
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
    publishTypingSignal(conv);
  }

  async function selectConversation(convId: string) {
    const prevId = activeId();
    if (prevId && prevId !== convId) {
      flushComposerDraft(prevId);
      cancelVoiceRecording();
    }
    setOpenPickerMsgId(null);
    setInsertMenuOpen(false);
    setActiveId(convId);
    setMobilePane("thread");
    try {
      await refreshMessages(convId, { scroll: "force" });
    } catch (err) {
      setErrorMsg(errText(err, dict().loadFailed));
    }
  }

  async function createChannel(rawTitle: string) {
    const modal = createModal();
    if (modal.kind !== "channel" || modal.busy) return;
    setCreateModal({ kind: "channel", busy: true });
    try {
      const created = await createSpaceChannel({
        vfs: spacekernel.vfs,
        spaceHex: activeSpaceHex(),
        rawTitle,
        members: members(),
        channelsRoot: activeChannelsRoot(),
      });
      setCreateModal({ kind: "none" });
      await refreshAll(true);
      if (created?.conversationId) {
        await selectConversation(created.conversationId);
      }
      setErrorMsg(null);
    } catch (err) {
      setCreateModal((cur) =>
        cur.kind === "channel" ? { kind: "channel", busy: false } : cur,
      );
      setErrorMsg(errText(err, dict().actionFailed));
    }
  }

  async function openOrCreateDm(peerUserHex: string) {
    const modal = createModal();
    if (!domainsConn || modal.kind !== "dm" || modal.busy) return;
    const existing = findExistingUnblockedDm(
      conversations(),
      peerUserHex,
      selfHex(),
    );
    if (existing) {
      setCreateModal({ kind: "none" });
      await selectConversation(existing.conversationId);
      return;
    }
    if (!canManageActiveSpace()) {
      setCreateModal({ kind: "none" });
      setErrorMsg(dict().dmRootSpaceHint);
      return;
    }
    setCreateModal({ kind: "dm", busy: true });
    try {
      const created = await createPrivateConversation({
        vfs: spacekernel.vfs,
        domainsConn,
        spaceHex: activeSpaceHex(),
        kind: "Dm",
        participantUserHexes: [peerUserHex],
      });
      setCreateModal({ kind: "none" });
      await refreshAll(true);
      if (created?.conversationId) {
        await selectConversation(created.conversationId);
      }
      setErrorMsg(null);
    } catch (err) {
      setCreateModal((cur) =>
        cur.kind === "dm" ? { kind: "dm", busy: false } : cur,
      );
      setErrorMsg(errText(err, dict().actionFailed));
    }
  }

  function openNewGroupModal(preselectPeers: string[]) {
    const self = selfHex();
    const cleaned = preselectPeers
      .map((u) => u.trim().toLowerCase())
      .filter((u) => Boolean(u) && u !== self);
    setCreateModal({
      kind: "group",
      title: "",
      selectedPeers: Array.from(new Set(cleaned)),
      busy: false,
    });
  }

  function toggleGroupPeer(userHex: string) {
    const clean = userHex.trim().toLowerCase();
    setCreateModal((cur) => {
      if (cur.kind !== "group") return cur;
      const next = cur.selectedPeers.includes(clean)
        ? cur.selectedPeers.filter((p) => p !== clean)
        : [...cur.selectedPeers, clean];
      return { ...cur, selectedPeers: next };
    });
  }

  async function createPrivateGroup() {
    const modal = createModal();
    if (!domainsConn || modal.kind !== "group" || modal.busy) return;
    if (modal.selectedPeers.length === 0) return;
    setCreateModal({ ...modal, busy: true });
    try {
      const cleanTitle = modal.title.trim();
      const created = await createPrivateConversation({
        vfs: spacekernel.vfs,
        domainsConn,
        spaceHex: activeSpaceHex(),
        kind: "PrivateGroup",
        title: cleanTitle || null,
        participantUserHexes: modal.selectedPeers,
      });
      setCreateModal({ kind: "none" });
      await refreshAll(true);
      if (created?.conversationId) {
        await selectConversation(created.conversationId);
      }
      setErrorMsg(null);
    } catch (err) {
      setCreateModal((cur) =>
        cur.kind === "group" ? { ...cur, busy: false } : cur,
      );
      setErrorMsg(errText(err, dict().actionFailed));
    }
  }

  function openAttachmentPreview(
    conv: ConversationSummary,
    msg: ConversationMessage,
    att: ConversationAttachmentRef,
    loadedHint?: { originalUrl?: string; width?: number; height?: number },
  ) {
    const attPath = att.path;
    const convRoot = conv.rootPath;
    setPreviewState({
      target: {
        id: attPath,
        name: att.name,
        sizeBytes: att.size,
        width: loadedHint?.width ?? att.imageMeta?.width,
        height: loadedHint?.height ?? att.imageMeta?.height,
        senderLabel: formatMessageSenderMeta(msg),
        caption:
          msg.content.kind === "text" && msg.content.body.trim().length > 0
            ? msg.content.body.trim()
            : undefined,
        src: loadedHint?.originalUrl,
        loadBytes: (signal, maxBytes) =>
          streamReadAttachmentBytes(
            spacekernel.vfs,
            { path: attPath, conversationRootPath: convRoot, maxBytes },
            { signal },
          ),
      },
      useConversationGallery: isImageFileName(att.name),
    });
  }

  function openPendingDraftPreview(
    att: { name: string; bytes: Uint8Array },
    loadedHint?: { originalUrl?: string; width?: number; height?: number },
  ) {
    setPreviewState({
      target: {
        id: `draft:${att.name}:${att.bytes.byteLength}`,
        name: att.name,
        sizeBytes: att.bytes.byteLength,
        width: loadedHint?.width,
        height: loadedHint?.height,
        src: loadedHint?.originalUrl,
        inlineBytes: att.bytes,
      },
      useConversationGallery: false,
    });
  }

  function handleComposerPaste(e: ClipboardEvent) {
    const conv = activeConv();
    if (!conv || !canSendInActive() || sending()) return;
    const items = e.clipboardData?.items;
    if (!items || items.length === 0) return;
    for (let i = 0; i < items.length; i += 1) {
      const item = items[i];
      if (!item || item.kind !== "file" || !item.type.startsWith("image/")) {
        continue;
      }
      const file = item.getAsFile();
      if (!file) continue;
      e.preventDefault();
      const mime = file.type || "image/png";
      const ext = extensionForImageMime(mime);
      const rawName = (file.name || "").trim();
      const fileName =
        rawName && rawName.toLowerCase() !== "image.png"
          ? rawName
          : `pasted-image-${Date.now()}${ext}`;
      file
        .arrayBuffer()
        .then((buf) => {
          if (disposed) return;
          const bytes = new Uint8Array(buf);
          setConversationDraft(
            conv.conversationId,
            (prev) => ({
              ...prev,
              attachment: {
                kind: "ready",
                file: { name: fileName, bytes },
              },
            }),
            true,
          );
          setErrorMsg(null);
        })
        .catch(() => {});
      return;
    }
  }

  async function pickAttachment() {
    const conv = activeConv();
    if (!conv) return;
    try {
      const picked = await spacekernel.portal.pick({
        kind: "file",
        source: "device",
        multiple: false,
      });
      const first = Array.isArray(picked) ? picked[0] : undefined;
      if (!first) return;
      const bytes = await spacekernel.vfs.readBytes(first.path);
      setConversationDraft(
        conv.conversationId,
        (prev) => ({
          ...prev,
          attachment: {
            kind: "ready",
            file: { name: first.displayName, bytes },
          },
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
        attachment: NO_DRAFT_ATTACHMENT,
      }),
      true,
    );
  }

  async function startVoiceRecording() {
    const conv = activeConv();
    if (!conv || !canSendInActive() || sending() || recording()) return;
    setErrorMsg(null);
    try {
      await voiceRecorder.start({
        onTick: (elapsedMs, levels) => {
          if (disposed) return;
          setRecordingElapsedMs(elapsedMs);
          setRecordingLevels(levels);
        },
      });
      if (!disposed) {
        setRecording(true);
      }
    } catch (err) {
      voiceRecorder.cancel();
      if (!disposed) {
        setRecording(false);
        setErrorMsg(errText(err, dict().micUnavailable));
      }
    }
  }

  function cancelVoiceRecording() {
    if (!recording() && !voiceRecorder.isRecording()) return;
    voiceRecorder.cancel();
    setRecording(false);
    setRecordingElapsedMs(0);
    setRecordingLevels([]);
  }

  async function stopVoiceRecording() {
    const conv = activeConv();
    let recorded = null;
    try {
      recorded = await voiceRecorder.stop();
    } catch (err) {
      if (!disposed) {
        setErrorMsg(errText(err, dict().micUnavailable));
      }
    } finally {
      if (!disposed) {
        setRecording(false);
        setRecordingElapsedMs(0);
        setRecordingLevels([]);
      }
    }
    if (disposed || !conv || !recorded) return;
    setConversationDraft(
      conv.conversationId,
      (prev) => ({
        ...prev,
        attachment: { kind: "ready", file: recorded.file },
      }),
      true,
    );
    setErrorMsg(null);
  }

  async function toggleReaction(
    conv: ConversationSummary,
    targetMessage: Pick<ConversationMessage, "messageId" | "sentAtMs">,
    reaction: ReactionToken,
  ) {
    if (!canSendInActive()) return;
    setOpenPickerMsgId(null);
    const targetMessageId = targetMessage.messageId;
    const key = reactionTokenKey(reaction);
    const currentConvEvents = reactionsByConv()[conv.conversationId] || [];
    const existingOwn = findOwnReactionEvent(
      currentConvEvents,
      targetMessageId,
      key,
      selfHex(),
    );
    const currentList = activeReactionsByMsg()[targetMessageId] || [];
    const existingAgg = currentList.find((r) => r.key === key);
    const op = existingAgg?.reactedBySelf ? "remove" : "add";
    const tempRecordHex = `optimistic_${Date.now()}_${Math.random().toString(36).slice(2)}`;
    const optimisticEvent: ConversationReactionEvent = {
      recordHex: tempRecordHex,
      targetMessageId,
      reaction,
      reactionKey: key,
      op,
      authorUserHex: selfHex(),
      sentAtMs: Date.now(),
    };

    setReactionsByConv((prev) => ({
      ...prev,
      [conv.conversationId]: [
        ...(prev[conv.conversationId] || []),
        optimisticEvent,
      ],
    }));

    try {
      const committed = await upsertConversationReaction(
        spacekernel.vfs,
        conv,
        {
          targetMessage,
          reaction,
          op,
          selfUserHex: selfHex(),
          existingEvent: existingOwn,
        },
        { signal: lifecycleAbort.signal },
      );
      if (disposed) return;
      setReactionsByConv((prev) => ({
        ...prev,
        [conv.conversationId]: (prev[conv.conversationId] || [])
          .filter(
            (ev) =>
              ev.recordHex !== tempRecordHex &&
              !(
                committed.subkeyOwnerHex &&
                committed.subkeyNonceHex &&
                ev.subkeyOwnerHex === committed.subkeyOwnerHex &&
                ev.subkeyNonceHex === committed.subkeyNonceHex &&
                ev.targetMessageId === committed.targetMessageId
              ),
          )
          .concat(committed),
      }));
    } catch (err) {
      if (disposed) return;
      setReactionsByConv((prev) => ({
        ...prev,
        [conv.conversationId]: (prev[conv.conversationId] || []).filter(
          (ev) => ev.recordHex !== tempRecordHex,
        ),
      }));
      setErrorMsg(errText(err, dict().actionFailed));
    }
  }

  async function executeSend(
    conv: ConversationSummary,
    clientMessageId: string,
    body: string,
    attachment: { name: string; bytes: Uint8Array } | null,
  ) {
    setSending(true);
    setInFlightMessageIds((prev) =>
      prev.includes(clientMessageId) ? prev : [...prev, clientMessageId],
    );
    try {
      let attachmentRefs: ConversationAttachmentRef[] | undefined;
      if (attachment) {
        const imageMeta = isImageFileName(attachment.name)
          ? await probeImageDimensions(attachment.bytes, attachment.name).catch(
              () => undefined,
            )
          : undefined;
        const uploaded = await streamUploadAttachment(
          spacekernel.vfs,
          conv.rootPath,
          clientMessageId,
          attachment,
          { signal: lifecycleAbort.signal, ...(imageMeta ? { imageMeta } : {}) },
        );
        attachmentRefs = [uploaded];
      }
      const message = await appendConversationMessage(
        spacekernel.vfs,
        conv,
        {
          clientMessageId,
          body,
          attachments: attachmentRefs,
        },
        { signal: lifecycleAbort.signal },
      );
      if (disposed) return;
      setFailedDrafts((prev) =>
        prev.filter((d) => d.clientMessageId !== clientMessageId),
      );
      await removePersistedFailedDraftNow(clientMessageId).catch(() => {});
      localMessageWriteSeq.set(
        conv.conversationId,
        (localMessageWriteSeq.get(conv.conversationId) ?? 0) + 1,
      );
      setMessagesByConv((prev) => ({
        ...prev,
        [conv.conversationId]: mergeConversationMessage(
          prev[conv.conversationId] || [],
          message,
        ),
      }));
      scrollToBottom(true);
      setErrorMsg(null);
    } catch (err) {
      if (disposed) return;
      const msg = errText(err, dict().actionFailed);
      const failedRecord: FailedOutgoingDraft = {
        conversationId: conv.conversationId,
        clientMessageId,
        body,
        attachment: attachment
          ? { kind: "ready", file: attachment }
          : NO_DRAFT_ATTACHMENT,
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
    if (draft.attachment.kind === "corrupt") {
      setErrorMsg(dict().draftAttachmentCorrupt(draft.attachment.name));
      return;
    }
    const body = draft.text.trim();
    const att = draft.attachment.kind === "ready" ? draft.attachment.file : null;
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
      attachment: draft.attachment,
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
          commitOutgoingSendIntent(spacekernel.vfs, outgoingIntent),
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
    if (draft.attachment.kind === "corrupt") {
      setErrorMsg(dict().draftAttachmentCorrupt(draft.attachment.name));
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
      draft.attachment.kind === "ready" ? draft.attachment.file : null,
    );
  }

  function dismissDraft(clientMessageId: string) {
    setFailedDrafts((prev) =>
      prev.filter((d) => d.clientMessageId !== clientMessageId),
    );
    removePersistedFailedDraftNow(clientMessageId).catch(() => {});
  }

  function createBoardAdapterFor(
    board: BoardMessageContent,
    onMutated?: () => void,
  ): BoardSyncAdapter {
    return createSpaceKernelBoardAdapter({
      vfs: spacekernel.vfs,
      bundleDir: board.bundlePath,
      pubsub: pubsubConn,
      channel: `chat.board.${board.boardId}`,
      selfUserHex: selfHex(),
      canWrite: canSendInActive(),
      onMutated,
    });
  }

  function bumpBoardRefresh(boardId: string) {
    setBoardRefreshById((prev) => ({
      ...prev,
      [boardId]: (prev[boardId] ?? 0) + 1,
    }));
  }

  function openBoardModal(board: BoardMessageContent) {
    const prev = activeBoardModal();
    if (prev) {
      prev.adapter.dispose();
    }
    const adapter = createBoardAdapterFor(board, () => {
      bumpBoardRefresh(board.boardId);
    });
    setActiveBoardModal({ board, adapter });
  }

  function closeBoardModal() {
    const prev = activeBoardModal();
    if (!prev) return;
    prev.adapter.dispose();
    setActiveBoardModal(null);
    bumpBoardRefresh(prev.board.boardId);
  }

  async function createSharedBoard() {
    const conv = activeConv();
    const modal = createModal();
    if (!conv || !canSendInActive() || modal.kind !== "board" || modal.busy) {
      return;
    }
    setCreateModal({ ...modal, busy: true });
    try {
      const boardId = generateBoardId();
      const clientMessageId = generateClientMessageId();
      const message = await appendConversationMessage(
        spacekernel.vfs,
        conv,
        {
          clientMessageId,
          kind: "board",
          boardId,
          title: modal.title.trim() || dict().boardDefaultTitle,
          background: modal.background,
        },
        { signal: lifecycleAbort.signal },
      );
      if (disposed) return;
      setCreateModal({ kind: "none" });
      setMessagesByConv((prev) => ({
        ...prev,
        [conv.conversationId]: mergeConversationMessage(
          prev[conv.conversationId] || [],
          message,
        ),
      }));
      scrollToBottom(true);
      setErrorMsg(null);
      if (message.content.kind === "board") {
        openBoardModal(message.content);
      }
    } catch (err) {
      if (!disposed) {
        setCreateModal((cur) =>
          cur.kind === "board" ? { ...cur, busy: false } : cur,
        );
        setErrorMsg(errText(err, dict().actionFailed));
      }
    }
  }

  async function saveAttachment(
    path: string,
    fileName: string,
    expectedSize?: number,
  ) {
    try {
      await streamSaveAttachment(
        spacekernel.vfs,
        spacekernel.portal,
        {
          path,
          fileName,
          expectedSize,
          conversationRootPath: activeConv()?.rootPath,
        },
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
      return dict().typingOne(memberDisplay(users[0] || "").fullLabel);
    }
    return dict().typingMany;
  }

  onMount(() => {
    let offPubsubEvent: (() => void) | null = null;
    const offSpacesList = spacekernel.spaces.subscribe((nextSpaces) => {
      setSpaces(nextSpaces);
      const cur = selectedSpaceHex().trim().toLowerCase();
      if (!cur || !nextSpaces.some((s) => s.spaceHex.toLowerCase() === cur)) {
        const next = nextSpaces.find((s) => !s.isPersonal) ?? nextSpaces[0];
        if (next) {
          setSelectedSpaceHex(next.spaceHex);
        }
      }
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
    const handleDocumentClick = (e: MouseEvent) => {
      const target = e.target;
      if (openPickerMsgId()) {
        if (
          !(
            target instanceof Element &&
            (target.closest(".emoji-popover") ||
              target.closest("[data-reaction-picker-trigger]"))
          )
        ) {
          setOpenPickerMsgId(null);
        }
      }
      if (insertMenuOpen()) {
        if (!(target instanceof Element && target.closest(".composer-insert-wrap"))) {
          setInsertMenuOpen(false);
        }
      }
    };
    const handleDocumentKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (openPickerMsgId()) setOpenPickerMsgId(null);
        if (insertMenuOpen()) setInsertMenuOpen(false);
        if (createModal().kind !== "none") setCreateModal({ kind: "none" });
      }
    };
    window.addEventListener("pagehide", handlePageHide);
    document.addEventListener("click", handleDocumentClick);
    document.addEventListener("keydown", handleDocumentKeyDown);

    spacekernel
      .ready()
      .then(async () => {
        if (disposed) return;
        vfsReady = true;
        const [dConn, pConn, persisted, spaceList] = await Promise.all([
          spacekernel.connect(SRV_DOMAINS, "1"),
          spacekernel.connect(SRV_PUBSUB, "1"),
          loadAllPersistedDrafts(spacekernel.vfs).catch(() => ({
            composerByConv: {},
            failedDrafts: [],
          })),
          spacekernel.spaces.list().catch(() => [] as SpaceStatusSummary[]),
        ]);
        if (disposed) {
          dConn.close().catch(() => {});
          pConn.close().catch(() => {});
          return;
        }
        const safeSpaces = Array.isArray(spaceList) ? spaceList : [];
        setSpaces(safeSpaces);
        const preferred =
          safeSpaces.find((s) => !s.isPersonal) ?? safeSpaces[0] ?? null;
        if (preferred) {
          setSelectedSpaceHex(preferred.spaceHex);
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
        domainsConn = dConn;
        pubsubConn = pConn;
        offPubsubEvent = pConn.onEvent(handlePubsubEvent);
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
      voiceRecorder.cancel();
      activeBoardModal()?.adapter.dispose();
      liveBarsRo?.disconnect();
      liveBarsRo = null;
      disposed = true;
      lifecycleAbort.abort();
      avatarLoader.dispose();
      window.removeEventListener("pagehide", handlePageHide);
      document.removeEventListener("click", handleDocumentClick);
      document.removeEventListener("keydown", handleDocumentKeyDown);
      if (refreshTimer) clearTimeout(refreshTimer);
      if (typingCleanupTimer) clearInterval(typingCleanupTimer);
      for (const unwatch of activeVfsWatches.values()) {
        void unwatch().catch(() => {});
      }
      activeVfsWatches.clear();
      activeTypingSubs.clear();
      offSpacesList();
      offPubsubEvent?.();
      domainsConn?.close().catch(() => {});
      pubsubConn?.close().catch(() => {});
      domainsConn = null;
      pubsubConn = null;
    });
  });

  function switchChatSpace(spaceHex: string) {
    if (spaceHex.toLowerCase() === activeSpaceHex().toLowerCase()) return;
    cancelVoiceRecording();
    setOpenPickerMsgId(null);
    setInsertMenuOpen(false);
    batch(() => {
      setSelectedSpaceHex(spaceHex);
      setActiveId(null);
      setConversations([]);
      setMembers([]);
      setMessagesByConv({});
      setReactionsByConv({});
      setReceiptsByConv({});
      setOlderCursorByConv({});
      setLoadedOlderByConv({});
      setLoadingOlderByConv({});
      setMobilePane("list");
    });
    refreshAll(false).catch(() => {});
  }

  return (
    <div class="chat-shell" data-mobile-pane={mobilePane()}>
      <Show when={spaces().length > 1}>
        <nav
          class="chat-space-rail"
          data-testid="chat-space-rail"
          aria-label={dict().spacesAriaLabel}
        >
          <For each={spaces()}>
            {(sp) => {
              const selected = () =>
                sp.spaceHex.toLowerCase() === activeSpaceHex().toLowerCase();
              const monogram = () =>
                (sp.name.trim().slice(0, 1) || "S").toUpperCase();
              return (
                <button
                  type="button"
                  data-testid={`chat-space-${sp.spaceHex.slice(0, 8)}`}
                  data-space-name={sp.name}
                  class={`chat-space-pill${selected() ? " active" : ""}`}
                  title={sp.name}
                  aria-label={sp.name}
                  aria-pressed={selected()}
                  onClick={() => switchChatSpace(sp.spaceHex)}
                >
                  <span>{monogram()}</span>
                </button>
              );
            }}
          </For>
        </nav>
      </Show>

      <aside class="chat-sidebar">
        <div class="ns-bar">
          <span class="bar-title ns-truncate">
            {activeSpace()?.name || dict().title}
          </span>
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
              <Show when={canWriteActiveSpace()}>
                <button
                  type="button"
                  class="chat-mini-btn"
                  id="newChannelBtn"
                  title={dict().newChannel}
                  aria-label={dict().newChannel}
                  onClick={() => setCreateModal({ kind: "channel", busy: false })}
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
                    onClick={() => setCreateModal({ kind: "dm", busy: false })}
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
                    <Show
                      when={dmPeerHex(conv)}
                      fallback={<span class="conv-glyph">@</span>}
                    >
                      {(peer) => (
                        <MemberAvatar
                          userHex={peer()}
                          name={displayTitle(conv)}
                          src={memberAvatarUrl(peer(), conv.parentSpaceHex)}
                          size={20}
                        />
                      )}
                    </Show>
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
                        <span
                          class="ns-pill ns-pill-warn"
                          title={dict().parentBlockedBanner}
                          aria-label={dict().parentBlockedBanner}
                        >
                          !
                        </span>
                      </Show>
                    </span>
                  </button>
                )}
              </For>
            </div>
          </Show>

          <Show when={(canManageActiveSpace() && otherMembers().length > 0) || grouped().groups.length > 0}>
            <div class="chat-section">
              <div class="chat-section-head">
                <span class="chat-section-label">{dict().groupsSection}</span>
                <Show when={canManageActiveSpace() && otherMembers().length > 0}>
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
                      <span
                        class="conv-member-count"
                        title={dict().groupKindLabel((conv.participantUserHexes || []).length)}
                        aria-label={dict().groupKindLabel((conv.participantUserHexes || []).length)}
                      >
                        <UsersIcon size={11} />
                        <span>{String((conv.participantUserHexes || []).length)}</span>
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
                  class="mobile-back-btn"
                  aria-label={dict().back}
                  title={dict().back}
                  onClick={() => setMobilePane("list")}
                >
                  <ArrowLeftIcon size={16} />
                </button>
                <div class="thread-header-meta">
                  <Show when={conv().kind === "Dm" ? dmPeerHex(conv()) : null}>
                    {(peer) => (
                      <MemberAvatar
                        userHex={peer()}
                        name={displayTitle(conv())}
                        src={memberAvatarUrl(peer(), conv().parentSpaceHex)}
                        size={24}
                      />
                    )}
                  </Show>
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
                {(err) => (
                  <div class="ns-banner warn chat-error-banner" role="alert">
                    <span>{err()}</span>
                    <button
                      type="button"
                      class="chat-banner-dismiss"
                      title={dict().dismiss}
                      aria-label={dict().dismiss}
                      onClick={() => setErrorMsg(null)}
                    >
                      <XIcon size={13} />
                    </button>
                  </div>
                )}
              </Show>

              <Show when={isConversationBlocked(conv())}>
                <div class="ns-banner warn" id="parentBlockedBanner">
                  {dict().parentBlockedBanner}
                </div>
              </Show>

              <Show
                when={(() => {
                  const c = conv();
                  return (
                    c.kind !== "SpaceChannel" &&
                    !c.parentAccessBlocked &&
                    c.inviteDeliveryStatus === "Pending"
                  );
                })()}
              >
                <div class="ns-banner" id="invitePendingBanner">
                  {dict().invitePendingBanner}
                </div>
              </Show>

              <Show
                when={conv().kind === "SpaceChannel" && !canWriteActiveSpace()}
              >
                <div class="ns-banner">{dict().viewerReadOnly}</div>
              </Show>

              <Show when={activeThreadMountKey() || null} keyed>
                {(_mountKey) => (
                  <MessageThread
                    conv={conv}
                    messages={activeMessages}
                    failedDrafts={activeFailedDrafts}
                    reactionsByMsg={activeReactionsByMsg}
                    receipts={() => receiptsByConv()[conv().conversationId]}
                    selfHex={selfHex}
                    canSend={canSendInActive}
                    hasOlderMessages={activeHasOlderMessages}
                    loadingOlderMessages={activeLoadingOlderMessages}
                    openPickerMsgId={openPickerMsgId}
                    isDark={() => env().isDark}
                    boardRefreshById={boardRefreshById}
                    syncGeneration={syncGeneration}
                    dict={dict}
                    audioLabels={audioLabels}
                    imageLabels={imageLabels}
                    fileCardLabels={fileCardLabels}
                    boardLabels={boardLabels}
                    lifecycleSignal={lifecycleAbort.signal}
                    memberDisplay={memberDisplay}
                    memberAvatarUrl={(uid) =>
                      memberAvatarUrl(uid, conv().parentSpaceHex)
                    }
                    deliveryLabel={deliveryLabel}
                    createBoardAdapter={(board) => createBoardAdapterFor(board)}
                    onLoadOlder={() => {
                      loadOlderMessages().catch(() => {});
                    }}
                    onToggleReaction={(targetConv, targetMsg, token) => {
                      toggleReaction(targetConv, targetMsg, token).catch(
                        () => {},
                      );
                    }}
                    onSetOpenPickerMsgId={(updater) => {
                      setOpenPickerMsgId(updater);
                    }}
                    onOpenAttachmentPreview={(targetConv, targetMsg, att, hint) => {
                      openAttachmentPreview(targetConv, targetMsg, att, hint);
                    }}
                    onSaveAttachment={(path, fileName, expectedSize) => {
                      saveAttachment(path, fileName, expectedSize).catch(
                        () => {},
                      );
                    }}
                    onOpenBoardModal={(board) => openBoardModal(board)}
                    onRetryDraft={(draft) => {
                      retryDraft(draft).catch(() => {});
                    }}
                    onDismissDraft={(clientMessageId) => {
                      dismissDraft(clientMessageId);
                    }}
                    onRegisterApi={(api) => {
                      threadApi = api;
                    }}
                  />
                )}
              </Show>

              <Show when={activeTypingUsers().length > 0}>
                <div class="typing-strip" id="typingIndicator">
                  {typingSummary()}
                </div>
              </Show>

              <div class="composer-wrap">
                <Show when={activeCorruptAttachmentName() !== null}>
                  <div class="pending-att-bar">
                    <span class="ns-pill ns-pill-warn">
                      {activeCorruptAttachmentName()
                        ? `${activeCorruptAttachmentName()} · ${dict().draftAttachmentCorruptShort}`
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
                    <Show
                      when={isAudioFileName(att().name)}
                      fallback={
                        <Show
                          when={isImageFileName(att().name)}
                          fallback={
                            <div class="pending-att-bar">
                              <FileAttachmentCard
                                fileName={att().name}
                                sizeBytes={att().bytes.byteLength}
                                previewMode={true}
                                onPreview={() => openPendingDraftPreview(att())}
                                onDiscard={clearActivePendingAttachment}
                                labels={fileCardLabels()}
                              />
                            </div>
                          }
                        >
                          <div class="pending-att-bar">
                            <ImageCard
                              cacheKey={`draft:${att().name}:${att().bytes.byteLength}`}
                              fileName={att().name}
                              sizeBytes={att().bytes.byteLength}
                              inlineBytes={att().bytes}
                              previewMode={true}
                              onOpen={(hint) =>
                                openPendingDraftPreview(att(), hint)
                              }
                              onDiscard={clearActivePendingAttachment}
                              labels={imageLabels()}
                            />
                          </div>
                        </Show>
                      }
                    >
                      <div class="voice-preview-tray" data-testid="voice-preview-tray">
                        <div class="voice-preview-label">
                          <span>
                            {isVoiceMessageFileName(att().name)
                              ? dict().voicePreviewLabel
                              : dict().audioPreviewLabel}
                          </span>
                          <Show when={att().name.toLowerCase().endsWith(".wav")}>
                            <span class="ns-mono">{dict().voiceFormatTag}</span>
                          </Show>
                        </div>
                        <AudioCard
                          fileName={att().name}
                          sizeBytes={att().bytes.byteLength}
                          inlineBytes={att().bytes}
                          previewMode={true}
                          onDiscard={clearActivePendingAttachment}
                          labels={audioLabels()}
                        />
                      </div>
                    </Show>
                  )}
                </Show>
                <Show
                  when={recording()}
                  fallback={
                    <div class="composer-bar">
                      <div class="composer-insert-wrap">
                        <Show when={insertMenuOpen()}>
                          <div
                            class="composer-insert-menu"
                            data-testid="composer-insert-menu"
                            role="menu"
                            aria-label={dict().insertMenuLabel}
                          >
                            <button
                              type="button"
                              role="menuitem"
                              class="composer-insert-item"
                              id="attachBtn"
                              data-testid="insert-attach-file-btn"
                              disabled={!canSendInActive() || sending()}
                              onClick={() => {
                                setInsertMenuOpen(false);
                                pickAttachment().catch(() => {});
                              }}
                            >
                              <span class="composer-insert-icon" aria-hidden="true">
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
                                  <path d="M21.44 11.05l-9.19 9.19a6 6 0 0 1-8.49-8.49l9.19-9.19a4 4 0 0 1 5.66 5.66l-9.2 9.19a2 2 0 0 1-2.83-2.83l8.49-8.48" />
                                </svg>
                              </span>
                              <span>{dict().insertAttachFile}</span>
                            </button>
                            <button
                              type="button"
                              role="menuitem"
                              class="composer-insert-item"
                              id="recordVoiceBtn"
                              data-testid="record-voice-btn"
                              disabled={!canSendInActive() || sending()}
                              onClick={() => {
                                setInsertMenuOpen(false);
                                startVoiceRecording().catch(() => {});
                              }}
                            >
                              <span class="composer-insert-icon" aria-hidden="true">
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
                                  <path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3Z" />
                                  <path d="M19 10v2a7 7 0 0 1-14 0v-2" />
                                  <line x1="12" x2="12" y1="19" y2="22" />
                                </svg>
                              </span>
                              <span>{dict().insertRecordVoice}</span>
                            </button>
                            <button
                              type="button"
                              role="menuitem"
                              class="composer-insert-item"
                              id="newBoardBtn"
                              data-testid="new-board-btn"
                              disabled={!canSendInActive() || sending()}
                              onClick={() => {
                                setInsertMenuOpen(false);
                                setCreateModal({
                                  kind: "board",
                                  title: "",
                                  background: "dot",
                                  busy: false,
                                });
                              }}
                            >
                              <span class="composer-insert-icon" aria-hidden="true">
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
                                  <path d="M12 19l7-7 3 3-7 7-3-3z" />
                                  <path d="M18 13l-1.5-7.5L2 2l3.5 14.5L13 18l5-5z" />
                                  <path d="M2 2l7.586 7.586" />
                                  <circle cx="11" cy="11" r="2" />
                                </svg>
                              </span>
                              <span>{dict().insertNewBoard}</span>
                            </button>
                          </div>
                        </Show>
                        <button
                          type="button"
                          class={`ns-icon-btn composer-plus-btn${insertMenuOpen() ? " open" : ""}`}
                          id="composerPlusBtn"
                          data-testid="composer-plus-btn"
                          title={dict().insertMenuLabel}
                          aria-label={dict().insertMenuLabel}
                          aria-haspopup="menu"
                          aria-expanded={insertMenuOpen()}
                          disabled={!canSendInActive() || sending()}
                          onClick={(e) => {
                            e.stopPropagation();
                            setInsertMenuOpen((v) => !v);
                          }}
                        >
                          <svg
                            width="18"
                            height="18"
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            stroke-width="2.2"
                            stroke-linecap="round"
                            stroke-linejoin="round"
                          >
                            <line x1="12" y1="5" x2="12" y2="19" />
                            <line x1="5" y1="12" x2="19" y2="12" />
                          </svg>
                        </button>
                      </div>
                      <textarea
                        id="composerInput"
                        class="composer-input"
                        rows={1}
                        placeholder={dict().composerPlaceholder}
                        disabled={!canSendInActive() || sending()}
                        value={composerText()}
                        onInput={(e) => {
                          const el = e.currentTarget;
                          el.style.height = "auto";
                          el.style.height = `${Math.min(el.scrollHeight, 128)}px`;
                          handleComposerInput(el.value);
                        }}
                        onPaste={handleComposerPaste}
                        onKeyDown={(e) => {
                          if (
                            e.key === "Enter" &&
                            !e.shiftKey &&
                            !e.isComposing &&
                            e.keyCode !== 229
                          ) {
                            e.preventDefault();
                            const el = e.currentTarget;
                            submitComposer()
                              .then(() => {
                                el.style.height = "auto";
                              })
                              .catch(() => {});
                          }
                        }}
                      />
                      <button
                        type="button"
                        class="composer-send-btn"
                        id="sendBtn"
                        title={sending() ? dict().sending : dict().send}
                        aria-label={sending() ? dict().sending : dict().send}
                        disabled={
                          !canSendInActive() ||
                          sending() ||
                          (!composerText().trim() && !pendingAttachment())
                        }
                        onClick={() => {
                          submitComposer().catch(() => {});
                        }}
                      >
                        <svg
                          width="16"
                          height="16"
                          viewBox="0 0 24 24"
                          fill="none"
                          stroke="currentColor"
                          stroke-width="2.3"
                          stroke-linecap="round"
                          stroke-linejoin="round"
                          aria-hidden="true"
                        >
                          <path d="M12 19V5" />
                          <path d="m5 12 7-7 7 7" />
                        </svg>
                      </button>
                    </div>
                  }
                >
                  <div
                    class="composer-bar recording"
                    data-testid="voice-recording-bar"
                  >
                    <button
                      type="button"
                      class="ns-icon-btn"
                      data-testid="cancel-recording-btn"
                      title={dict().cancelRecording}
                      aria-label={dict().cancelRecording}
                      onClick={cancelVoiceRecording}
                    >
                      <svg
                        width="17"
                        height="17"
                        viewBox="0 0 24 24"
                        fill="none"
                        stroke="currentColor"
                        stroke-width="2.2"
                        stroke-linecap="round"
                        stroke-linejoin="round"
                      >
                        <line x1="18" y1="6" x2="6" y2="18" />
                        <line x1="6" y1="6" x2="18" y2="18" />
                      </svg>
                    </button>
                    <div class="rec-live-wrap">
                      <span class="rec-dot" aria-hidden="true" />
                      <span class="rec-timer" data-testid="recording-timer">
                        {formatAudioDuration(recordingElapsedMs() / 1000)}
                      </span>
                      <div
                        class="rec-live-bars"
                        ref={attachLiveBarsObserver}
                        aria-hidden="true"
                      >
                        <For each={visibleRecordingLevels()}>
                          {(lvl) => (
                            <div
                              class="rec-live-bar"
                              style={{ height: `${Math.round(lvl * 100)}%` }}
                            />
                          )}
                        </For>
                      </div>
                      <span class="rec-format-tag">{dict().voiceFormatTag}</span>
                    </div>
                    <button
                      type="button"
                      class="composer-stop-btn"
                      data-testid="stop-recording-btn"
                      title={dict().stopRecording}
                      aria-label={dict().stopRecording}
                      onClick={() => {
                        stopVoiceRecording().catch(() => {});
                      }}
                    >
                      <svg
                        width="13"
                        height="13"
                        viewBox="0 0 24 24"
                        fill="currentColor"
                      >
                        <rect x="5" y="5" width="14" height="14" rx="2.5" />
                      </svg>
                    </button>
                  </div>
                </Show>
              </div>
            </>
          )}
        </Show>
      </main>

      <PromptModal
        mode="prompt"
        open={createModal().kind === "channel"}
        title={dict().newChannelTitle}
        placeholder={dict().newChannelPlaceholder}
        confirmLabel={dict().create}
        cancelLabel={dict().cancel}
        onResult={(res) => {
          if (res !== null && res.trim().length > 0) {
            createChannel(res.trim()).catch(() => {});
          } else {
            setCreateModal({ kind: "none" });
          }
        }}
      />

      <Show when={createModal().kind === "dm" ? createModal() : null}>
        {(dmModal) => (
          <div
            class="ns-modal-backdrop"
            onClick={(e) => {
              if (e.target === e.currentTarget) setCreateModal({ kind: "none" });
            }}
          >
            <div class="ns-modal" role="dialog" aria-modal="true">
              <div class="chat-modal-head">
                <h3 class="ns-modal-title">{dict().newDmTitle}</h3>
                <button
                  type="button"
                  class="ns-icon-btn"
                  aria-label={dict().cancel}
                  title={dict().cancel}
                  onClick={() => setCreateModal({ kind: "none" })}
                >
                  <XIcon size={15} />
                </button>
              </div>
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
                        disabled={(() => {
                          const m = dmModal();
                          return m.kind === "dm" && m.busy;
                        })()}
                        onClick={() => {
                          openOrCreateDm(m.userHex).catch(() => {});
                        }}
                      >
                        <span class="modal-member-identity">
                          <MemberAvatar
                            userHex={m.userHex}
                            name={memberDisplay(m.userHex).name}
                            src={memberAvatarUrl(m.userHex)}
                            size={24}
                          />
                          <Show
                            when={memberDisplay(m.userHex).name}
                            fallback={<span class="ns-mono">{shortHex(m.userHex)}</span>}
                          >
                            <span class="modal-member-name">
                              {memberDisplay(m.userHex).name}
                            </span>
                            <span class="modal-member-fp ns-mono">
                              · {memberDisplay(m.userHex).fingerprint}
                            </span>
                          </Show>
                        </span>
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
                  onClick={() => setCreateModal({ kind: "none" })}
                >
                  {dict().cancel}
                </button>
              </div>
            </div>
          </div>
        )}
      </Show>

      <Show when={createModal().kind === "group" ? createModal() : null}>
        {(groupModal) => {
          const gm = () => {
            const cur = groupModal();
            return cur.kind === "group" ? cur : null;
          };
          return (
            <div
              class="ns-modal-backdrop"
              onClick={(e) => {
                if (e.target === e.currentTarget) setCreateModal({ kind: "none" });
              }}
            >
              <div class="ns-modal" role="dialog" aria-modal="true">
                <div class="chat-modal-head">
                  <h3 class="ns-modal-title">{dict().newGroupTitle}</h3>
                  <button
                    type="button"
                    class="ns-icon-btn"
                    aria-label={dict().cancel}
                    title={dict().cancel}
                    onClick={() => setCreateModal({ kind: "none" })}
                  >
                    <XIcon size={15} />
                  </button>
                </div>
                <div class="modal-notice">{dict().groupHistoryNotice}</div>
                <input
                  type="text"
                  class="ns-input"
                  placeholder={dict().groupTitlePlaceholder}
                  value={gm()?.title ?? ""}
                  onInput={(e) => {
                    const value = e.currentTarget.value;
                    setCreateModal((cur) =>
                      cur.kind === "group" ? { ...cur, title: value } : cur,
                    );
                  }}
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
                          (gm()?.selectedPeers ?? []).includes(normalized());
                        return (
                          <button
                            type="button"
                            class={`modal-member-row${isSelected() ? " selected" : ""}`}
                            onClick={() => toggleGroupPeer(m.userHex)}
                          >
                            <span class="modal-member-identity">
                          <MemberAvatar
                            userHex={m.userHex}
                            name={memberDisplay(m.userHex).name}
                            src={memberAvatarUrl(m.userHex)}
                            size={24}
                          />
                          <Show
                            when={memberDisplay(m.userHex).name}
                            fallback={<span class="ns-mono">{shortHex(m.userHex)}</span>}
                          >
                            <span class="modal-member-name">
                              {memberDisplay(m.userHex).name}
                            </span>
                            <span class="modal-member-fp ns-mono">
                              · {memberDisplay(m.userHex).fingerprint}
                            </span>
                          </Show>
                        </span>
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
                    onClick={() => setCreateModal({ kind: "none" })}
                  >
                    {dict().cancel}
                  </button>
                  <button
                    type="button"
                    class="ns-btn ns-btn-primary"
                    disabled={
                      (gm()?.busy ?? false) ||
                      (gm()?.selectedPeers.length ?? 0) === 0
                    }
                    onClick={() => {
                      createPrivateGroup().catch(() => {});
                    }}
                  >
                    {dict().create}
                  </button>
                </div>
              </div>
            </div>
          );
        }}
      </Show>

      <Show when={createModal().kind === "board" ? createModal() : null}>
        {(boardModal) => {
          const bm = () => {
            const cur = boardModal();
            return cur.kind === "board" ? cur : null;
          };
          return (
            <div
              class="ns-modal-backdrop"
              onClick={(e) => {
                if (e.target === e.currentTarget) setCreateModal({ kind: "none" });
              }}
            >
              <div class="ns-modal" role="dialog" aria-modal="true">
                <div class="chat-modal-head">
                  <h3 class="ns-modal-title">{dict().newBoardTitle}</h3>
                  <button
                    type="button"
                    class="ns-icon-btn"
                    aria-label={dict().cancel}
                    title={dict().cancel}
                    onClick={() => setCreateModal({ kind: "none" })}
                  >
                    <XIcon size={15} />
                  </button>
                </div>
                <input
                  type="text"
                  class="ns-input"
                  data-testid="board-title-input"
                  placeholder={dict().boardTitlePlaceholder}
                  value={bm()?.title ?? ""}
                  onInput={(e) => {
                    const value = e.currentTarget.value;
                    setCreateModal((cur) =>
                      cur.kind === "board" ? { ...cur, title: value } : cur,
                    );
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      createSharedBoard().catch(() => {});
                    }
                  }}
                />
                <div class="chat-section-label">{dict().boardBackgroundLabel}</div>
                <div class="board-bg-picker">
                  <For each={["dot", "grid", "plain"] as const}>
                    {(bg) => (
                      <button
                        type="button"
                        class={`board-bg-option${bm()?.background === bg ? " selected" : ""}`}
                        onClick={() =>
                          setCreateModal((cur) =>
                            cur.kind === "board"
                              ? { ...cur, background: bg }
                              : cur,
                          )
                        }
                      >
                        {bg === "dot"
                          ? dict().boardBgDot
                          : bg === "grid"
                            ? dict().boardBgGrid
                            : dict().boardBgPlain}
                      </button>
                    )}
                  </For>
                </div>
                <div class="ns-modal-actions">
                  <button
                    type="button"
                    class="ns-btn ns-btn-text"
                    onClick={() => setCreateModal({ kind: "none" })}
                  >
                    {dict().cancel}
                  </button>
                  <button
                    type="button"
                    class="ns-btn ns-btn-primary"
                    data-testid="create-board-confirm-btn"
                    disabled={bm()?.busy ?? false}
                    onClick={() => {
                      createSharedBoard().catch(() => {});
                    }}
                  >
                    {dict().create}
                  </button>
                </div>
              </div>
            </div>
          );
        }}
      </Show>

      <AttachmentPreviewModal
        target={previewState()?.target ?? null}
        galleryItems={
          previewState()?.useConversationGallery
            ? activeConversationImageGallery()
            : undefined
        }
        onClose={() => setPreviewState(null)}
        onDownload={(item) => {
          if (item.inlineBytes) {
            const inlineBytes = item.inlineBytes;
            void (async () => {
              try {
                const picked = await spacekernel.portal.pick({
                  intent: "save",
                  kind: "file",
                  suggestedName: item.name,
                });
                const dst = picked[0];
                if (dst?.path) {
                  await spacekernel.vfs.writeBytes(dst.path, inlineBytes);
                }
              } catch (err) {
                if (!disposed) {
                  setErrorMsg(errText(err, dict().actionFailed));
                }
              }
            })();
            return;
          }
          saveAttachment(item.id, item.name, item.sizeBytes).catch(() => {});
        }}
        labels={previewLabels()}
        locale={locale()}
      />

      <Show when={activeBoardModal()}>
        {(active) => (
          <Suspense>
            <LazyBoardModal
              adapter={active().adapter}
              title={active().board.title}
              background={active().board.background}
              isDark={env().isDark}
              labels={boardLabels()}
              onExportPng={async (bytes, suggestedName) => {
                const picked = await spacekernel.portal.pick({
                  intent: "save",
                  kind: "file",
                  suggestedName,
                });
                const dst = picked[0];
                if (dst?.path) {
                  await spacekernel.vfs.writeBytes(dst.path, bytes);
                }
              }}
              onClose={closeBoardModal}
            />
          </Suspense>
        )}
      </Show>
    </div>
  );
}

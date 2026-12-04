import {
  For,
  Show,
  Suspense,
  batch,
  createEffect,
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
  SpaceKernelError,
  createAvatarLoader,
  formatMemberDisplayParts,
  localizeError,
  spacekernel,
  type DomainsServiceConnection,
  type MemberInfo,
  type NotificationsHintServiceConnection,
  type PubsubServiceConnection,
  type PubsubServiceEvent,
  type SpaceStatusSummary,
} from "@spacekernel/sdk";
import { useLocale, useSpaceKernelEnv } from "@spacekernel/sdk-solid";
import {
  ArrowDownIcon,
  ArrowLeftIcon,
  ArrowUpIcon,
  CheckIcon,
  CornerUpLeftIcon,
  EditIcon,
  EmptyState,
  MemberAvatar,
  PromptModal,
  SearchIcon,
  UsersIcon,
  XIcon,
} from "@spacekernel/ui";
import {
  DEFAULT_MESSAGE_PAGE_LIMIT,
  applyMentionSelection,
  buildMessageReplyRef,
  computeConversationActivitySummary,
  conversationDomainHex,
  detectActiveMentionQuery,
  extractMentionedUserHexes,
  filterConversationsByQuery,
  filterMentionCandidates,
  findExistingUnblockedDm,
  findLatestPeerMessage,
  findMatchingMessageIds,
  findOwnReactionEvent,
  formatConversationListTime,
  formatMessagePreviewText,
  formatMessageTime,
  generateBoardId,
  generateClientMessageId,
  groupConversations,
  isConversationBlocked,
  mergeConversationMessage,
  mergeConversationMessages,
  mergeReactionEventsForMessages,
  pickNewerReadWatermark,
  pruneExpiredTyping,
  reactionTokenKey,
  reduceMessageReactions,
  resolveConversationDisplayTitle,
  resolveMentionInsertLabel,
  shortHex,
  type AggregatedReaction,
  type BoardMessageContent,
  type ConversationActivitySummary,
  type ConversationAttachmentRef,
  type ConversationMessage,
  type ConversationReactionEvent,
  type ConversationReceiptsResult,
  type ConversationSummary,
  type EffectiveMessageDeliveryStatus,
  type MentionCandidate,
  type MessagePreviewLabels,
  type MessageReplyRef,
  type ReactionToken,
  type ReadWatermark,
} from "./chatModel";
import {
  appendConversationMessage,
  createPrivateConversation,
  createSpaceChannel,
  editConversationMessage,
  listAllConversations,
  listConversationMessagesPage,
  listDirectMessageSpaces,
  listReactionsForMessages,
  loadLocalReadWatermarks,
  parseChannelMetaJson,
  readConversationReceipts,
  redactConversationMessage,
  saveLocalReadWatermark,
  upsertConversationReaction,
  writeConversationReadReceipt,
} from "./chatStore";
import { createOnDemandAvatarHydrator } from "./avatarHydrator";
import { emitChatNotificationHints } from "./chatNotifications";
import { classifyChatFsWatchEvent } from "./chatWatch";
import {
  MessageThread,
  type MessageThreadHandle,
} from "./MessageThread";
import {
  streamReadAttachmentBytes,
  streamSaveAttachment,
  streamUploadDraftAttachment,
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
  MAX_PENDING_ATTACHMENTS,
  NO_DRAFT_ATTACHMENT,
  commitOutgoingSendIntent,
  conversationDraftKey,
  deleteComposerDraft,
  deleteFailedDraft,
  draftAttachmentName,
  draftAttachmentSize,
  failedDraftMatchesConversation,
  hasDraftContent,
  loadAllPersistedDrafts,
  normalizeDraftAttachments,
  readPersistedDraftAttachmentBytes,
  saveComposerDraft,
  saveFailedDraft,
  withDraftAttachments,
  type ChatAttachmentFile,
  type ConversationDraft,
  type DraftAttachment,
  type FailedOutgoingDraft,
} from "./draftStore";

interface UploadFileProgressItem {
  name: string;
  loadedBytes: number;
  totalBytes: number;
  percent: number;
  status: "queued" | "uploading" | "done" | "error" | "cancelled";
}

interface UploadBatchProgressState {
  clientMessageId: string;
  files: UploadFileProgressItem[];
  currentIndex: number;
  overallPercent: number;
}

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
  const [editingState, setEditingState] = createSignal<{
    conversationId: string;
    message: ConversationMessage;
    text: string;
    busy: boolean;
  } | null>(null);
  const [deleteConfirm, setDeleteConfirm] = createSignal<{
    conv: ConversationSummary;
    message: ConversationMessage;
    busy: boolean;
  } | null>(null);
  const [sidebarQuery, setSidebarQuery] = createSignal("");
  const [threadSearchOpen, setThreadSearchOpen] = createSignal(false);
  const [threadSearchQuery, setThreadSearchQuery] = createSignal("");
  const [threadSearchIdx, setThreadSearchIdx] = createSignal(0);
  const [localReadWatermarks, setLocalReadWatermarks] = createSignal<
    Record<string, ReadWatermark>
  >({});
  const [activeThreadSticking, setActiveThreadSticking] = createSignal(true);
  const [composerCursorPos, setComposerCursorPos] = createSignal(0);
  const [mentionDismissedKey, setMentionDismissedKey] = createSignal<string | null>(
    null,
  );
  const [mentionSelectedIdx, setMentionSelectedIdx] = createSignal(0);
  const [uploadProgress, setUploadProgress] =
    createSignal<UploadBatchProgressState | null>(null);
  const [dragOverThread, setDragOverThread] = createSignal(false);

  let domainsConn: DomainsServiceConnection | null = null;
  let pubsubConn: PubsubServiceConnection | null = null;
  let notificationsConn: NotificationsHintServiceConnection | null = null;
  const activeFsWatches = new Map<string, () => Promise<void>>();
  const activeTypingSubs = new Map<string, string>();
  let pubsubSyncQueue: Promise<void> = Promise.resolve();
  let refreshTimer: ReturnType<typeof setTimeout> | null = null;
  let refreshInFlightPromise: Promise<void> | null = null;
  let refreshPending = false;
  let refreshPendingQuiet = true;
  const watchMemberTimers = new Map<string, ReturnType<typeof setTimeout>>();
  let watchConversationsTimer: ReturnType<typeof setTimeout> | null = null;
  const watchConvMessageTimers = new Map<string, ReturnType<typeof setTimeout>>();
  const watchConvReactionTimers = new Map<string, ReturnType<typeof setTimeout>>();
  const watchConvReceiptTimers = new Map<string, ReturnType<typeof setTimeout>>();
  const watchConvMetaTimers = new Map<string, ReturnType<typeof setTimeout>>();
  const localMessageWriteSeq = new Map<string, number>();
  let typingCleanupTimer: ReturnType<typeof setInterval> | null = null;
  let threadApi: MessageThreadHandle | null = null;
  let composerInputEl: HTMLTextAreaElement | undefined;
  let threadSearchInputEl: HTMLInputElement | undefined;
  let activeSendAbort: AbortController | null = null;
  let dragDepth = 0;
  let lastTypingSentAt = 0;
  let lastTypingConvId = "";
  const lastMarkedReadByConv = new Map<string, { sentAtMs: number; messageId: string }>();
  const explicitMentionHexesByConv = new Map<string, Set<string>>();
  const draftDebounceTimers = new Map<string, ReturnType<typeof setTimeout>>();
  const draftWriteQueue = new Map<string, Promise<void>>();
  const locallyTouchedDrafts = new Set<string>();
  const locallyTouchedFailedIds = new Set<string>();
  const lifecycleAbort = new AbortController();
  const voiceRecorder = new VoiceRecorderController();
  let fsReady = false;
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
  let lastTouchedHotSpaceHex = "";
  createEffect(() => {
    const spHex = activeSpaceHex().trim().toLowerCase();
    if (!spHex) {
      lastTouchedHotSpaceHex = "";
      return;
    }
    if (spHex === lastTouchedHotSpaceHex) return;
    lastTouchedHotSpaceHex = spHex;
    const ac = new AbortController();
    onCleanup(() => ac.abort());
    void spacekernel
      .ready()
      .then(() => {
        if (ac.signal.aborted) return;
        return spacekernel.spaces.touchHot(spHex, { signal: ac.signal });
      })
      .catch(() => {});
  });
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
  const avatarHydrator = createOnDemandAvatarHydrator({
    loader: avatarLoader,
    signal: lifecycleAbort.signal,
    onChange: (updates) => {
      if (disposed) return;
      setAvatarUrlMap((prev) => {
        let changed = false;
        const next = { ...prev };
        for (const [key, url] of Object.entries(updates)) {
          if (url === null) {
            if (key in next) {
              delete next[key];
              changed = true;
            }
          } else if (next[key] !== url) {
            next[key] = url;
            changed = true;
          }
        }
        return changed ? next : prev;
      });
    },
  });

  function indexSpaceMemberAvatars(spaceHex: string, memberList: MemberInfo[]) {
    avatarHydrator.indexMembers(spaceHex, memberList);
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
      const requested = avatarHydrator.request(explicitSpace, uid);
      if (direct) return direct;
      if (requested) return requested;
    }
    const activeSp = activeSpaceHex().trim().toLowerCase();
    if (!activeSp) return null;
    const activeDirect = map[`${activeSp}:${uid}`];
    const requested = avatarHydrator.request(activeSp, uid);
    return activeDirect ?? requested ?? null;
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
  const previewTextLabels = createMemo<MessagePreviewLabels>(() => {
    const d = dict();
    return {
      image: d.previewImage,
      voice: d.previewVoice,
      audio: d.previewAudio,
      file: d.previewFile,
      board: d.previewBoard,
      recalled: d.previewRecalled,
    };
  });

  function readWatermarkKey(spaceHex: string, convId: string): string {
    return `${spaceHex.trim().toLowerCase()}:${convId}`;
  }

  const activityByConv = createMemo<Record<string, ConversationActivitySummary>>(
    () => {
      const spHex = activeSpaceHex();
      const self = selfHex();
      const curActive = activeId();
      const sticking = activeThreadSticking();
      const msgsMap = messagesByConv();
      const recMap = receiptsByConv();
      const wmMap = localReadWatermarks();
      const pLabels = previewTextLabels();
      const out: Record<string, ConversationActivitySummary> = {};
      for (const conv of conversations()) {
        const msgs = msgsMap[conv.conversationId] || [];
        const localWm = wmMap[readWatermarkKey(spHex, conv.conversationId)];
        const ownReceipt = recMap[conv.conversationId]?.read?.find(
          (w) => w.userHex.trim().toLowerCase() === self,
        );
        const mergedWm = pickNewerReadWatermark(localWm, ownReceipt);
        out[conv.conversationId] = computeConversationActivitySummary({
          conv,
          messages: msgs,
          selfUserHex: self,
          readWatermark: mergedWm,
          isActiveAtBottom: conv.conversationId === curActive && sticking,
          previewLabels: pLabels,
        });
      }
      return out;
    },
  );

  const grouped = createMemo(() =>
    groupConversations(conversations(), activityByConv()),
  );
  const filteredGrouped = createMemo(() => {
    const q = sidebarQuery().trim();
    const g = grouped();
    if (!q) return g;
    const actMap = activityByConv();
    const msgsMap = messagesByConv();
    const filterOpts = {
      getTitle: (c: ConversationSummary) => displayTitle(c),
      getPreview: (c: ConversationSummary) =>
        actMap[c.conversationId]?.lastMessagePreview ?? "",
      getMessages: (c: ConversationSummary) => msgsMap[c.conversationId],
    };
    return {
      channels: filterConversationsByQuery(g.channels, q, filterOpts),
      dms: filterConversationsByQuery(g.dms, q, filterOpts),
      groups: filterConversationsByQuery(g.groups, q, filterOpts),
    };
  });
  const totalFilteredConversations = createMemo(() => {
    const fg = filteredGrouped();
    return fg.channels.length + fg.dms.length + fg.groups.length;
  });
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
    const conv = activeConv();
    if (!conv) return EMPTY_CONVERSATION_DRAFT;
    return draftsByConv()[conversationDraftKey(conv)] ?? EMPTY_CONVERSATION_DRAFT;
  });
  const activeEditing = createMemo(() => {
    const e = editingState();
    const id = activeId();
    return e && id && e.conversationId === id ? e : null;
  });
  const composerText = createMemo(() => {
    const ed = activeEditing();
    return ed ? ed.text : activeDraft().text;
  });
  const activeReplyTo = createMemo<MessageReplyRef | null>(() =>
    activeEditing() ? null : (activeDraft().replyTo ?? null),
  );
  const pendingAttachments = createMemo<DraftAttachment[]>(() =>
    activeEditing() ? [] : normalizeDraftAttachments(activeDraft()),
  );
  const readyPendingAttachments = createMemo<ChatAttachmentFile[]>(() =>
    pendingAttachments()
      .filter((a): a is Extract<DraftAttachment, { kind: "ready" }> => a.kind === "ready")
      .map((a) => a.file),
  );
  const activeMessages = createMemo(() => {
    const id = activeId();
    if (!id) return [];
    return messagesByConv()[id] || [];
  });
  const threadSearchMatches = createMemo(() =>
    threadSearchOpen()
      ? findMatchingMessageIds(activeMessages(), threadSearchQuery())
      : [],
  );
  const activeSearchMatchMsgId = createMemo<string | null>(() => {
    const matches = threadSearchMatches();
    if (!threadSearchOpen() || matches.length === 0) return null;
    const clamped = Math.max(0, Math.min(matches.length - 1, threadSearchIdx()));
    return matches[clamped] ?? null;
  });
  const knownMentions = createMemo(() => {
    const out: Array<{ label: string; userHex: string }> = [];
    for (const m of members()) {
      const hex = String(m.userHex || "").trim().toLowerCase();
      if (!hex) continue;
      const seen = new Set<string>();
      for (const candidate of [
        resolveMentionInsertLabel(m),
        m.localAlias,
        m.displayName,
        m.profileName,
        shortHex(hex),
      ]) {
        const clean = (candidate ?? "").trim().replace(/^@+/, "");
        if (!clean) continue;
        const lower = clean.toLowerCase();
        if (seen.has(lower)) continue;
        seen.add(lower);
        out.push({ label: clean, userHex: hex });
      }
    }
    return out;
  });
  const activeMentionMembers = createMemo<MemberInfo[]>(() => {
    const conv = activeConv();
    const all = members();
    if (!conv || conv.kind === "SpaceChannel") return all;
    const participantSet = new Set(
      (conv.participantUserHexes || []).map((u) => u.trim().toLowerCase()),
    );
    const filtered = all.filter((m) =>
      participantSet.has(String(m.userHex || "").trim().toLowerCase()),
    );
    return filtered.length > 0 ? filtered : all;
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
              spacekernel.fs,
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
    const conv = activeConv();
    if (!conv) return [];
    const inflight = inFlightMessageIds();
    return failedDrafts().filter(
      (d) =>
        failedDraftMatchesConversation(d, conv) &&
        !inflight.includes(d.clientMessageId),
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
  const activeMentionQuery = createMemo(() => {
    if (!canSendInActive() || recording()) return null;
    const q = detectActiveMentionQuery(composerText(), composerCursorPos());
    if (!q) return null;
    const key = `${q.start}:${q.query}`;
    if (mentionDismissedKey() === key) return null;
    return q;
  });
  const mentionCandidates = createMemo<MentionCandidate[]>(() => {
    const q = activeMentionQuery();
    if (!q) return [];
    return filterMentionCandidates(activeMentionMembers(), q.query, selfHex(), 8);
  });
  const clampedMentionIdx = createMemo(() => {
    const len = mentionCandidates().length;
    if (len === 0) return 0;
    const raw = mentionSelectedIdx();
    return Math.max(0, Math.min(len - 1, raw));
  });

  function conversationHasDraft(conv: ConversationSummary): boolean {
    if (hasDraftContent(draftsByConv()[conversationDraftKey(conv)])) {
      return true;
    }
    return failedDrafts().some((d) => failedDraftMatchesConversation(d, conv));
  }

  function enqueueFsOp(key: string, op: () => Promise<void>): Promise<void> {
    if (!fsReady) return Promise.resolve();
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
    const normalizedAtts = normalizeDraftAttachments(draft);
    const snapshot: ConversationDraft = {
      text: draft.text,
      attachment: normalizedAtts[0] ?? NO_DRAFT_ATTACHMENT,
      ...(normalizedAtts.length > 0 ? { attachments: normalizedAtts } : {}),
      ...(draft.replyTo ? { replyTo: draft.replyTo } : {}),
    };
    enqueueFsOp(`c:${conversationId}`, () =>
      snapshot.text.length === 0 &&
      normalizedAtts.length === 0 &&
      !snapshot.replyTo
        ? deleteComposerDraft(spacekernel.fs, conversationId)
        : saveComposerDraft(spacekernel.fs, conversationId, snapshot),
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
        normalizeDraftAttachments(updatedDraft).length === 0 &&
        !updatedDraft.replyTo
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
    return enqueueFsOp(`f:${draft.clientMessageId}`, () =>
      saveFailedDraft(spacekernel.fs, draft),
    );
  }

  function removePersistedFailedDraftNow(clientMessageId: string): Promise<void> {
    locallyTouchedFailedIds.add(clientMessageId);
    return enqueueFsOp(`f:${clientMessageId}`, () =>
      deleteFailedDraft(spacekernel.fs, clientMessageId),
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
    if (disposed) return;
    const latestAny = messages[messages.length - 1];
    if (latestAny) {
      const wmKey = readWatermarkKey(activeSpaceHex(), conv.conversationId);
      const candidate: ReadWatermark = {
        upToMessageId: latestAny.messageId,
        upToSentAtMs: latestAny.sentAtMs,
      };
      const existingLocal = localReadWatermarks()[wmKey];
      const nextWm = pickNewerReadWatermark(existingLocal, candidate);
      if (
        nextWm &&
        (!existingLocal ||
          existingLocal.upToMessageId !== nextWm.upToMessageId ||
          existingLocal.upToSentAtMs !== nextWm.upToSentAtMs)
      ) {
        setLocalReadWatermarks((prev) => ({ ...prev, [wmKey]: nextWm }));
        enqueueFsOp("read-watermarks", () =>
          saveLocalReadWatermark(spacekernel.fs, wmKey, nextWm).then(() => {}),
        ).catch(() => {});
      }
    }
    if (conv.kind === "SpaceChannel" || conv.parentAccessBlocked) return;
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
      spacekernel.fs,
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
      listConversationMessagesPage(spacekernel.fs, conv, {
        limit: DEFAULT_MESSAGE_PAGE_LIMIT,
        selfUserHex: selfHex(),
      }),
      isPrivate
        ? readConversationReceipts(spacekernel.fs, conv).catch(() => null)
        : Promise.resolve(null),
    ]);
    if (disposed || activeSpaceHex().trim().toLowerCase() !== expectedSpaceHex) return;
    const freshItems = page.messages;
    const reactionEvents = await listReactionsForMessages(
      spacekernel.fs,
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
          failedDraftMatchesConversation(d, conv) &&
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
      const page = await listConversationMessagesPage(spacekernel.fs, conv, {
        limit: DEFAULT_MESSAGE_PAGE_LIMIT,
        cursor,
        selfUserHex: selfHex(),
      });
      if (disposed) return;
      const olderReactions = await listReactionsForMessages(
        spacekernel.fs,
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
        const currentActiveId = activeId();
        for (const c of items) {
          const root = c.rootPath.trim().replace(/\/+$/, "");
          if (!root) continue;
          if (c.kind !== "SpaceChannel") {
            desiredWatchPaths.add(root);
          }
          if (c.conversationId === currentActiveId && !isConversationBlocked(c)) {
            desiredTypingPaths.add(root);
          }
        }

        // Remove stale FS watches
        for (const [path, unwatch] of Array.from(activeFsWatches.entries())) {
          if (!desiredWatchPaths.has(path)) {
            activeFsWatches.delete(path);
            await unwatch().catch(() => {});
          }
        }
        // Register new FS watches
        for (const path of desiredWatchPaths) {
          if (disposed) return;
          if (activeFsWatches.has(path)) continue;
          try {
            const unwatch = await spacekernel.fs.watch(
              path,
              (ev) => {
                handleFsWatchEvent(ev);
              },
              { recursive: true, signal: lifecycleAbort.signal },
            );
            if (disposed) {
              await unwatch().catch(() => {});
              return;
            }
            activeFsWatches.set(path, unwatch);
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
          fs: spacekernel.fs,
          spaces: spaces(),
          listSpaceMembers: async (hex) => {
            const list = await spacekernel.members.list({ spaceHex: hex });
            const safe = Array.isArray(list) ? list : [];
            indexSpaceMemberAvatars(hex, safe);
            return safe;
          },
          defaultChannelTitle: dict().defaultChannelTitle,
        }).catch(() => []),
      ]);
      if (disposed || activeSpaceHex().trim() !== spHex) return;
      const safeMembers = Array.isArray(memberList) ? memberList : [];
      setMembers(safeMembers);
      indexSpaceMemberAvatars(spHex, safeMembers);

      const items = await listAllConversations({
        fs: spacekernel.fs,
        domainsConn,
        spaceHex: spHex,
        canWriteSpace: canWriteActiveSpace(),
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
      // Hydrate recent messages & receipts for inactive conversations so sidebar previews,
      // unread counts, and latest-activity sorting stay fresh.
      const inactiveConvs = items
        .filter((c) => c.conversationId !== nextId)
        .slice(0, 24);
      if (inactiveConvs.length > 0 && !disposed) {
        const expectedSpace = spHex.toLowerCase();
        void (async () => {
          const BATCH = 6;
          for (let i = 0; i < inactiveConvs.length; i += BATCH) {
            if (disposed || activeSpaceHex().trim().toLowerCase() !== expectedSpace) {
              return;
            }
            const slice = inactiveConvs.slice(i, i + BATCH);
            const results = await Promise.all(
              slice.map(async (c) => {
                const [page, rec] = await Promise.all([
                  listConversationMessagesPage(spacekernel.fs, c, {
                    limit: 20,
                    selfUserHex: selfHex(),
                  }).catch(() => null),
                  c.kind !== "SpaceChannel"
                    ? readConversationReceipts(spacekernel.fs, c).catch(() => null)
                    : Promise.resolve(null),
                ]);
                return { convId: c.conversationId, page, rec };
              }),
            );
            if (disposed || activeSpaceHex().trim().toLowerCase() !== expectedSpace) {
              return;
            }
            batch(() => {
              for (const item of results) {
                if (item.convId === activeId()) continue;
                if (item.page) {
                  setMessagesByConv((prev) => {
                    const existing = prev[item.convId] || [];
                    const merged =
                      loadedOlderByConv()[item.convId] || existing.length > 20
                        ? mergeConversationMessages(existing, item.page!.messages)
                        : item.page!.messages;
                    return { ...prev, [item.convId]: merged };
                  });
                }
                if (item.rec) {
                  setReceiptsByConv((prev) => ({
                    ...prev,
                    [item.convId]: item.rec!,
                  }));
                }
              }
            });
          }
        })();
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

  function clearIncrementalWatchTimers() {
    for (const timer of watchMemberTimers.values()) clearTimeout(timer);
    watchMemberTimers.clear();
    if (watchConversationsTimer) {
      clearTimeout(watchConversationsTimer);
      watchConversationsTimer = null;
    }
    for (const timer of watchConvMessageTimers.values()) clearTimeout(timer);
    watchConvMessageTimers.clear();
    for (const timer of watchConvReactionTimers.values()) clearTimeout(timer);
    watchConvReactionTimers.clear();
    for (const timer of watchConvReceiptTimers.values()) clearTimeout(timer);
    watchConvReceiptTimers.clear();
    for (const timer of watchConvMetaTimers.values()) clearTimeout(timer);
    watchConvMetaTimers.clear();
  }

  function scheduleMembersRefresh(spaceHex: string) {
    const clean = spaceHex.trim().toLowerCase();
    if (!clean || disposed || watchMemberTimers.has(clean)) return;
    const timer = setTimeout(() => {
      watchMemberTimers.delete(clean);
      if (disposed) return;
      void spacekernel.members
        .list({ spaceHex: clean })
        .then((list) => {
          if (disposed) return;
          const safe = Array.isArray(list) ? list : [];
          indexSpaceMemberAvatars(clean, safe);
          if (activeSpaceHex().trim().toLowerCase() === clean) {
            setMembers(safe);
          }
        })
        .catch(() => {});
    }, REFRESH_COALESCE_COOLDOWN_MS);
    watchMemberTimers.set(clean, timer);
  }

  function scheduleConversationsListRefresh() {
    if (disposed || !domainsConn || watchConversationsTimer) return;
    watchConversationsTimer = setTimeout(() => {
      watchConversationsTimer = null;
      if (disposed || !domainsConn) return;
      const spHex = activeSpaceHex().trim();
      if (!spHex) return;
      const existingDmSpaces = conversations().filter(
        (c): c is Extract<ConversationSummary, { kind: "Dm" }> =>
          c.kind === "Dm" && c.conversationId.startsWith("dm-space:"),
      );
      void listAllConversations({
        fs: spacekernel.fs,
        domainsConn,
        spaceHex: spHex,
        canWriteSpace: canWriteActiveSpace(),
        channelsRoot: activeChannelsRoot(),
        defaultChannelTitle: dict().defaultChannelTitle,
        dmSpaces: existingDmSpaces,
      })
        .then((items) => {
          if (disposed || activeSpaceHex().trim() !== spHex) return;
          const current = activeId();
          const validCurrent =
            current && items.some((c) => c.conversationId === current)
              ? current
              : null;
          const nextId =
            validCurrent ??
            items.find((c) => c.conversationId === "channel:general")
              ?.conversationId ??
            items[0]?.conversationId ??
            null;
          batch(() => {
            setConversations(items);
            if (nextId !== current) {
              setActiveId(nextId);
            }
          });
          syncPubsubSubscriptions(items).catch(() => {});
        })
        .catch(() => {});
    }, REFRESH_COALESCE_COOLDOWN_MS);
  }

  function scheduleConversationMessagesRefresh(conversationId: string) {
    if (disposed || watchConvMessageTimers.has(conversationId)) return;
    const timer = setTimeout(() => {
      watchConvMessageTimers.delete(conversationId);
      if (disposed) return;
      refreshMessages(conversationId, {
        scroll: conversationId === activeId() ? "follow" : "none",
      }).catch(() => {});
    }, REFRESH_COALESCE_COOLDOWN_MS);
    watchConvMessageTimers.set(conversationId, timer);
  }

  function scheduleConversationReactionsRefresh(conversationId: string) {
    if (disposed || watchConvReactionTimers.has(conversationId)) return;
    const timer = setTimeout(() => {
      watchConvReactionTimers.delete(conversationId);
      if (disposed) return;
      const expectedSpaceHex = activeSpaceHex().trim().toLowerCase();
      const conv = conversations().find((c) => c.conversationId === conversationId);
      if (!conv) return;
      const msgs = messagesByConv()[conversationId] || [];
      if (msgs.length === 0) return;
      void listReactionsForMessages(spacekernel.fs, conv, msgs)
        .then((reactionEvents) => {
          if (disposed || activeSpaceHex().trim().toLowerCase() !== expectedSpaceHex) {
            return;
          }
          setReactionsByConv((prev) => ({
            ...prev,
            [conversationId]: reactionEvents,
          }));
        })
        .catch(() => {});
    }, REFRESH_COALESCE_COOLDOWN_MS);
    watchConvReactionTimers.set(conversationId, timer);
  }

  function scheduleConversationReceiptsRefresh(conversationId: string) {
    if (disposed || watchConvReceiptTimers.has(conversationId)) return;
    const timer = setTimeout(() => {
      watchConvReceiptTimers.delete(conversationId);
      if (disposed) return;
      const expectedSpaceHex = activeSpaceHex().trim().toLowerCase();
      const conv = conversations().find((c) => c.conversationId === conversationId);
      if (!conv || conv.kind === "SpaceChannel") return;
      void readConversationReceipts(spacekernel.fs, conv)
        .then((receiptRes) => {
          if (disposed || activeSpaceHex().trim().toLowerCase() !== expectedSpaceHex) {
            return;
          }
          setReceiptsByConv((prev) => ({
            ...prev,
            [conversationId]: receiptRes,
          }));
        })
        .catch(() => {});
    }, REFRESH_COALESCE_COOLDOWN_MS);
    watchConvReceiptTimers.set(conversationId, timer);
  }

  function scheduleConversationMetaRefresh(conversationId: string) {
    if (disposed || watchConvMetaTimers.has(conversationId)) return;
    const timer = setTimeout(() => {
      watchConvMetaTimers.delete(conversationId);
      if (disposed) return;
      const expectedSpaceHex = activeSpaceHex().trim().toLowerCase();
      const conv = conversations().find((c) => c.conversationId === conversationId);
      if (!conv) return;
      void spacekernel.fs
        .readText(`${conv.rootPath}/meta.json`)
        .then((raw) => {
          if (disposed || activeSpaceHex().trim().toLowerCase() !== expectedSpaceHex) {
            return;
          }
          const meta = parseChannelMetaJson(raw);
          const nextTitle =
            typeof meta.title === "string" && meta.title.trim()
              ? meta.title.trim()
              : null;
          if (!nextTitle || nextTitle === conv.title) return;
          setConversations((prev) =>
            prev.map((c) =>
              c.conversationId === conversationId ? { ...c, title: nextTitle } : c,
            ),
          );
        })
        .catch(() => {});
    }, REFRESH_COALESCE_COOLDOWN_MS);
    watchConvMetaTimers.set(conversationId, timer);
  }

  function handleFsWatchEvent(ev: { path: string; lagged: boolean }) {
    if (disposed || !domainsConn) return;
    const action = classifyChatFsWatchEvent(ev, {
      activeSpaceHex: activeSpaceHex(),
      channelsRoot: activeChannelsRoot(),
      conversations: conversations(),
    });
    switch (action.kind) {
      case "ignore":
        return;
      case "full_refresh":
        scheduleRefresh();
        return;
      case "refresh_members":
        scheduleMembersRefresh(action.spaceHex);
        return;
      case "refresh_conversations":
        scheduleConversationsListRefresh();
        return;
      case "refresh_conversation_messages":
        setSyncGeneration((n) => n + 1);
        scheduleConversationMessagesRefresh(action.conversationId);
        return;
      case "refresh_conversation_reactions":
        scheduleConversationReactionsRefresh(action.conversationId);
        return;
      case "refresh_conversation_receipts":
        scheduleConversationReceiptsRefresh(action.conversationId);
        return;
      case "refresh_conversation_meta":
        scheduleConversationMetaRefresh(action.conversationId);
        return;
      case "bump_attachments":
        setSyncGeneration((n) => n + 1);
        return;
      case "bump_board":
        bumpBoardRefresh(action.boardId);
        return;
    }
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

  function syncComposerHeight(el?: HTMLTextAreaElement | null) {
    const target = el ?? composerInputEl;
    if (!target) return;
    target.style.height = "auto";
    target.style.height = `${Math.min(target.scrollHeight, 128)}px`;
  }

  function handleComposerInput(nextValue: string, cursorPos?: number) {
    const conv = activeConv();
    if (!conv) return;
    if (cursorPos !== undefined) {
      setComposerCursorPos(cursorPos);
    }
    setMentionDismissedKey(null);
    setMentionSelectedIdx(0);
    const ed = activeEditing();
    if (ed) {
      setEditingState({ ...ed, text: nextValue });
      return;
    }
    setConversationDraft(
      conversationDraftKey(conv),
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

  function selectMentionCandidate(candidate: MentionCandidate) {
    const conv = activeConv();
    const match = activeMentionQuery();
    if (!conv || !match) return;
    const current = composerText();
    const { text: nextText, nextCursor } = applyMentionSelection(
      current,
      match,
      candidate.insertLabel,
    );
    const mentionKey = conversationDraftKey(conv);
    let set = explicitMentionHexesByConv.get(mentionKey);
    if (!set) {
      set = new Set<string>();
      explicitMentionHexesByConv.set(mentionKey, set);
    }
    set.add(candidate.userHex);
    handleComposerInput(nextText, nextCursor);
    requestAnimationFrame(() => {
      if (composerInputEl) {
        composerInputEl.focus();
        composerInputEl.setSelectionRange(nextCursor, nextCursor);
        syncComposerHeight(composerInputEl);
      }
    });
  }

  function startReplyToMessage(msg: ConversationMessage) {
    const conv = activeConv();
    if (!conv || !canSendInActive() || msg.redacted) return;
    setEditingState(null);
    const ref = buildMessageReplyRef(msg, previewTextLabels());
    setConversationDraft(
      conversationDraftKey(conv),
      (prev) => ({ ...prev, replyTo: ref }),
      true,
    );
    requestAnimationFrame(() => composerInputEl?.focus());
  }

  function clearActiveReplyTo() {
    const conv = activeConv();
    if (!conv) return;
    setConversationDraft(
      conversationDraftKey(conv),
      (prev) => ({ ...prev, replyTo: null }),
      true,
    );
  }

  function startEditMessage(msg: ConversationMessage) {
    const conv = activeConv();
    if (!conv || !canSendInActive() || msg.content.kind !== "text" || msg.redacted) {
      return;
    }
    const initialBody = msg.content.body;
    setEditingState({
      conversationId: conv.conversationId,
      message: msg,
      text: initialBody,
      busy: false,
    });
    setComposerCursorPos(initialBody.length);
    setMentionDismissedKey(null);
    requestAnimationFrame(() => {
      if (composerInputEl) {
        composerInputEl.focus();
        composerInputEl.setSelectionRange(
          initialBody.length,
          initialBody.length,
        );
        syncComposerHeight(composerInputEl);
      }
    });
  }

  function cancelEditMessage() {
    setEditingState(null);
    setMentionDismissedKey(null);
    requestAnimationFrame(() => syncComposerHeight());
  }

  async function submitEditMessage() {
    const conv = activeConv();
    const ed = activeEditing();
    if (!conv || !ed || ed.busy) return;
    if (ed.message.content.kind !== "text") return;
    const trimmed = ed.text.trim();
    if (!trimmed && ed.message.content.attachments.length === 0) {
      return;
    }
    if (trimmed === ed.message.content.body.trim()) {
      cancelEditMessage();
      return;
    }
    setEditingState({ ...ed, busy: true });
    try {
      const explicitSet = explicitMentionHexesByConv.get(conv.conversationId);
      const mentions = extractMentionedUserHexes(
        trimmed,
        members(),
        explicitSet ? Array.from(explicitSet) : undefined,
      );
      const updated = await editConversationMessage(
        spacekernel.fs,
        conv,
        {
          targetMessage: ed.message,
          body: trimmed,
          selfUserHex: selfHex(),
          mentions,
        },
        { signal: lifecycleAbort.signal },
      );
      if (disposed) return;
      localMessageWriteSeq.set(
        conv.conversationId,
        (localMessageWriteSeq.get(conv.conversationId) ?? 0) + 1,
      );
      setMessagesByConv((prev) => ({
        ...prev,
        [conv.conversationId]: mergeConversationMessage(
          prev[conv.conversationId] || [],
          updated,
        ),
      }));
      setEditingState(null);
      setErrorMsg(null);
      requestAnimationFrame(() => syncComposerHeight());
    } catch (err) {
      if (!disposed) {
        setEditingState((cur) => (cur ? { ...cur, busy: false } : null));
        setErrorMsg(errText(err, dict().actionFailed));
      }
    }
  }

  function requestDeleteMessage(conv: ConversationSummary, msg: ConversationMessage) {
    if (msg.redacted) return;
    setDeleteConfirm({ conv, message: msg, busy: false });
  }

  async function confirmDeleteMessage() {
    const pending = deleteConfirm();
    if (!pending || pending.busy) return;
    setDeleteConfirm({ ...pending, busy: true });
    try {
      await redactConversationMessage(
        spacekernel.fs,
        pending.conv,
        {
          targetMessage: pending.message,
          selfUserHex: selfHex(),
          canManageSpace: canManageActiveSpace(),
        },
        { signal: lifecycleAbort.signal },
      );
      if (disposed) return;
      const convId = pending.conv.conversationId;
      const targetId = pending.message.messageId;
      localMessageWriteSeq.set(
        convId,
        (localMessageWriteSeq.get(convId) ?? 0) + 1,
      );
      setMessagesByConv((prev) => ({
        ...prev,
        [convId]: (prev[convId] || []).filter((m) => m.messageId !== targetId),
      }));
      if (editingState()?.message.messageId === targetId) {
        setEditingState(null);
      }
      const draftKey = conversationDraftKey(pending.conv);
      const curDraft = draftsByConv()[draftKey];
      if (curDraft?.replyTo?.messageId === targetId) {
        setConversationDraft(
          draftKey,
          (prev) => ({ ...prev, replyTo: null }),
          true,
        );
      }
      setDeleteConfirm(null);
      setErrorMsg(null);
    } catch (err) {
      if (!disposed) {
        setDeleteConfirm(null);
        setErrorMsg(errText(err, dict().actionFailed));
      }
    }
  }

  function openExternalUrl(url: string) {
    const trimmed = url.trim();
    if (!/^https?:\/\//i.test(trimmed)) return;
    spacekernel.sys.open({ url: trimmed }).catch((err) => {
      if (!disposed) {
        setErrorMsg(errText(err, dict().actionFailed));
      }
    });
  }

  function openThreadSearch() {
    setThreadSearchOpen(true);
    requestAnimationFrame(() => {
      threadSearchInputEl?.focus();
      threadSearchInputEl?.select();
    });
  }

  function closeThreadSearch() {
    setThreadSearchOpen(false);
    setThreadSearchQuery("");
    setThreadSearchIdx(0);
  }

  function jumpToSearchMatchAt(index: number, matches = threadSearchMatches()) {
    if (matches.length === 0) return;
    const wrapped = ((index % matches.length) + matches.length) % matches.length;
    setThreadSearchIdx(wrapped);
    const targetId = matches[wrapped];
    if (targetId) {
      threadApi?.scrollToMessage(targetId, false);
    }
  }

  function handleThreadSearchInput(next: string) {
    setThreadSearchQuery(next);
    const matches = findMatchingMessageIds(activeMessages(), next);
    if (matches.length > 0) {
      const latestIdx = matches.length - 1;
      setThreadSearchIdx(latestIdx);
      const targetId = matches[latestIdx];
      if (targetId) {
        threadApi?.scrollToMessage(targetId, false);
      }
    } else {
      setThreadSearchIdx(0);
    }
  }

  async function selectConversation(convId: string) {
    const prevConv = activeConv();
    const prevId = activeId();
    if (prevId && prevId !== convId) {
      flushComposerDraft(prevConv ? conversationDraftKey(prevConv) : null);
      cancelVoiceRecording();
      setEditingState(null);
    }
    setOpenPickerMsgId(null);
    setInsertMenuOpen(false);
    closeThreadSearch();
    setActiveThreadSticking(true);
    setActiveId(convId);
    setMobilePane("thread");
    syncPubsubSubscriptions(conversations()).catch(() => {});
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
        fs: spacekernel.fs,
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
        fs: spacekernel.fs,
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
        fs: spacekernel.fs,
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
            spacekernel.fs,
            { path: attPath, conversationRootPath: convRoot, maxBytes },
            { signal },
          ),
      },
      useConversationGallery: isImageFileName(att.name),
    });
  }

  function openPendingDraftPreview(
    att: Extract<DraftAttachment, { kind: "ready" | "persisted" }>,
    loadedHint?: { originalUrl?: string; width?: number; height?: number },
  ) {
    if (att.kind === "ready") {
      setPreviewState({
        target: {
          id: `draft:${att.file.name}:${att.file.bytes.byteLength}`,
          name: att.file.name,
          sizeBytes: att.file.bytes.byteLength,
          width: loadedHint?.width,
          height: loadedHint?.height,
          src: loadedHint?.originalUrl,
          inlineBytes: att.file.bytes,
        },
        useConversationGallery: false,
      });
      return;
    }
    const ref = att.ref;
    setPreviewState({
      target: {
        id: `draft:${ref.blobId ?? ref.generation}:${ref.name}:${ref.size}`,
        name: ref.name,
        sizeBytes: ref.size,
        width: loadedHint?.width,
        height: loadedHint?.height,
        src: loadedHint?.originalUrl,
        loadBytes: () => readPersistedDraftAttachmentBytes(spacekernel.fs, ref),
      },
      useConversationGallery: false,
    });
  }

  function appendPendingAttachmentFiles(
    conversationId: string,
    files: readonly ChatAttachmentFile[],
  ) {
    if (files.length === 0) return;
    let truncated = false;
    setConversationDraft(
      conversationId,
      (prev) => {
        const existing = normalizeDraftAttachments(prev);
        const added: DraftAttachment[] = files.map((file) => ({
          kind: "ready",
          file,
        }));
        const combined = [...existing, ...added];
        if (combined.length > MAX_PENDING_ATTACHMENTS) {
          truncated = true;
        }
        return withDraftAttachments(prev, combined);
      },
      true,
    );
    if (truncated) {
      setErrorMsg(dict().attachmentsLimitReached(MAX_PENDING_ATTACHMENTS));
    } else {
      setErrorMsg(null);
    }
  }

  function handleComposerPaste(e: ClipboardEvent) {
    const conv = activeConv();
    if (!conv || !canSendInActive() || sending() || activeEditing()) return;
    const items = e.clipboardData?.items;
    if (!items || items.length === 0) return;
    const pastedFiles: File[] = [];
    for (let i = 0; i < items.length; i += 1) {
      const item = items[i];
      if (!item || item.kind !== "file") continue;
      const file = item.getAsFile();
      if (file) pastedFiles.push(file);
    }
    if (pastedFiles.length === 0) return;
    e.preventDefault();
    const baseTs = Date.now();
    Promise.all(
      pastedFiles.map(async (file, idx) => {
        const mime = file.type || "";
        const rawName = (file.name || "").trim();
        const isGenericImg =
          mime.startsWith("image/") &&
          (!rawName || rawName.toLowerCase() === "image.png");
        const fileName = isGenericImg
          ? `pasted-image-${baseTs}${idx > 0 ? `-${idx + 1}` : ""}${extensionForImageMime(mime)}`
          : rawName || `pasted-file-${baseTs}-${idx + 1}.bin`;
        const buf = await file.arrayBuffer();
        return { name: fileName, bytes: new Uint8Array(buf) };
      }),
    )
      .then((loaded) => {
        if (disposed) return;
        appendPendingAttachmentFiles(conversationDraftKey(conv), loaded);
      })
      .catch(() => {});
  }

  function handleThreadDragEnter(e: DragEvent) {
    if (!canSendInActive() || sending() || activeEditing()) return;
    if (!e.dataTransfer?.types?.includes("Files")) return;
    e.preventDefault();
    dragDepth += 1;
    setDragOverThread(true);
  }

  function handleThreadDragOver(e: DragEvent) {
    if (!canSendInActive() || sending() || activeEditing()) return;
    if (!e.dataTransfer?.types?.includes("Files")) return;
    e.preventDefault();
    if (e.dataTransfer) {
      e.dataTransfer.dropEffect = "copy";
    }
  }

  function handleThreadDragLeave(e: DragEvent) {
    if (!dragOverThread()) return;
    e.preventDefault();
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) {
      setDragOverThread(false);
    }
  }

  function handleThreadDrop(e: DragEvent) {
    dragDepth = 0;
    setDragOverThread(false);
    const conv = activeConv();
    if (!conv || !canSendInActive() || sending() || activeEditing()) return;
    const dropped = e.dataTransfer?.files;
    if (!dropped || dropped.length === 0) return;
    e.preventDefault();
    const list = Array.from(dropped);
    Promise.all(
      list.map(async (file) => ({
        name: file.name || `file-${Date.now()}.bin`,
        bytes: new Uint8Array(await file.arrayBuffer()),
      })),
    )
      .then((loaded) => {
        if (disposed) return;
        appendPendingAttachmentFiles(conversationDraftKey(conv), loaded);
      })
      .catch(() => {});
  }

  async function pickAttachment() {
    const conv = activeConv();
    if (!conv) return;
    try {
      const picked = await spacekernel.portal.pick({
        kind: "file",
        source: "device",
        multiple: true,
      });
      if (!Array.isArray(picked) || picked.length === 0) return;
      const loaded: ChatAttachmentFile[] = [];
      for (const item of picked) {
        if (!item?.path) continue;
        const bytes = await spacekernel.fs.readBytes(item.path);
        if (disposed) return;
        loaded.push({ name: item.displayName, bytes });
      }
      if (loaded.length > 0) {
        appendPendingAttachmentFiles(conversationDraftKey(conv), loaded);
      }
    } catch (err) {
      setErrorMsg(errText(err, dict().actionFailed));
    }
  }

  function removePendingAttachmentAt(index: number) {
    const conv = activeConv();
    if (!conv) return;
    setConversationDraft(
      conversationDraftKey(conv),
      (prev) => {
        const list = normalizeDraftAttachments(prev);
        const next = list.filter((_, i) => i !== index);
        return withDraftAttachments(prev, next);
      },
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
    appendPendingAttachmentFiles(conversationDraftKey(conv), [recorded.file]);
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
        spacekernel.fs,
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

  function cancelActiveUpload() {
    activeSendAbort?.abort();
  }

  function computeOverallUploadPercent(files: readonly UploadFileProgressItem[]): number {
    if (files.length === 0) return 100;
    let totalBytes = 0;
    let loadedBytes = 0;
    for (const f of files) {
      totalBytes += f.totalBytes;
      loadedBytes += f.status === "done" ? f.totalBytes : f.loadedBytes;
    }
    if (totalBytes <= 0) {
      const done = files.filter((f) => f.status === "done").length;
      return Math.round((done / files.length) * 100);
    }
    return Math.min(100, Math.round((loadedBytes / totalBytes) * 100));
  }

  function snapshotNotificationContextForConv(conv: ConversationSummary) {
    const targetSpaceHex = conv.parentSpaceHex.trim().toLowerCase();
    const currentActiveHex = activeSpaceHex().trim().toLowerCase();
    const matchedSpaceMembers =
      targetSpaceHex && currentActiveHex === targetSpaceHex
        ? members().slice()
        : [];
    const parentSpaceTitle =
      spaces().find(
        (s) => s.spaceHex.trim().toLowerCase() === targetSpaceHex,
      )?.name ??
      (currentActiveHex === targetSpaceHex ? activeSpace()?.name : undefined) ??
      "";
    const self = selfHex();
    return {
      selfUserHex: self,
      senderLabel: memberDisplay(self).fullLabel,
      spaceMembers: matchedSpaceMembers,
      spaceTitle: parentSpaceTitle,
      previewLabels: previewTextLabels(),
    };
  }

  async function executeSend(
    conv: ConversationSummary,
    clientMessageId: string,
    body: string,
    attachments: readonly Extract<DraftAttachment, { kind: "ready" | "persisted" }>[],
    opts?: {
      replyTo?: MessageReplyRef | null;
      mentions?: string[];
      restoreToComposerOnCancel?: boolean;
    },
  ) {
    const notifCtx = snapshotNotificationContextForConv(conv);
    setSending(true);
    setInFlightMessageIds((prev) =>
      prev.includes(clientMessageId) ? prev : [...prev, clientMessageId],
    );
    const sendAbort = new AbortController();
    const onLifecycleAbort = () => sendAbort.abort();
    lifecycleAbort.signal.addEventListener("abort", onLifecycleAbort, {
      once: true,
    });
    activeSendAbort = sendAbort;

    if (attachments.length > 0) {
      const initialItems: UploadFileProgressItem[] = attachments.map((f) => ({
        name: draftAttachmentName(f),
        loadedBytes: 0,
        totalBytes: draftAttachmentSize(f),
        percent: 0,
        status: "queued",
      }));
      setUploadProgress({
        clientMessageId,
        files: initialItems,
        currentIndex: 0,
        overallPercent: 0,
      });
    }

    try {
      let attachmentRefs: ConversationAttachmentRef[] | undefined;
      if (attachments.length > 0) {
        const uploadedList: ConversationAttachmentRef[] = [];
        for (let i = 0; i < attachments.length; i += 1) {
          const att = attachments[i]!;
          setUploadProgress((cur) => {
            if (!cur || cur.clientMessageId !== clientMessageId) return cur;
            const nextFiles = cur.files.map((item, idx) =>
              idx === i ? { ...item, status: "uploading" as const } : item,
            );
            return {
              ...cur,
              currentIndex: i,
              files: nextFiles,
              overallPercent: computeOverallUploadPercent(nextFiles),
            };
          });
          const imageMeta =
            att.kind === "ready" && isImageFileName(att.file.name)
              ? await probeImageDimensions(att.file.bytes, att.file.name).catch(
                  () => undefined,
                )
              : undefined;
          const uploaded = await streamUploadDraftAttachment(
            spacekernel.fs,
            conv.rootPath,
            clientMessageId,
            att,
            {
              signal: sendAbort.signal,
              fileIndex: i,
              ...(imageMeta ? { imageMeta } : {}),
              onProgress: (p) => {
                if (disposed) return;
                setUploadProgress((cur) => {
                  if (!cur || cur.clientMessageId !== clientMessageId) return cur;
                  const nextFiles = cur.files.map((item, idx) =>
                    idx === i
                      ? {
                          ...item,
                          loadedBytes: p.loadedBytes,
                          totalBytes: p.totalBytes,
                          percent: p.percent,
                          status: "uploading" as const,
                        }
                      : item,
                  );
                  return {
                    ...cur,
                    currentIndex: i,
                    files: nextFiles,
                    overallPercent: computeOverallUploadPercent(nextFiles),
                  };
                });
              },
            },
          );
          uploadedList.push(uploaded);
          setUploadProgress((cur) => {
            if (!cur || cur.clientMessageId !== clientMessageId) return cur;
            const nextFiles = cur.files.map((item, idx) =>
              idx === i
                ? {
                    ...item,
                    loadedBytes: item.totalBytes,
                    percent: 100,
                    status: "done" as const,
                  }
                : item,
            );
            return {
              ...cur,
              files: nextFiles,
              overallPercent: computeOverallUploadPercent(nextFiles),
            };
          });
        }
        attachmentRefs = uploadedList;
      }
      const message = await appendConversationMessage(
        spacekernel.fs,
        conv,
        {
          clientMessageId,
          body,
          attachments: attachmentRefs,
          ...(opts?.replyTo ? { replyTo: opts.replyTo } : {}),
          ...(opts?.mentions && opts.mentions.length > 0
            ? { mentions: opts.mentions }
            : {}),
        },
        { signal: sendAbort.signal },
      );
      if (disposed) return;
      explicitMentionHexesByConv.delete(conversationDraftKey(conv));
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
      void emitChatNotificationHints(
        notificationsConn,
        {
          conv,
          message,
          ...notifCtx,
        },
        { signal: lifecycleAbort.signal },
      );
    } catch (err) {
      if (disposed) return;
      const wasUserCancelled =
        sendAbort.signal.aborted &&
        !lifecycleAbort.signal.aborted &&
        (err instanceof SpaceKernelError ? err.code === "Cancelled" : true);
      if (wasUserCancelled && opts?.restoreToComposerOnCancel) {
        const draftKey = conversationDraftKey(conv);
        const restoredDraft: ConversationDraft = {
          text: body,
          attachment: attachments[0] ?? NO_DRAFT_ATTACHMENT,
          ...(attachments.length > 0 ? { attachments: [...attachments] } : {}),
          ...(opts?.replyTo ? { replyTo: opts.replyTo } : {}),
        };
        setFailedDrafts((prev) =>
          prev.filter((d) => d.clientMessageId !== clientMessageId),
        );
        locallyTouchedDrafts.add(draftKey);
        locallyTouchedFailedIds.add(clientMessageId);
        setDraftsByConv((prev) => ({ ...prev, [draftKey]: restoredDraft }));
        // Save restored composer draft FIRST so shared attachment chunks remain
        // referenced before removing the outgoing intent record.
        await enqueueFsOp(`c:${draftKey}`, () =>
          enqueueFsOp(`f:${clientMessageId}`, async () => {
            await saveComposerDraft(spacekernel.fs, draftKey, restoredDraft);
            await deleteFailedDraft(spacekernel.fs, clientMessageId);
          }),
        ).catch(() => {});
        setErrorMsg(dict().uploadCancelled);
        return;
      }
      const msg = wasUserCancelled
        ? dict().uploadCancelled
        : errText(err, dict().actionFailed);
      const failedRecord: FailedOutgoingDraft = {
        domainHex: conversationDomainHex(conv),
        conversationId: conv.conversationId,
        clientMessageId,
        body,
        attachment: attachments[0] ?? NO_DRAFT_ATTACHMENT,
        ...(attachments.length > 0 ? { attachments: [...attachments] } : {}),
        ...(opts?.replyTo ? { replyTo: opts.replyTo } : {}),
        errorMessage: msg,
      };
      setFailedDrafts((prev) => {
        const rest = prev.filter((d) => d.clientMessageId !== clientMessageId);
        return [...rest, failedRecord];
      });
      persistFailedDraftNow(failedRecord).catch(() => {});
    } finally {
      lifecycleAbort.signal.removeEventListener("abort", onLifecycleAbort);
      if (activeSendAbort === sendAbort) {
        activeSendAbort = null;
      }
      setUploadProgress((cur) =>
        cur && cur.clientMessageId === clientMessageId ? null : cur,
      );
      setInFlightMessageIds((prev) =>
        prev.filter((id) => id !== clientMessageId),
      );
      setSending(false);
    }
  }

  async function submitComposer() {
    const conv = activeConv();
    if (!conv || !canSendInActive() || sending()) return;
    if (activeEditing()) {
      await submitEditMessage();
      return;
    }
    const draftKey = conversationDraftKey(conv);
    const draft = draftsByConv()[draftKey] ?? EMPTY_CONVERSATION_DRAFT;
    const allAtts = normalizeDraftAttachments(draft);
    const firstCorrupt = allAtts.find(
      (a): a is Extract<DraftAttachment, { kind: "corrupt" }> =>
        a.kind === "corrupt",
    );
    if (firstCorrupt) {
      setErrorMsg(dict().draftAttachmentCorrupt(firstCorrupt.name));
      return;
    }
    const body = draft.text.trim();
    const sendableAtts = allAtts.filter(
      (a): a is Extract<DraftAttachment, { kind: "ready" | "persisted" }> =>
        a.kind === "ready" || a.kind === "persisted",
    );
    if (!body && sendableAtts.length === 0) return;

    const clientMessageId = generateClientMessageId();
    const existingTimer = draftDebounceTimers.get(draftKey);
    if (existingTimer) {
      clearTimeout(existingTimer);
      draftDebounceTimers.delete(draftKey);
    }
    const replyTo = draft.replyTo ?? null;
    const explicitSet = explicitMentionHexesByConv.get(draftKey);
    const mentions = extractMentionedUserHexes(
      body,
      members(),
      explicitSet ? Array.from(explicitSet) : undefined,
    );
    const outgoingIntent: FailedOutgoingDraft = {
      domainHex: conversationDomainHex(conv),
      conversationId: conv.conversationId,
      clientMessageId,
      body,
      attachment: allAtts[0] ?? NO_DRAFT_ATTACHMENT,
      ...(allAtts.length > 0 ? { attachments: allAtts } : {}),
      ...(replyTo ? { replyTo } : {}),
      errorMessage: "",
    };

    // Persist the durable outgoing intent (with its stable idempotent clientMessageId)
    // BEFORE removing the persisted composer draft or dispatching the RPC.
    setSending(true);
    setInFlightMessageIds((prev) =>
      prev.includes(clientMessageId) ? prev : [...prev, clientMessageId],
    );
    locallyTouchedDrafts.add(draftKey);
    locallyTouchedFailedIds.add(clientMessageId);
    try {
      await enqueueFsOp(`c:${draftKey}`, () =>
        enqueueFsOp(`f:${clientMessageId}`, () =>
          commitOutgoingSendIntent(spacekernel.fs, outgoingIntent),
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
      if (!(draftKey in prev)) return prev;
      const copy = { ...prev };
      delete copy[draftKey];
      return copy;
    });
    await executeSend(conv, clientMessageId, body, sendableAtts, {
      replyTo,
      mentions,
      restoreToComposerOnCancel: true,
    });
  }

  async function retryDraft(draft: FailedOutgoingDraft) {
    const allAtts = normalizeDraftAttachments(draft);
    const firstCorrupt = allAtts.find(
      (a): a is Extract<DraftAttachment, { kind: "corrupt" }> =>
        a.kind === "corrupt",
    );
    if (firstCorrupt) {
      setErrorMsg(dict().draftAttachmentCorrupt(firstCorrupt.name));
      return;
    }
    const conv = conversations().find((c) =>
      failedDraftMatchesConversation(draft, c),
    );
    if (!conv || sending()) return;
    const sendableAtts = allAtts.filter(
      (a): a is Extract<DraftAttachment, { kind: "ready" | "persisted" }> =>
        a.kind === "ready" || a.kind === "persisted",
    );
    const mentions = extractMentionedUserHexes(draft.body, members());
    await executeSend(conv, draft.clientMessageId, draft.body, sendableAtts, {
      replyTo: draft.replyTo ?? null,
      mentions,
      restoreToComposerOnCancel: false,
    });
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
      fs: spacekernel.fs,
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
    const notifCtx = snapshotNotificationContextForConv(conv);
    setCreateModal({ ...modal, busy: true });
    try {
      const boardId = generateBoardId();
      const clientMessageId = generateClientMessageId();
      const message = await appendConversationMessage(
        spacekernel.fs,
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
      void emitChatNotificationHints(
        notificationsConn,
        {
          conv,
          message,
          ...notifCtx,
        },
        { signal: lifecycleAbort.signal },
      );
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
        spacekernel.fs,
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
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "f") {
        if (activeConv()) {
          e.preventDefault();
          openThreadSearch();
          return;
        }
      }
      if (e.key === "Escape") {
        if (openPickerMsgId()) setOpenPickerMsgId(null);
        if (insertMenuOpen()) setInsertMenuOpen(false);
        if (createModal().kind !== "none") {
          setCreateModal({ kind: "none" });
          return;
        }
        if (deleteConfirm()) {
          setDeleteConfirm(null);
          return;
        }
        if (threadSearchOpen()) {
          closeThreadSearch();
          return;
        }
        if (activeEditing()) {
          cancelEditMessage();
          return;
        }
        if (activeReplyTo()) {
          clearActiveReplyTo();
        }
      }
    };
    window.addEventListener("pagehide", handlePageHide);
    document.addEventListener("click", handleDocumentClick);
    document.addEventListener("keydown", handleDocumentKeyDown);

    spacekernel
      .ready()
      .then(async () => {
        if (disposed) return;
        fsReady = true;
        const [dConn, pConn, nConn, persisted, watermarks, spaceList] =
          await Promise.all([
            spacekernel.connect(
              "kernel.domains.children.manage@1",
              "1",
            ) as Promise<DomainsServiceConnection>,
            spacekernel.connect(
              "kernel.pubsub@1",
              "1",
            ) as unknown as Promise<PubsubServiceConnection>,
            spacekernel
              .connect("kernel.notifications.hint@1", "1")
              .catch(() => null),
            loadAllPersistedDrafts(spacekernel.fs).catch(() => ({
              composerByConv: {},
              failedDrafts: [],
            })),
            loadLocalReadWatermarks(spacekernel.fs).catch(
              () => ({}) as Record<string, ReadWatermark>,
            ),
            spacekernel.spaces.list().catch(() => [] as SpaceStatusSummary[]),
          ]);
        if (disposed) {
          dConn.close().catch(() => {});
          pConn.close().catch(() => {});
          nConn?.close().catch(() => {});
          return;
        }
        setLocalReadWatermarks((prev) => ({ ...watermarks, ...prev }));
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
        notificationsConn = nConn;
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
      cancelActiveUpload();
      activeBoardModal()?.adapter.dispose();
      liveBarsRo?.disconnect();
      liveBarsRo = null;
      disposed = true;
      lifecycleAbort.abort();
      avatarHydrator.dispose();
      avatarLoader.dispose();
      window.removeEventListener("pagehide", handlePageHide);
      document.removeEventListener("click", handleDocumentClick);
      document.removeEventListener("keydown", handleDocumentKeyDown);
      if (refreshTimer) clearTimeout(refreshTimer);
      clearIncrementalWatchTimers();
      if (typingCleanupTimer) clearInterval(typingCleanupTimer);
      for (const unwatch of activeFsWatches.values()) {
        void unwatch().catch(() => {});
      }
      activeFsWatches.clear();
      activeTypingSubs.clear();
      offSpacesList();
      offPubsubEvent?.();
      domainsConn?.close().catch(() => {});
      pubsubConn?.close().catch(() => {});
      notificationsConn?.close().catch(() => {});
      domainsConn = null;
      pubsubConn = null;
      notificationsConn = null;
    });
  });

  function switchChatSpace(spaceHex: string) {
    if (spaceHex.toLowerCase() === activeSpaceHex().toLowerCase()) return;
    clearIncrementalWatchTimers();
    flushAllPendingComposerDrafts();
    cancelVoiceRecording();
    cancelActiveUpload();
    setOpenPickerMsgId(null);
    setInsertMenuOpen(false);
    setEditingState(null);
    setDeleteConfirm(null);
    closeThreadSearch();
    setSidebarQuery("");
    setActiveThreadSticking(true);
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

        <div class="sidebar-search-wrap">
          <div class="sidebar-search-box">
            <SearchIcon size={13} class="sidebar-search-icon" />
            <input
              type="search"
              class="sidebar-search-input"
              data-testid="sidebar-search-input"
              placeholder={dict().filterConversationsPlaceholder}
              aria-label={dict().filterConversationsPlaceholder}
              value={sidebarQuery()}
              onInput={(e) => setSidebarQuery(e.currentTarget.value)}
            />
            <Show when={sidebarQuery().length > 0}>
              <button
                type="button"
                class="sidebar-search-clear"
                aria-label={dict().dismiss}
                onClick={() => setSidebarQuery("")}
              >
                <XIcon size={12} />
              </button>
            </Show>
          </div>
        </div>

        <div class="chat-sidebar-scroll">
          <Show
            when={
              !sidebarQuery().trim() || totalFilteredConversations() > 0
            }
            fallback={
              <div class="sidebar-empty-filter" data-testid="sidebar-no-matches">
                {dict().noMatchingConversations}
              </div>
            }
          >
            <Show
              when={
                !sidebarQuery().trim() || filteredGrouped().channels.length > 0
              }
            >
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
                <For each={filteredGrouped().channels}>
                  {(conv) => {
                    const act = () => activityByConv()[conv.conversationId];
                    const hasDraft = () =>
                      activeId() !== conv.conversationId &&
                      conversationHasDraft(conv);
                    const unread = () =>
                      activeId() === conv.conversationId
                        ? 0
                        : (act()?.unreadCount ?? 0);
                    const timeLabel = () => {
                      const ts = act()?.lastActivityAtMs ?? 0;
                      return ts > 0 && act()?.lastMessageId
                        ? formatConversationListTime(ts, Date.now(), locale(), {
                            yesterday: dict().yesterday,
                          })
                        : "";
                    };
                    return (
                      <button
                        type="button"
                        class={`ns-list-item conv-item${activeId() === conv.conversationId ? " active" : ""}${unread() > 0 ? " has-unread" : ""}`}
                        data-conv-id={conv.conversationId}
                        onClick={() => {
                          selectConversation(conv.conversationId).catch(() => {});
                        }}
                      >
                        <span class="conv-glyph">#</span>
                        <span class="conv-item-body">
                          <span class="conv-item-top">
                            <span class="conv-item-title ns-truncate">
                              {displayTitle(conv).replace(/^#/, "")}
                            </span>
                            <Show when={timeLabel()}>
                              <span class="conv-item-time">{timeLabel()}</span>
                            </Show>
                          </span>
                          <Show
                            when={
                              Boolean(act()?.lastMessagePreview) ||
                              hasDraft() ||
                              unread() > 0
                            }
                          >
                            <span class="conv-item-sub">
                              <span class="conv-item-preview ns-truncate">
                                {act()?.lastMessagePreview || ""}
                              </span>
                              <span class="conv-item-badges">
                                <Show when={hasDraft()}>
                                  <span class="ns-pill conv-draft-pill">
                                    {dict().draftBadge}
                                  </span>
                                </Show>
                                <Show when={unread() > 0}>
                                  <span
                                    class="conv-unread-badge"
                                    data-testid="conv-unread-badge"
                                    aria-label={dict().unreadMessagesAria(unread())}
                                  >
                                    {unread() > 99 ? "99+" : unread()}
                                  </span>
                                </Show>
                              </span>
                            </span>
                          </Show>
                        </span>
                      </button>
                    );
                  }}
                </For>
              </div>
            </Show>

            <Show
              when={
                (!sidebarQuery().trim() &&
                  (otherMembers().length > 0 || grouped().dms.length > 0)) ||
                filteredGrouped().dms.length > 0
              }
            >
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
                <For each={filteredGrouped().dms}>
                  {(conv) => {
                    const act = () => activityByConv()[conv.conversationId];
                    const hasDraft = () =>
                      activeId() !== conv.conversationId &&
                      conversationHasDraft(conv);
                    const unread = () =>
                      activeId() === conv.conversationId
                        ? 0
                        : (act()?.unreadCount ?? 0);
                    const timeLabel = () => {
                      const ts = act()?.lastActivityAtMs ?? 0;
                      return ts > 0 && act()?.lastMessageId
                        ? formatConversationListTime(ts, Date.now(), locale(), {
                            yesterday: dict().yesterday,
                          })
                        : "";
                    };
                    return (
                      <button
                        type="button"
                        class={`ns-list-item conv-item${activeId() === conv.conversationId ? " active" : ""}${unread() > 0 ? " has-unread" : ""}`}
                        data-conv-id={conv.conversationId}
                        onClick={() => {
                          selectConversation(conv.conversationId).catch(() => {});
                        }}
                      >
                        <Show
                          when={dmPeerHex(conv)}
                          fallback={<span class="conv-glyph">@</span>}
                        >
                          {(peer) => (
                            <MemberAvatar
                              userHex={peer()}
                              name={displayTitle(conv)}
                              src={memberAvatarUrl(peer(), conv.parentSpaceHex)}
                              size={24}
                            />
                          )}
                        </Show>
                        <span class="conv-item-body">
                          <span class="conv-item-top">
                            <span class="conv-item-title ns-truncate">
                              {displayTitle(conv)}
                            </span>
                            <Show when={timeLabel()}>
                              <span class="conv-item-time">{timeLabel()}</span>
                            </Show>
                          </span>
                          <Show
                            when={
                              Boolean(act()?.lastMessagePreview) ||
                              hasDraft() ||
                              unread() > 0 ||
                              conv.parentAccessBlocked
                            }
                          >
                            <span class="conv-item-sub">
                              <span class="conv-item-preview ns-truncate">
                                {act()?.lastMessagePreview || ""}
                              </span>
                              <span class="conv-item-badges">
                                <Show when={hasDraft()}>
                                  <span class="ns-pill conv-draft-pill">
                                    {dict().draftBadge}
                                  </span>
                                </Show>
                                <Show when={unread() > 0}>
                                  <span
                                    class="conv-unread-badge"
                                    data-testid="conv-unread-badge"
                                    aria-label={dict().unreadMessagesAria(unread())}
                                  >
                                    {unread() > 99 ? "99+" : unread()}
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
                            </span>
                          </Show>
                        </span>
                      </button>
                    );
                  }}
                </For>
              </div>
            </Show>

            <Show
              when={
                (!sidebarQuery().trim() &&
                  ((canManageActiveSpace() && otherMembers().length > 0) ||
                    grouped().groups.length > 0)) ||
                filteredGrouped().groups.length > 0
              }
            >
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
                <For each={filteredGrouped().groups}>
                  {(conv) => {
                    const act = () => activityByConv()[conv.conversationId];
                    const hasDraft = () =>
                      activeId() !== conv.conversationId &&
                      conversationHasDraft(conv);
                    const unread = () =>
                      activeId() === conv.conversationId
                        ? 0
                        : (act()?.unreadCount ?? 0);
                    const timeLabel = () => {
                      const ts = act()?.lastActivityAtMs ?? 0;
                      return ts > 0 && act()?.lastMessageId
                        ? formatConversationListTime(ts, Date.now(), locale(), {
                            yesterday: dict().yesterday,
                          })
                        : "";
                    };
                    return (
                      <button
                        type="button"
                        class={`ns-list-item conv-item${activeId() === conv.conversationId ? " active" : ""}${unread() > 0 ? " has-unread" : ""}`}
                        data-conv-id={conv.conversationId}
                        onClick={() => {
                          selectConversation(conv.conversationId).catch(() => {});
                        }}
                      >
                        <span class="conv-glyph">G</span>
                        <span class="conv-item-body">
                          <span class="conv-item-top">
                            <span class="conv-item-title ns-truncate">
                              {displayTitle(conv)}
                            </span>
                            <Show
                              when={timeLabel()}
                              fallback={
                                <span
                                  class="conv-member-count"
                                  title={dict().groupKindLabel(
                                    (conv.participantUserHexes || []).length,
                                  )}
                                  aria-label={dict().groupKindLabel(
                                    (conv.participantUserHexes || []).length,
                                  )}
                                >
                                  <UsersIcon size={11} />
                                  <span>
                                    {String((conv.participantUserHexes || []).length)}
                                  </span>
                                </span>
                              }
                            >
                              <span class="conv-item-time">{timeLabel()}</span>
                            </Show>
                          </span>
                          <Show
                            when={
                              Boolean(act()?.lastMessagePreview) ||
                              hasDraft() ||
                              unread() > 0
                            }
                          >
                            <span class="conv-item-sub">
                              <span class="conv-item-preview ns-truncate">
                                {act()?.lastMessagePreview || ""}
                              </span>
                              <span class="conv-item-badges">
                                <Show when={hasDraft()}>
                                  <span class="ns-pill conv-draft-pill">
                                    {dict().draftBadge}
                                  </span>
                                </Show>
                                <Show when={unread() > 0}>
                                  <span
                                    class="conv-unread-badge"
                                    data-testid="conv-unread-badge"
                                    aria-label={dict().unreadMessagesAria(unread())}
                                  >
                                    {unread() > 99 ? "99+" : unread()}
                                  </span>
                                </Show>
                              </span>
                            </span>
                          </Show>
                        </span>
                      </button>
                    );
                  }}
                </For>
              </div>
            </Show>
          </Show>
        </div>
      </aside>

      <main
        class={`chat-thread${dragOverThread() ? " drag-over" : ""}`}
        onDragEnter={handleThreadDragEnter}
        onDragOver={handleThreadDragOver}
        onDragLeave={handleThreadDragLeave}
        onDrop={handleThreadDrop}
      >
        <Show when={dragOverThread()}>
          <div class="thread-drop-overlay" data-testid="thread-drop-overlay">
            <div class="thread-drop-card">{dict().dropFilesHint}</div>
          </div>
        </Show>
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
                <div class="thread-header-actions">
                  <button
                    type="button"
                    class={`ns-icon-btn${threadSearchOpen() ? " active" : ""}`}
                    data-testid="thread-search-toggle-btn"
                    title={dict().searchMessages}
                    aria-label={dict().searchMessages}
                    aria-pressed={threadSearchOpen()}
                    onClick={() => {
                      if (threadSearchOpen()) closeThreadSearch();
                      else openThreadSearch();
                    }}
                  >
                    <SearchIcon size={15} />
                  </button>
                  <Show
                    when={
                      conv().kind === "Dm" &&
                      canManageActiveSpace() &&
                      otherMembers().length > 1
                    }
                  >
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
              </div>

              <Show when={threadSearchOpen()}>
                <div class="thread-search-bar" data-testid="thread-search-bar">
                  <SearchIcon size={14} class="thread-search-icon" />
                  <input
                    ref={threadSearchInputEl}
                    type="search"
                    class="thread-search-input"
                    data-testid="thread-search-input"
                    placeholder={dict().searchMessagesPlaceholder}
                    aria-label={dict().searchMessagesPlaceholder}
                    value={threadSearchQuery()}
                    onInput={(e) => handleThreadSearchInput(e.currentTarget.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        jumpToSearchMatchAt(
                          threadSearchIdx() + (e.shiftKey ? -1 : 1),
                        );
                      } else if (e.key === "Escape") {
                        e.preventDefault();
                        closeThreadSearch();
                      }
                    }}
                  />
                  <Show when={threadSearchQuery().trim().length > 0}>
                    <span
                      class="thread-search-count"
                      data-testid="thread-search-count"
                    >
                      {threadSearchMatches().length > 0
                        ? dict().searchMatchCount(
                            Math.min(
                              threadSearchIdx() + 1,
                              threadSearchMatches().length,
                            ),
                            threadSearchMatches().length,
                          )
                        : dict().searchNoMatches}
                    </span>
                  </Show>
                  <button
                    type="button"
                    class="ns-icon-btn thread-search-nav-btn"
                    data-testid="thread-search-prev-btn"
                    title={dict().searchPrevMatch}
                    aria-label={dict().searchPrevMatch}
                    disabled={threadSearchMatches().length === 0}
                    onClick={() => jumpToSearchMatchAt(threadSearchIdx() - 1)}
                  >
                    <ArrowUpIcon size={14} />
                  </button>
                  <button
                    type="button"
                    class="ns-icon-btn thread-search-nav-btn"
                    data-testid="thread-search-next-btn"
                    title={dict().searchNextMatch}
                    aria-label={dict().searchNextMatch}
                    disabled={threadSearchMatches().length === 0}
                    onClick={() => jumpToSearchMatchAt(threadSearchIdx() + 1)}
                  >
                    <ArrowDownIcon size={14} />
                  </button>
                  <button
                    type="button"
                    class="ns-icon-btn thread-search-nav-btn"
                    data-testid="thread-search-close-btn"
                    title={dict().closeSearch}
                    aria-label={dict().closeSearch}
                    onClick={closeThreadSearch}
                  >
                    <XIcon size={14} />
                  </button>
                </div>
              </Show>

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
                    canManageSpace={canManageActiveSpace}
                    hasOlderMessages={activeHasOlderMessages}
                    loadingOlderMessages={activeLoadingOlderMessages}
                    openPickerMsgId={openPickerMsgId}
                    isDark={() => env().isDark}
                    locale={locale}
                    knownMentions={knownMentions}
                    searchQuery={threadSearchQuery}
                    activeSearchMatchMsgId={activeSearchMatchMsgId}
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
                    onReplyMessage={(targetMsg) => {
                      startReplyToMessage(targetMsg);
                    }}
                    onEditMessage={(targetMsg) => {
                      startEditMessage(targetMsg);
                    }}
                    onDeleteMessage={(targetConv, targetMsg) => {
                      requestDeleteMessage(targetConv, targetMsg);
                    }}
                    onOpenExternalUrl={(url) => {
                      openExternalUrl(url);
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
                    onStickStateChange={(sticking) => {
                      setActiveThreadSticking(sticking);
                      if (sticking) {
                        maybeMarkConversationRead(conv(), activeMessages());
                      }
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
                <Show when={mentionCandidates().length > 0}>
                  <div
                    class="mention-popover"
                    data-testid="mention-popover"
                    role="listbox"
                    aria-label={dict().mentionMembersLabel}
                  >
                    <For each={mentionCandidates()}>
                      {(cand, idx) => (
                        <button
                          type="button"
                          role="option"
                          class={`mention-option${idx() === clampedMentionIdx() ? " active" : ""}`}
                          data-testid="mention-option"
                          aria-selected={idx() === clampedMentionIdx()}
                          onMouseDown={(e) => {
                            e.preventDefault();
                            selectMentionCandidate(cand);
                          }}
                        >
                          <MemberAvatar
                            userHex={cand.userHex}
                            name={cand.displayName}
                            src={memberAvatarUrl(cand.userHex, conv().parentSpaceHex)}
                            size={22}
                          />
                          <span class="mention-option-info">
                            <span class="mention-option-name ns-truncate">
                              {cand.insertLabel}
                            </span>
                            <span class="mention-option-fp ns-mono">
                              {cand.shortHex}
                            </span>
                          </span>
                          <span class="ns-pill">
                            {dict().roleLabels[cand.role] || cand.role}
                          </span>
                        </button>
                      )}
                    </For>
                  </div>
                </Show>

                <Show when={activeEditing()}>
                  {(ed) => (
                    <div
                      class="composer-context-banner editing"
                      data-testid="composer-edit-banner"
                    >
                      <EditIcon size={14} class="composer-context-icon" />
                      <div class="composer-context-copy">
                        <span class="composer-context-title">
                          {dict().editingMessage}
                        </span>
                        <span class="composer-context-excerpt ns-truncate">
                          {formatMessagePreviewText(
                            ed().message,
                            previewTextLabels(),
                            90,
                          )}
                        </span>
                      </div>
                      <button
                        type="button"
                        class="chat-banner-dismiss"
                        data-testid="cancel-edit-btn"
                        title={dict().cancel}
                        aria-label={dict().cancel}
                        onClick={cancelEditMessage}
                      >
                        <XIcon size={14} />
                      </button>
                    </div>
                  )}
                </Show>

                <Show when={activeReplyTo()}>
                  {(reply) => {
                    const replyAuthor = () => {
                      const hex = reply().authorUserHex.trim().toLowerCase();
                      return selfHex() && hex === selfHex()
                        ? dict().you
                        : memberDisplay(hex).fullLabel;
                    };
                    return (
                      <div
                        class="composer-context-banner replying"
                        data-testid="composer-reply-banner"
                      >
                        <CornerUpLeftIcon size={14} class="composer-context-icon" />
                        <div class="composer-context-copy">
                          <span class="composer-context-title">
                            {dict().replyingTo(replyAuthor())}
                          </span>
                          <span class="composer-context-excerpt ns-truncate">
                            {reply().excerpt || "…"}
                          </span>
                        </div>
                        <button
                          type="button"
                          class="chat-banner-dismiss"
                          data-testid="cancel-reply-btn"
                          title={dict().cancel}
                          aria-label={dict().cancel}
                          onClick={clearActiveReplyTo}
                        >
                          <XIcon size={14} />
                        </button>
                      </div>
                    );
                  }}
                </Show>

                <Show when={uploadProgress()}>
                  {(prog) => {
                    const currentFile = () =>
                      prog().files[prog().currentIndex] ?? prog().files[0];
                    const doneCount = () =>
                      prog().files.filter((f) => f.status === "done").length;
                    return (
                      <div
                        class="upload-progress-banner"
                        data-testid="upload-progress-bar"
                      >
                        <div class="upload-progress-top">
                          <span class="upload-progress-label ns-truncate">
                            {dict().uploadingFiles(
                              Math.min(doneCount() + 1, prog().files.length),
                              prog().files.length,
                            )}
                            {currentFile() ? ` · ${currentFile()!.name}` : ""}
                          </span>
                          <span class="upload-progress-pct ns-mono">
                            {`${prog().overallPercent}%`}
                          </span>
                          <button
                            type="button"
                            class="ns-btn ns-btn-text upload-cancel-btn"
                            data-testid="cancel-upload-btn"
                            onClick={cancelActiveUpload}
                          >
                            {dict().cancelUpload}
                          </button>
                        </div>
                        <div
                          class="upload-progress-track"
                          role="progressbar"
                          aria-valuemin={0}
                          aria-valuemax={100}
                          aria-valuenow={prog().overallPercent}
                        >
                          <div
                            class="upload-progress-fill"
                            style={{ width: `${prog().overallPercent}%` }}
                          />
                        </div>
                      </div>
                    );
                  }}
                </Show>

                <Show when={pendingAttachments().length > 0}>
                  <div
                    class={`pending-att-queue${pendingAttachments().length > 1 ? " multi" : ""}`}
                    data-testid="pending-attachments-queue"
                  >
                    <For each={pendingAttachments()}>
                      {(attItem, idx) => (
                        <Show
                          when={
                            attItem.kind === "ready" || attItem.kind === "persisted"
                              ? attItem
                              : null
                          }
                          fallback={
                            <div class="pending-att-bar">
                              <span class="ns-pill ns-pill-warn">
                                {attItem.kind === "corrupt" && attItem.name
                                  ? `${attItem.name} · ${dict().draftAttachmentCorruptShort}`
                                  : dict().draftAttachmentCorruptShort}
                              </span>
                              <button
                                type="button"
                                class="ns-btn ns-btn-text"
                                onClick={() => removePendingAttachmentAt(idx())}
                              >
                                {dict().removeAttachment}
                              </button>
                            </div>
                          }
                        >
                          {(att) => {
                            const attName = () => draftAttachmentName(att());
                            const attSize = () => draftAttachmentSize(att());
                            const attInlineBytes = () => {
                              const cur = att();
                              return cur.kind === "ready" ? cur.file.bytes : undefined;
                            };
                            const attLoadBytes = () => {
                              const cur = att();
                              return cur.kind === "persisted"
                                ? () =>
                                    readPersistedDraftAttachmentBytes(
                                      spacekernel.fs,
                                      cur.ref,
                                    )
                                : undefined;
                            };
                            const attCacheKey = () => {
                              const cur = att();
                              return cur.kind === "persisted"
                                ? `draft:${cur.ref.blobId ?? cur.ref.generation}:${cur.ref.name}:${cur.ref.size}`
                                : `draft:${idx()}:${cur.file.name}:${cur.file.bytes.byteLength}`;
                            };
                            return (
                              <Show
                                when={isAudioFileName(attName())}
                                fallback={
                                  <Show
                                    when={isImageFileName(attName())}
                                    fallback={
                                      <div class="pending-att-bar">
                                        <FileAttachmentCard
                                          fileName={attName()}
                                          sizeBytes={attSize()}
                                          previewMode={true}
                                          onPreview={() =>
                                            openPendingDraftPreview(att())
                                          }
                                          onDiscard={() =>
                                            removePendingAttachmentAt(idx())
                                          }
                                          labels={fileCardLabels()}
                                        />
                                      </div>
                                    }
                                  >
                                    <div class="pending-att-bar">
                                      <ImageCard
                                        cacheKey={attCacheKey()}
                                        fileName={attName()}
                                        sizeBytes={attSize()}
                                        inlineBytes={attInlineBytes()}
                                        loadBytes={attLoadBytes()}
                                        previewMode={true}
                                        onOpen={(hint) =>
                                          openPendingDraftPreview(att(), hint)
                                        }
                                        onDiscard={() =>
                                          removePendingAttachmentAt(idx())
                                        }
                                        labels={imageLabels()}
                                      />
                                    </div>
                                  </Show>
                                }
                              >
                                <div
                                  class="voice-preview-tray"
                                  data-testid="voice-preview-tray"
                                >
                                  <div class="voice-preview-label">
                                    <span>
                                      {isVoiceMessageFileName(attName())
                                        ? dict().voicePreviewLabel
                                        : dict().audioPreviewLabel}
                                    </span>
                                    <Show
                                      when={attName()
                                        .toLowerCase()
                                        .endsWith(".wav")}
                                    >
                                      <span class="ns-mono">
                                        {dict().voiceFormatTag}
                                      </span>
                                    </Show>
                                  </div>
                                  <AudioCard
                                    fileName={attName()}
                                    sizeBytes={attSize()}
                                    inlineBytes={attInlineBytes()}
                                    loadBytes={attLoadBytes()}
                                    previewMode={true}
                                    onDiscard={() =>
                                      removePendingAttachmentAt(idx())
                                    }
                                    labels={audioLabels()}
                                  />
                                </div>
                              </Show>
                            );
                          }}
                        </Show>
                      )}
                    </For>
                  </div>
                </Show>

                <Show
                  when={recording()}
                  fallback={
                    <div
                      class={`composer-bar${activeEditing() ? " editing" : ""}`}
                    >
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
                              disabled={
                                !canSendInActive() ||
                                sending() ||
                                Boolean(activeEditing())
                              }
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
                              disabled={
                                !canSendInActive() ||
                                sending() ||
                                Boolean(activeEditing())
                              }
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
                              disabled={
                                !canSendInActive() ||
                                sending() ||
                                Boolean(activeEditing())
                              }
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
                          disabled={
                            !canSendInActive() ||
                            sending() ||
                            Boolean(activeEditing())
                          }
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
                        ref={composerInputEl}
                        id="composerInput"
                        class="composer-input"
                        rows={1}
                        placeholder={dict().composerPlaceholder}
                        disabled={
                          !canSendInActive() ||
                          sending() ||
                          Boolean(activeEditing()?.busy)
                        }
                        value={composerText()}
                        onInput={(e) => {
                          const el = e.currentTarget;
                          syncComposerHeight(el);
                          handleComposerInput(
                            el.value,
                            el.selectionStart ?? el.value.length,
                          );
                        }}
                        onClick={(e) => {
                          setComposerCursorPos(
                            e.currentTarget.selectionStart ??
                              e.currentTarget.value.length,
                          );
                        }}
                        onKeyUp={(e) => {
                          if (
                            e.key !== "ArrowUp" &&
                            e.key !== "ArrowDown" &&
                            e.key !== "Enter" &&
                            e.key !== "Tab" &&
                            e.key !== "Escape"
                          ) {
                            setComposerCursorPos(
                              e.currentTarget.selectionStart ??
                                e.currentTarget.value.length,
                            );
                          }
                        }}
                        onPaste={handleComposerPaste}
                        onKeyDown={(e) => {
                          const cands = mentionCandidates();
                          const activeQ = activeMentionQuery();
                          if (cands.length > 0 && activeQ && !e.isComposing) {
                            if (e.key === "ArrowDown") {
                              e.preventDefault();
                              setMentionSelectedIdx(
                                (cur) => (cur + 1) % cands.length,
                              );
                              return;
                            }
                            if (e.key === "ArrowUp") {
                              e.preventDefault();
                              setMentionSelectedIdx(
                                (cur) => (cur - 1 + cands.length) % cands.length,
                              );
                              return;
                            }
                            if (e.key === "Enter" || e.key === "Tab") {
                              e.preventDefault();
                              const chosen = cands[clampedMentionIdx()];
                              if (chosen) selectMentionCandidate(chosen);
                              return;
                            }
                            if (e.key === "Escape") {
                              e.preventDefault();
                              e.stopPropagation();
                              setMentionDismissedKey(
                                `${activeQ.start}:${activeQ.query}`,
                              );
                              return;
                            }
                          }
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
                        title={
                          activeEditing()
                            ? dict().saveEdit
                            : sending()
                              ? dict().sending
                              : dict().send
                        }
                        aria-label={
                          activeEditing()
                            ? dict().saveEdit
                            : sending()
                              ? dict().sending
                              : dict().send
                        }
                        disabled={(() => {
                          if (!canSendInActive() || sending()) return true;
                          const ed = activeEditing();
                          if (ed) {
                            if (ed.busy) return true;
                            const hasAtts =
                              ed.message.content.kind === "text" &&
                              ed.message.content.attachments.length > 0;
                            return !ed.text.trim() && !hasAtts;
                          }
                          return (
                            !composerText().trim() &&
                            readyPendingAttachments().length === 0
                          );
                        })()}
                        onClick={() => {
                          submitComposer().catch(() => {});
                        }}
                      >
                        <Show
                          when={activeEditing()}
                          fallback={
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
                          }
                        >
                          <CheckIcon size={16} />
                        </Show>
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
        mode="confirm"
        open={Boolean(deleteConfirm())}
        destructive={true}
        title={dict().deleteMessageTitle}
        body={(() => {
          const pending = deleteConfirm();
          if (!pending) return dict().deleteMessageBody;
          const excerpt = formatMessagePreviewText(
            pending.message,
            previewTextLabels(),
            80,
          );
          return excerpt
            ? `${dict().deleteMessageBody}\n\n“${excerpt}”`
            : dict().deleteMessageBody;
        })()}
        confirmLabel={dict().deleteMessageConfirm}
        cancelLabel={dict().cancel}
        onResult={(confirmed) => {
          if (confirmed) {
            confirmDeleteMessage().catch(() => {});
          } else {
            setDeleteConfirm(null);
          }
        }}
      />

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
                  await spacekernel.fs.writeBytes(dst.path, inlineBytes);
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
                  await spacekernel.fs.writeBytes(dst.path, bytes);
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

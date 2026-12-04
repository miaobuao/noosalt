import {
  For,
  Show,
  createEffect,
  createMemo,
  createSignal,
  onCleanup,
  onMount,
  type Accessor,
} from "solid-js";
import { createVirtualizer } from "@tanstack/solid-virtual";
import type { BoardLabels, BoardSyncAdapter } from "@spacekernel/board";
import { BoardPreviewCard } from "@spacekernel/board/solid";
import { isImageFileName } from "@spacekernel/media-viewer";
import { spacekernel } from "@spacekernel/sdk";
import {
  ArrowDownIcon,
  CheckIcon,
  CopyIcon,
  CornerUpLeftIcon,
  EditIcon,
  EmptyState,
  MemberAvatar,
  MessageSquareIcon,
  TrashIcon,
  resolveMemberAvatarTone,
} from "@spacekernel/ui";
import { AudioCard, type AudioCardLabels } from "./AudioCard";
import {
  FileAttachmentCard,
  type FileAttachmentCardLabels,
} from "./FileAttachmentCard";
import { ImageCard, type ImageCardLabels } from "./ImageCard";
import { isAudioFileName } from "./audioCodec";
import {
  PICKER_REACTION_TOKENS,
  QUICK_REACTION_TOKENS,
  canEditMessage,
  canRedactMessage,
  formatDateDividerLabel,
  formatMessageTime,
  isMessageNewerThanWatermark,
  reactionDisplayLabel,
  resolveEffectiveDeliveryStatus,
  splitSearchHighlight,
  tokenizeMessageBody,
  type AggregatedReaction,
  type BoardMessageContent,
  type ConversationAttachmentRef,
  type ConversationMessage,
  type ConversationReceiptsResult,
  type ConversationSummary,
  type EffectiveMessageDeliveryStatus,
  type ReactionToken,
  type ReadWatermark,
} from "./chatModel";
import { streamReadAttachmentBytes } from "./chatTransfer";
import {
  normalizeDraftAttachments,
  type FailedOutgoingDraft,
} from "./draftStore";
import type { ChatDict } from "./locales";
import {
  STICK_REENGAGE_THRESHOLD_PX,
  buildChatThreadRows,
  computeNextStickState,
  computePrependAnchorScrollTop,
  estimateChatThreadRowHeight,
  shouldAutoLoadOlder,
  type ChatThreadRow,
} from "./threadVirtual";

export interface MessageThreadHandle {
  scrollToBottom: (force?: boolean) => void;
  scrollToMessage: (messageId: string, highlight?: boolean) => boolean;
  isStickingToBottom: () => boolean;
  capturePrependAnchor: () => void;
  clearPrependAnchor: () => void;
}

export interface MessageThreadProps {
  conv: Accessor<ConversationSummary>;
  messages: Accessor<ConversationMessage[]>;
  failedDrafts: Accessor<FailedOutgoingDraft[]>;
  reactionsByMsg: Accessor<Record<string, AggregatedReaction[]>>;
  receipts: Accessor<ConversationReceiptsResult | undefined>;
  selfHex: Accessor<string>;
  canSend: Accessor<boolean>;
  canManageSpace: Accessor<boolean>;
  hasOlderMessages: Accessor<boolean>;
  loadingOlderMessages: Accessor<boolean>;
  openPickerMsgId: Accessor<string | null>;
  isDark: Accessor<boolean>;
  locale: Accessor<"en" | "zh">;
  knownMentions: Accessor<ReadonlyArray<{ label: string; userHex: string }>>;
  searchQuery: Accessor<string>;
  activeSearchMatchMsgId: Accessor<string | null>;
  boardRefreshById: Accessor<Record<string, number>>;
  syncGeneration: Accessor<number>;
  dict: Accessor<ChatDict>;
  audioLabels: Accessor<AudioCardLabels>;
  imageLabels: Accessor<ImageCardLabels>;
  fileCardLabels: Accessor<FileAttachmentCardLabels>;
  boardLabels: Accessor<BoardLabels>;
  lifecycleSignal: AbortSignal;
  memberDisplay: (userHex: string) => {
    name?: string | null;
    fingerprint: string;
    fullLabel: string;
  };
  memberAvatarUrl: (userHex: string) => string | null;
  deliveryLabel: (status: EffectiveMessageDeliveryStatus) => string;
  createBoardAdapter: (board: BoardMessageContent) => BoardSyncAdapter;
  onLoadOlder: () => void;
  onToggleReaction: (
    conv: ConversationSummary,
    msg: Pick<ConversationMessage, "messageId" | "sentAtMs">,
    token: ReactionToken,
  ) => void;
  onSetOpenPickerMsgId: (
    updater: (cur: string | null) => string | null,
  ) => void;
  onReplyMessage: (msg: ConversationMessage) => void;
  onEditMessage: (msg: ConversationMessage) => void;
  onDeleteMessage: (conv: ConversationSummary, msg: ConversationMessage) => void;
  onOpenExternalUrl: (url: string) => void;
  onOpenAttachmentPreview: (
    conv: ConversationSummary,
    msg: ConversationMessage,
    att: ConversationAttachmentRef,
    hint?: { originalUrl?: string; width?: number; height?: number },
  ) => void;
  onSaveAttachment: (
    path: string,
    fileName: string,
    expectedSize?: number,
  ) => void;
  onOpenBoardModal: (board: BoardMessageContent) => void;
  onRetryDraft: (draft: FailedOutgoingDraft) => void;
  onDismissDraft: (clientMessageId: string) => void;
  onStickStateChange?: (sticking: boolean) => void;
  onRegisterApi?: (api: MessageThreadHandle | null) => void;
}

interface PendingPrependAnchor {
  key: string;
  offsetWithinItem: number;
}

async function copyTextToClipboard(text: string): Promise<boolean> {
  try {
    if (
      typeof navigator !== "undefined" &&
      navigator.clipboard &&
      typeof navigator.clipboard.writeText === "function"
    ) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall back to hidden textarea copy below.
  }
  if (typeof document === "undefined") return false;
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "true");
  textarea.style.position = "fixed";
  textarea.style.left = "-9999px";
  textarea.style.top = "0";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);
  textarea.focus();
  textarea.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  } finally {
    document.body.removeChild(textarea);
  }
  return ok;
}

export function MessageThread(props: MessageThreadProps) {
  const [trackEl, setTrackEl] = createSignal<HTMLDivElement | null>(null);
  const [containerWidth, setContainerWidth] = createSignal<number>(800);
  const [pickerAboveMsgId, setPickerAboveMsgId] = createSignal<string | null>(
    null,
  );
  const [scrolledUp, setScrolledUp] = createSignal(false);
  const [unseenCount, setUnseenCount] = createSignal(0);
  const [copiedMsgId, setCopiedMsgId] = createSignal<string | null>(null);
  const [highlightedMsgId, setHighlightedMsgId] = createSignal<string | null>(
    null,
  );

  let scrollEl: HTMLDivElement | undefined;
  let stickToBottom = true;
  let lastScrollTop = 0;
  let programmaticWrite = false;
  let chaseRaf: number | null = null;
  let settleRaf: number | null = null;
  let copiedTimer: ReturnType<typeof setTimeout> | null = null;
  let highlightTimer: ReturnType<typeof setTimeout> | null = null;
  let pendingPrependAnchor: PendingPrependAnchor | null = null;
  let lastSeenTailWatermark: ReadWatermark | null = null;

  const paddingY = createMemo(() => {
    const w = containerWidth();
    if (w <= 240) return 10;
    if (w <= 420) return 16;
    return 24;
  });

  const rows = createMemo<ChatThreadRow[]>(() =>
    buildChatThreadRows({
      conversationId: props.conv().conversationId,
      messages: props.messages(),
      failedDrafts: props.failedDrafts(),
      selfUserHex: props.selfHex(),
      hasOlderMessages: props.hasOlderMessages(),
      includeDateDividers: true,
    }),
  );

  const virtualizer = createVirtualizer({
    get count() {
      return rows().length;
    },
    getScrollElement: () => scrollEl ?? null,
    getItemKey: (index) => rows()[index]?.key ?? index,
    estimateSize: (index) => {
      const row = rows()[index];
      if (!row) return 72;
      const reactionCount =
        row.kind === "message"
          ? (props.reactionsByMsg()[row.message.messageId]?.length ?? 0)
          : 0;
      return estimateChatThreadRowHeight(row, reactionCount, index);
    },
    measureElement: (el) => Math.ceil(el.getBoundingClientRect().height),
    get paddingStart() {
      return Math.max(paddingY(), 30);
    },
    get paddingEnd() {
      return paddingY();
    },
    overscan: 8,
  });

  function clearScheduledScrolls() {
    if (chaseRaf !== null) {
      cancelAnimationFrame(chaseRaf);
      chaseRaf = null;
    }
    if (settleRaf !== null) {
      cancelAnimationFrame(settleRaf);
      settleRaf = null;
    }
  }

  function updateSeenTailToLatest() {
    const list = props.messages();
    const last = list[list.length - 1];
    if (last) {
      lastSeenTailWatermark = {
        upToMessageId: last.messageId,
        upToSentAtMs: last.sentAtMs,
      };
    }
    setUnseenCount(0);
  }

  function remeasureVisible() {
    if (!scrollEl) return;
    for (const node of scrollEl.querySelectorAll<HTMLElement>(
      ".thread-virtual-item[data-index]",
    )) {
      virtualizer.measureElement(node);
    }
  }

  function snapToBottomNow() {
    if (!scrollEl) return;
    programmaticWrite = true;
    scrollEl.scrollTop = scrollEl.scrollHeight;
    lastScrollTop = scrollEl.scrollTop;
    queueMicrotask(() => {
      programmaticWrite = false;
    });
  }

  function scrollToBottom(force = false) {
    if (!force && !stickToBottom) return;
    if (force) {
      const wasDetached = !stickToBottom;
      stickToBottom = true;
      pendingPrependAnchor = null;
      setScrolledUp(false);
      updateSeenTailToLatest();
      if (wasDetached) {
        props.onStickStateChange?.(true);
      }
    }
    if (force) {
      clearScheduledScrolls();
    } else if (chaseRaf !== null) {
      return;
    }
    chaseRaf = requestAnimationFrame(() => {
      chaseRaf = null;
      if (!scrollEl) return;
      if (!force && !stickToBottom) return;
      remeasureVisible();
      snapToBottomNow();
      settleRaf = requestAnimationFrame(() => {
        settleRaf = null;
        if (!scrollEl || !stickToBottom) return;
        remeasureVisible();
        const dist =
          scrollEl.scrollHeight - scrollEl.scrollTop - scrollEl.clientHeight;
        if (dist > 2) {
          snapToBottomNow();
        }
      });
    });
  }

  function flashHighlight(messageId: string) {
    if (highlightTimer) {
      clearTimeout(highlightTimer);
      highlightTimer = null;
    }
    setHighlightedMsgId(messageId);
    highlightTimer = setTimeout(() => {
      highlightTimer = null;
      setHighlightedMsgId((cur) => (cur === messageId ? null : cur));
    }, 1800);
  }

  function scrollToMessage(messageId: string, highlight = true): boolean {
    const idx = rows().findIndex(
      (r) => r.kind === "message" && r.message.messageId === messageId,
    );
    if (idx < 0) return false;
    const wasSticking = stickToBottom;
    stickToBottom = false;
    clearScheduledScrolls();
    if (wasSticking) {
      updateSeenTailToLatest();
      props.onStickStateChange?.(false);
    }
    virtualizer.scrollToIndex(idx, { align: "center", behavior: "smooth" });
    requestAnimationFrame(() => {
      if (!scrollEl) return;
      const dist = Math.max(
        0,
        scrollEl.scrollHeight - scrollEl.scrollTop - scrollEl.clientHeight,
      );
      setScrolledUp(dist > 80);
    });
    if (highlight) {
      flashHighlight(messageId);
    }
    return true;
  }

  function capturePrependAnchor() {
    if (stickToBottom) {
      updateSeenTailToLatest();
      props.onStickStateChange?.(false);
    }
    stickToBottom = false;
    clearScheduledScrolls();
    if (!scrollEl) {
      pendingPrependAnchor = null;
      return;
    }
    const currentRows = rows();
    const virtualItems = virtualizer.getVirtualItems();
    const scrollTop = scrollEl.scrollTop;
    let chosen: { key: string; start: number } | null = null;
    for (const vItem of virtualItems) {
      const r = currentRows[vItem.index];
      if (!r || r.kind === "loadOlder" || r.kind === "dateDivider") continue;
      chosen = { key: r.key, start: vItem.start };
      if (vItem.end > scrollTop) {
        break;
      }
    }
    if (!chosen) {
      const firstMsgIdx = currentRows.findIndex((r) => r.kind === "message");
      if (firstMsgIdx >= 0) {
        virtualizer.getTotalSize();
        const m = virtualizer.measurementsCache[firstMsgIdx];
        const r = currentRows[firstMsgIdx]!;
        if (m) {
          chosen = { key: r.key, start: m.start };
        }
      }
    }
    pendingPrependAnchor = chosen
      ? { key: chosen.key, offsetWithinItem: scrollTop - chosen.start }
      : null;
  }

  function clearPrependAnchor() {
    pendingPrependAnchor = null;
  }

  function handleScroll() {
    if (!scrollEl) return;
    if (programmaticWrite) {
      lastScrollTop = scrollEl.scrollTop;
      return;
    }
    const prevTop = lastScrollTop;
    const curTop = scrollEl.scrollTop;
    const distance = Math.max(
      0,
      scrollEl.scrollHeight - curTop - scrollEl.clientHeight,
    );
    const nextStick = computeNextStickState({
      scrollTop: curTop,
      scrollHeight: scrollEl.scrollHeight,
      clientHeight: scrollEl.clientHeight,
      lastScrollTop: prevTop,
      wasSticking: stickToBottom,
    });
    lastScrollTop = curTop;
    if (nextStick !== stickToBottom) {
      stickToBottom = nextStick;
      if (!nextStick) {
        clearScheduledScrolls();
        updateSeenTailToLatest();
      } else {
        setScrolledUp(false);
        updateSeenTailToLatest();
      }
      props.onStickStateChange?.(nextStick);
    }
    if (!stickToBottom) {
      setScrolledUp(distance > 120);
    } else if (distance <= STICK_REENGAGE_THRESHOLD_PX) {
      setScrolledUp(false);
    }
    if (
      shouldAutoLoadOlder({
        scrollTop: curTop,
        lastScrollTop: prevTop,
        isSticking: stickToBottom,
        hasOlder: props.hasOlderMessages(),
        loadingOlder: props.loadingOlderMessages(),
      })
    ) {
      props.onLoadOlder();
    }
  }

  function handleTogglePicker(msgId: string, triggerEl: HTMLElement) {
    const willOpen = props.openPickerMsgId() !== msgId;
    if (willOpen && scrollEl) {
      const scrollRect = scrollEl.getBoundingClientRect();
      const triggerRect = triggerEl.getBoundingClientRect();
      const spaceBelow = scrollRect.bottom - triggerRect.bottom;
      const spaceAbove = triggerRect.top - scrollRect.top;
      setPickerAboveMsgId(spaceBelow < 175 && spaceAbove > 175 ? msgId : null);
    } else {
      setPickerAboveMsgId(null);
    }
    props.onSetOpenPickerMsgId((cur) => (cur === msgId ? null : msgId));
  }

  function handleCopyMessage(msg: ConversationMessage) {
    if (msg.content.kind !== "text") return;
    const text = msg.content.body;
    if (!text) return;
    copyTextToClipboard(text)
      .then((ok) => {
        if (!ok) return;
        if (copiedTimer) clearTimeout(copiedTimer);
        setCopiedMsgId(msg.messageId);
        copiedTimer = setTimeout(() => {
          copiedTimer = null;
          setCopiedMsgId((cur) => (cur === msg.messageId ? null : cur));
        }, 1600);
      })
      .catch(() => {});
  }

  createEffect(() => {
    const list = props.messages();
    if (stickToBottom) {
      updateSeenTailToLatest();
      return;
    }
    const anchor = lastSeenTailWatermark;
    if (!anchor) {
      updateSeenTailToLatest();
      return;
    }
    let newlyArrived = 0;
    for (let i = list.length - 1; i >= 0; i -= 1) {
      const m = list[i]!;
      if (isMessageNewerThanWatermark(m, anchor)) {
        newlyArrived += 1;
      } else {
        break;
      }
    }
    setUnseenCount(newlyArrived);
  });

  createEffect(() => {
    const currentRows = rows();
    const anchor = pendingPrependAnchor;
    if (anchor) {
      pendingPrependAnchor = null;
      virtualizer.getTotalSize();
      const targetTop = computePrependAnchorScrollTop({
        anchorKey: anchor.key,
        anchorOffsetWithinItem: anchor.offsetWithinItem,
        rows: currentRows,
        getItemStart: (index) => virtualizer.measurementsCache[index]?.start,
      });
      if (scrollEl && targetTop !== null) {
        programmaticWrite = true;
        scrollEl.scrollTop = targetTop;
        lastScrollTop = scrollEl.scrollTop;
        queueMicrotask(() => {
          programmaticWrite = false;
        });
      }
      return;
    }
    if (stickToBottom && currentRows.length > 0) {
      scrollToBottom(false);
    }
  });

  createEffect(() => {
    const el = trackEl();
    if (!el || typeof ResizeObserver === "undefined") return;
    const trackRo = new ResizeObserver(() => {
      if (stickToBottom && !pendingPrependAnchor) {
        scrollToBottom(false);
      }
    });
    trackRo.observe(el);
    onCleanup(() => trackRo.disconnect());
  });

  onMount(() => {
    props.onRegisterApi?.({
      scrollToBottom,
      scrollToMessage,
      isStickingToBottom: () => stickToBottom,
      capturePrependAnchor,
      clearPrependAnchor,
    });

    let lastWidth = scrollEl?.clientWidth ?? 0;
    if (lastWidth > 0) {
      setContainerWidth(lastWidth);
    }

    const scrollRo =
      typeof ResizeObserver !== "undefined" && scrollEl
        ? new ResizeObserver(() => {
            const w = scrollEl?.clientWidth ?? 0;
            if (w > 0 && w !== lastWidth) {
              lastWidth = w;
              setContainerWidth(w);
              requestAnimationFrame(() => {
                remeasureVisible();
                if (stickToBottom) {
                  scrollToBottom(false);
                }
              });
            }
          })
        : null;
    if (scrollEl && scrollRo) {
      scrollRo.observe(scrollEl);
    }

    onCleanup(() => {
      props.onRegisterApi?.(null);
      scrollRo?.disconnect();
      clearScheduledScrolls();
      if (copiedTimer) clearTimeout(copiedTimer);
      if (highlightTimer) clearTimeout(highlightTimer);
    });
  });

  function renderDeliveryIcon(status: EffectiveMessageDeliveryStatus) {
    if (status === "Read") {
      return (
        <svg
          class="msg-delivery-svg read"
          width="14"
          height="14"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          stroke-width="2.4"
          stroke-linecap="round"
          stroke-linejoin="round"
          aria-hidden="true"
        >
          <path d="M2 13.5 6.5 18 16 7" />
          <path d="M9.5 15.5 12 18 22 7" />
        </svg>
      );
    }
    if (status === "Delivered") {
      return (
        <svg
          class="msg-delivery-svg delivered"
          width="13"
          height="13"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          stroke-width="2.4"
          stroke-linecap="round"
          stroke-linejoin="round"
          aria-hidden="true"
        >
          <polyline points="4 13 9.5 18.5 20 7" />
        </svg>
      );
    }
    if (status === "CustodianStored") {
      return (
        <svg
          class="msg-delivery-svg custodian"
          width="13"
          height="13"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          stroke-width="2.2"
          stroke-linecap="round"
          stroke-linejoin="round"
          aria-hidden="true"
        >
          <path d="M18 10h-1.26A6 6 0 1 0 7 16h11a4 4 0 0 0 0-8z" />
        </svg>
      );
    }
    return (
      <svg
        class="msg-delivery-svg pending"
        width="12"
        height="12"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        stroke-width="2.2"
        stroke-linecap="round"
        stroke-linejoin="round"
        aria-hidden="true"
      >
        <circle cx="12" cy="12" r="9" />
        <polyline points="12 7 12 12 15.5 14" />
      </svg>
    );
  }

  function renderHighlightedSpan(text: string) {
    const q = props.searchQuery().trim();
    if (!q) return text;
    const parts = splitSearchHighlight(text, q);
    return (
      <For each={parts}>
        {(part) =>
          part.hit ? (
            <mark class="msg-search-hit">{part.text}</mark>
          ) : (
            part.text
          )
        }
      </For>
    );
  }

  function renderRichBody(body: string) {
    const segments = tokenizeMessageBody(body, {
      knownMentions: props.knownMentions(),
      selfUserHex: props.selfHex(),
    });
    return (
      <For each={segments}>
        {(seg) => {
          if (seg.kind === "link") {
            return (
              <a
                class="msg-link"
                data-testid="msg-external-link"
                href={seg.url}
                rel="noopener noreferrer"
                title={props.dict().openExternalLink}
                onClick={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                  props.onOpenExternalUrl(seg.url);
                }}
              >
                {renderHighlightedSpan(seg.text)}
              </a>
            );
          }
          if (seg.kind === "mention") {
            return (
              <span
                class={`msg-mention${seg.isSelf ? " self" : ""}`}
                data-testid="msg-mention"
                data-self-mention={seg.isSelf ? "true" : undefined}
              >
                {renderHighlightedSpan(seg.text)}
              </span>
            );
          }
          return <>{renderHighlightedSpan(seg.text)}</>;
        }}
      </For>
    );
  }

  function renderMessageRow(
    rowAccessor: Accessor<Extract<ChatThreadRow, { kind: "message" }>>,
  ) {
    const msg = () => rowAccessor().message;
    const isOwn = () => rowAccessor().isOwn;
    const isGrouped = () => rowAccessor().isGrouped;
    const isLastInGroup = () => rowAccessor().isLastInGroup;
    const clusterPos = () => rowAccessor().clusterPos;
    const msgReactions = () => props.reactionsByMsg()[msg().messageId] || [];
    const isPickerOpen = () => props.openPickerMsgId() === msg().messageId;
    const isPopoverAbove = () => pickerAboveMsgId() === msg().messageId;
    const memberParts = () => props.memberDisplay(msg().authorUserHex);
    const avatarTone = () => resolveMemberAvatarTone(msg().authorUserHex);
    const isHighlighted = () => highlightedMsgId() === msg().messageId;
    const isActiveSearchMatch = () =>
      props.activeSearchMatchMsgId() === msg().messageId;
    const isCopied = () => copiedMsgId() === msg().messageId;

    const hasCopyableText = () => {
      const m = msg();
      return !m.redacted && m.content.kind === "text" && m.content.body.trim().length > 0;
    };
    const showToolbar = () =>
      !msg().redacted && (props.canSend() || hasCopyableText());
    const allowEdit = () =>
      props.canSend() && canEditMessage(msg(), props.selfHex());
    const allowDelete = () =>
      props.canSend() &&
      canRedactMessage(msg(), props.selfHex(), props.canManageSpace());

    const isMediaOnlyImage = () => {
      const m = msg();
      if (m.redacted || m.replyTo) return false;
      const c = m.content;
      return (
        c.kind === "text" &&
        c.body.length === 0 &&
        c.attachments.length > 0 &&
        c.attachments.every((a) => isImageFileName(a.name))
      );
    };
    const isTextOnly = () => {
      const m = msg();
      if (m.redacted) return false;
      const c = m.content;
      return c.kind === "text" && c.body.length > 0 && c.attachments.length === 0;
    };

    const renderInlineMeta = (
      variant: "inline-float" | "block-foot" | "media-pill" | "audio-inline",
    ) => {
      const status = () =>
        resolveEffectiveDeliveryStatus(
          msg(),
          props.receipts(),
          props.selfHex(),
        );
      const showDeliveryStatus = () =>
        isOwn() && props.conv().kind !== "SpaceChannel";
      return (
        <span
          class={`msg-inline-meta ${variant}`}
          title={showDeliveryStatus() ? props.deliveryLabel(status()) : undefined}
        >
          <Show when={msg().editedAtMs}>
            <span class="msg-edited-tag" data-testid="msg-edited-tag">
              {props.dict().editedTag}
            </span>
          </Show>
          <span class="msg-inline-time">{formatMessageTime(msg().sentAtMs)}</span>
          <Show when={showDeliveryStatus()}>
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
              aria-label={props.deliveryLabel(status())}
            >
              {renderDeliveryIcon(status())}
            </span>
          </Show>
        </span>
      );
    };

    const renderReplyQuoteBlock = () => (
      <Show when={msg().replyTo}>
        {(reply) => {
          const quoteAuthor = () => {
            const hex = reply().authorUserHex.trim().toLowerCase();
            if (props.selfHex() && hex === props.selfHex()) {
              return props.dict().you;
            }
            return props.memberDisplay(hex).fullLabel;
          };
          return (
            <button
              type="button"
              class="msg-reply-quote"
              data-testid="msg-reply-quote"
              data-reply-target-id={reply().messageId}
              onClick={() => {
                scrollToMessage(reply().messageId, true);
              }}
            >
              <span class="msg-reply-quote-author">{quoteAuthor()}</span>
              <span class="msg-reply-quote-excerpt">
                {reply().excerpt || "…"}
              </span>
            </button>
          );
        }}
      </Show>
    );

    return (
      <div
        class={`msg-row${isOwn() ? " own" : " peer"} cluster-${clusterPos()}${isGrouped() ? " grouped" : ""}${isPickerOpen() ? " picker-open" : ""}${isPopoverAbove() ? " popover-above" : ""}${isHighlighted() ? " msg-highlight" : ""}${isActiveSearchMatch() ? " search-current-match" : ""}`}
        data-message-id={msg().messageId}
        data-cluster={clusterPos()}
      >
        <Show when={!isOwn() && !isGrouped()}>
          <div class="msg-meta" data-avatar-tone={avatarTone()}>
            <span class="msg-author" title={msg().authorUserHex}>
              <Show
                when={memberParts().name}
                fallback={
                  <span class="ns-mono">{memberParts().fingerprint}</span>
                }
              >
                <bdi class="msg-author-name">{memberParts().name}</bdi>
                <span class="msg-author-fp ns-mono">
                  · {memberParts().fingerprint}
                </span>
              </Show>
            </span>
          </div>
        </Show>

        <div class="msg-bubble-stage">
          <Show when={!isOwn()}>
            <div class="msg-avatar-gutter">
              <Show when={isLastInGroup()}>
                <MemberAvatar
                  userHex={msg().authorUserHex}
                  name={memberParts().name}
                  src={props.memberAvatarUrl(msg().authorUserHex)}
                  size={28}
                  title={memberParts().fullLabel}
                />
              </Show>
            </div>
          </Show>

          <div
            class="msg-bubble-wrap"
            tabIndex={showToolbar() ? 0 : undefined}
          >
            <Show when={showToolbar()}>
              <div
                class="quick-reaction-bar"
                role="toolbar"
                aria-label={props.dict().addReaction}
              >
                <Show when={props.canSend()}>
                  <For each={QUICK_REACTION_TOKENS}>
                    {(token) => (
                      <button
                        type="button"
                        class="quick-emoji-btn"
                        data-testid={`quick-react-${token.value}`}
                        title={token.value}
                        aria-label={token.value}
                        onClick={() => {
                          props.onToggleReaction(props.conv(), msg(), token);
                        }}
                      >
                        {token.value}
                      </button>
                    )}
                  </For>
                  <span class="quick-divider" aria-hidden="true" />
                  <button
                    type="button"
                    class="quick-emoji-btn"
                    data-reaction-picker-trigger="true"
                    data-testid="open-reaction-picker-btn"
                    title={props.dict().moreReactions}
                    aria-label={props.dict().moreReactions}
                    aria-expanded={isPickerOpen()}
                    onClick={(e) => {
                      e.stopPropagation();
                      handleTogglePicker(msg().messageId, e.currentTarget);
                    }}
                  >
                    <svg
                      width="14"
                      height="14"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      stroke-width="2.1"
                      stroke-linecap="round"
                      stroke-linejoin="round"
                    >
                      <circle cx="12" cy="12" r="9" />
                      <path d="M8 14s1.5 2 4 2 4-2 4-2" />
                      <line x1="9" y1="9" x2="9.01" y2="9" />
                      <line x1="15" y1="9" x2="15.01" y2="9" />
                    </svg>
                  </button>
                  <span class="quick-divider" aria-hidden="true" />
                  <button
                    type="button"
                    class="quick-emoji-btn quick-action-btn"
                    data-testid="msg-reply-btn"
                    title={props.dict().reply}
                    aria-label={props.dict().reply}
                    onClick={() => props.onReplyMessage(msg())}
                  >
                    <CornerUpLeftIcon size={14} />
                  </button>
                </Show>

                <Show when={hasCopyableText()}>
                  <button
                    type="button"
                    class={`quick-emoji-btn quick-action-btn${isCopied() ? " copied" : ""}`}
                    data-testid="msg-copy-btn"
                    title={isCopied() ? props.dict().copied : props.dict().copyText}
                    aria-label={
                      isCopied() ? props.dict().copied : props.dict().copyText
                    }
                    onClick={() => handleCopyMessage(msg())}
                  >
                    <Show when={isCopied()} fallback={<CopyIcon size={13} />}>
                      <CheckIcon size={13} />
                    </Show>
                  </button>
                </Show>

                <Show when={allowEdit()}>
                  <button
                    type="button"
                    class="quick-emoji-btn quick-action-btn"
                    data-testid="msg-edit-btn"
                    title={props.dict().editMessage}
                    aria-label={props.dict().editMessage}
                    onClick={() => props.onEditMessage(msg())}
                  >
                    <EditIcon size={13} />
                  </button>
                </Show>

                <Show when={allowDelete()}>
                  <button
                    type="button"
                    class="quick-emoji-btn quick-action-btn danger"
                    data-testid="msg-delete-btn"
                    title={props.dict().deleteMessage}
                    aria-label={props.dict().deleteMessage}
                    onClick={() => props.onDeleteMessage(props.conv(), msg())}
                  >
                    <TrashIcon size={13} />
                  </button>
                </Show>
              </div>
              <Show when={props.canSend() && isPickerOpen()}>
                <div
                  class="emoji-popover"
                  data-testid="reaction-emoji-popover"
                  role="dialog"
                  aria-label={props.dict().chooseReaction}
                >
                  <div class="emoji-popover-label">
                    {props.dict().chooseReaction}
                  </div>
                  <div class="emoji-grid">
                    <For each={PICKER_REACTION_TOKENS}>
                      {(token) => (
                        <button
                          type="button"
                          class="emoji-cell"
                          data-testid={`picker-react-${token.value}`}
                          onClick={() => {
                            props.onToggleReaction(props.conv(), msg(), token);
                          }}
                        >
                          {token.value}
                        </button>
                      )}
                    </For>
                  </div>
                </div>
              </Show>
            </Show>

            <Show
              when={!msg().redacted}
              fallback={
                <div class="msg-bubble msg-redacted" data-testid="msg-redacted">
                  <div class="msg-text-flow">
                    <span class="msg-redacted-text">
                      {props.dict().messageDeletedPlaceholder}
                    </span>
                    {renderInlineMeta("inline-float")}
                  </div>
                </div>
              }
            >
              <div
                class={`msg-bubble${
                  msg().content.kind === "board"
                    ? " has-board"
                    : (() => {
                        const c = msg().content;
                        if (c.kind !== "text") return "";
                        if (c.attachments.some((a) => isAudioFileName(a.name))) {
                          return " has-audio";
                        }
                        if (
                          c.attachments.length > 0 &&
                          c.attachments.every((a) => isImageFileName(a.name))
                        ) {
                          return !msg().replyTo && c.body.length === 0
                            ? " has-image media-only"
                            : " has-image";
                        }
                        return c.attachments.length > 0 ? " has-file" : "";
                      })()
                }`}
              >
                {renderReplyQuoteBlock()}
                <Show
                  when={(() => {
                    const c = msg().content;
                    return c.kind === "board" ? c : null;
                  })()}
                  fallback={
                    <Show
                      when={isTextOnly()}
                      fallback={
                        <>
                          <Show
                            when={(() => {
                              const c = msg().content;
                              return c.kind === "text" && c.body.length > 0;
                            })()}
                          >
                            <div class="msg-text-content">
                              {(() => {
                                const c = msg().content;
                                return c.kind === "text"
                                  ? renderRichBody(c.body)
                                  : "";
                              })()}
                            </div>
                          </Show>
                          <Show
                            when={(() => {
                              const c = msg().content;
                              return (
                                c.kind === "text" && c.attachments.length > 0
                              );
                            })()}
                          >
                            <div class="msg-attachments">
                              <For
                                each={(() => {
                                  const c = msg().content;
                                  return c.kind === "text" ? c.attachments : [];
                                })()}
                              >
                                {(att, attIdx) => {
                                  const isLastAttachment = () => {
                                    const c = msg().content;
                                    return (
                                      c.kind === "text" &&
                                      attIdx() === c.attachments.length - 1
                                    );
                                  };
                                  return (
                                    <Show
                                      when={isAudioFileName(att.name)}
                                      fallback={
                                        <Show
                                          when={isImageFileName(att.name)}
                                          fallback={
                                            <FileAttachmentCard
                                              fileName={att.name}
                                              sizeBytes={att.size}
                                              onPreview={() => {
                                                props.onOpenAttachmentPreview(
                                                  props.conv(),
                                                  msg(),
                                                  att,
                                                );
                                              }}
                                              onSave={() => {
                                                props.onSaveAttachment(
                                                  att.path,
                                                  att.name,
                                                  att.size,
                                                );
                                              }}
                                              labels={props.fileCardLabels()}
                                            />
                                          }
                                        >
                                          <ImageCard
                                            cacheKey={att.path}
                                            fileName={att.name}
                                            sizeBytes={att.size}
                                            initialMeta={att.imageMeta}
                                            retryGeneration={props.syncGeneration()}
                                            loadBytes={(signal) =>
                                              streamReadAttachmentBytes(
                                                spacekernel.fs,
                                                {
                                                  path: att.path,
                                                  conversationRootPath:
                                                    props.conv().rootPath,
                                                },
                                                { signal },
                                              )
                                            }
                                            onOpen={(hint) => {
                                              props.onOpenAttachmentPreview(
                                                props.conv(),
                                                msg(),
                                                att,
                                                hint,
                                              );
                                            }}
                                            onSave={() => {
                                              props.onSaveAttachment(
                                                att.path,
                                                att.name,
                                                att.size,
                                              );
                                            }}
                                            labels={props.imageLabels()}
                                          />
                                        </Show>
                                      }
                                    >
                                      <AudioCard
                                        fileName={att.name}
                                        sizeBytes={att.size}
                                        initialMeta={att.audioMeta}
                                        loadBytes={() =>
                                          streamReadAttachmentBytes(
                                            spacekernel.fs,
                                            {
                                              path: att.path,
                                              conversationRootPath:
                                                props.conv().rootPath,
                                            },
                                            { signal: props.lifecycleSignal },
                                          )
                                        }
                                        onSave={() => {
                                          props.onSaveAttachment(
                                            att.path,
                                            att.name,
                                            att.size,
                                          );
                                        }}
                                        footerSlot={
                                          isLastAttachment()
                                            ? renderInlineMeta("audio-inline")
                                            : undefined
                                        }
                                        labels={props.audioLabels()}
                                      />
                                    </Show>
                                  );
                                }}
                              </For>
                            </div>
                          </Show>
                          <Show
                            when={(() => {
                              const c = msg().content;
                              if (
                                c.kind !== "text" ||
                                c.attachments.length === 0
                              ) {
                                return true;
                              }
                              const lastAtt =
                                c.attachments[c.attachments.length - 1];
                              return !lastAtt || !isAudioFileName(lastAtt.name);
                            })()}
                          >
                            {renderInlineMeta(
                              isMediaOnlyImage() ? "media-pill" : "block-foot",
                            )}
                          </Show>
                        </>
                      }
                    >
                      <div class="msg-text-flow">
                        <span class="msg-text-content">
                          {(() => {
                            const c = msg().content;
                            return c.kind === "text"
                              ? renderRichBody(c.body)
                              : "";
                          })()}
                        </span>
                        {renderInlineMeta("inline-float")}
                      </div>
                    </Show>
                  }
                >
                  {(board) => (
                    <>
                      <BoardPreviewCard
                        createAdapter={() => props.createBoardAdapter(board())}
                        title={board().title}
                        background={board().background}
                        isDark={props.isDark()}
                        labels={props.boardLabels()}
                        refreshKey={
                          props.boardRefreshById()[board().boardId] ?? 0
                        }
                        onOpen={() => props.onOpenBoardModal(board())}
                      />
                      {renderInlineMeta("block-foot")}
                    </>
                  )}
                </Show>
              </div>
            </Show>
          </div>
        </div>

        <Show when={!msg().redacted && msgReactions().length > 0}>
          <div class="reactions-row" data-testid="message-reactions-row">
            <For each={msgReactions()}>
              {(item) => {
                const label = () => reactionDisplayLabel(item.reaction);
                return (
                  <button
                    type="button"
                    class={`reaction-pill${item.reactedBySelf ? " reacted" : ""}`}
                    data-testid={`reaction-pill-${label()}`}
                    aria-pressed={item.reactedBySelf}
                    disabled={!props.canSend()}
                    title={
                      item.reactedBySelf
                        ? props.dict().reactionReactedHint
                        : props.dict().reactionAddHint
                    }
                    onClick={() => {
                      props.onToggleReaction(props.conv(), msg(), item.reaction);
                    }}
                  >
                    <span>{label()}</span>
                    <span class="reaction-count">{item.count}</span>
                  </button>
                );
              }}
            </For>
            <Show when={props.canSend()}>
              <button
                type="button"
                class="reaction-add-pill"
                data-reaction-picker-trigger="true"
                title={props.dict().addReaction}
                aria-label={props.dict().addReaction}
                onClick={(e) => {
                  e.stopPropagation();
                  handleTogglePicker(msg().messageId, e.currentTarget);
                }}
              >
                <svg
                  width="12"
                  height="12"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="2.4"
                  stroke-linecap="round"
                >
                  <line x1="12" y1="5" x2="12" y2="19" />
                  <line x1="5" y1="12" x2="19" y2="12" />
                </svg>
              </button>
            </Show>
          </div>
        </Show>
      </div>
    );
  }

  function renderFailedRow(
    rowAccessor: Accessor<Extract<ChatThreadRow, { kind: "failed" }>>,
  ) {
    const draft = () => rowAccessor().draft;
    const atts = () => normalizeDraftAttachments(draft());
    const hasCorrupt = () => atts().some((a) => a.kind === "corrupt");
    return (
      <div
        class="msg-row own failed"
        data-failed-id={draft().clientMessageId}
      >
        <div class="msg-bubble">
          <Show when={draft().body.length > 0}>
            <div>{draft().body}</div>
          </Show>
          <Show when={atts().length > 0}>
            <div class="failed-att-pills">
              <For each={atts()}>
                {(att) =>
                  att.kind === "ready" ? (
                    <span class="ns-pill">{att.file.name}</span>
                  ) : att.kind === "persisted" ? (
                    <span class="ns-pill">{att.ref.name}</span>
                  ) : att.kind === "corrupt" ? (
                    <span class="ns-pill ns-pill-warn">
                      {att.name
                        ? `${att.name} · ${props.dict().draftAttachmentCorruptShort}`
                        : props.dict().draftAttachmentCorruptShort}
                    </span>
                  ) : null
                }
              </For>
            </div>
          </Show>
        </div>
        <div class="msg-foot">
          <span>{props.dict().failedToSend}</span>
          <Show when={!hasCorrupt()}>
            <button
              type="button"
              class="ns-btn ns-btn-text"
              onClick={() => props.onRetryDraft(draft())}
            >
              {props.dict().retry}
            </button>
          </Show>
          <button
            type="button"
            class="ns-btn ns-btn-text"
            onClick={() => props.onDismissDraft(draft().clientMessageId)}
          >
            {props.dict().dismiss}
          </button>
        </div>
      </div>
    );
  }

  return (
    <div class="thread-stage">
      <div
        class="thread-messages"
        ref={scrollEl}
        onScroll={handleScroll}
      >
        <Show
          when={rows().length > 0}
          fallback={
            <EmptyState
              icon={<MessageSquareIcon size={22} strokeWidth={1.8} />}
              title={props.dict().noMessages}
            />
          }
        >
          <div
            class="thread-virtual-track"
            data-testid="thread-virtual-track"
            ref={(el) => setTrackEl(el)}
            style={{ height: `${virtualizer.getTotalSize()}px` }}
          >
            <For each={virtualizer.getVirtualItems()}>
              {(vRow) => {
                let itemEl: HTMLDivElement | undefined;
                const rowKey = createMemo(() => rows()[vRow.index]?.key ?? "");
                const itemClasses = createMemo(() => {
                  const r = rows()[vRow.index];
                  if (!r) return "thread-virtual-item";
                  const parts = ["thread-virtual-item"];
                  if (vRow.index > 0) {
                    if (r.kind === "dateDivider") {
                      parts.push("date-divider-item");
                    } else {
                      parts.push(
                        r.kind === "message" && r.isGrouped
                          ? "grouped"
                          : "spaced",
                      );
                    }
                  }
                  if (
                    r.kind === "message" &&
                    props.openPickerMsgId() === r.message.messageId
                  ) {
                    parts.push("picker-open");
                  }
                  return parts.join(" ");
                });

                createEffect(() => {
                  const k = rowKey();
                  if (!k) return;
                  queueMicrotask(() => {
                    if (itemEl?.isConnected) {
                      virtualizer.measureElement(itemEl);
                    }
                  });
                });

                return (
                  <div
                    class={itemClasses()}
                    data-index={vRow.index}
                    ref={itemEl}
                    style={{ transform: `translateY(${vRow.start}px)` }}
                  >
                    <Show when={rowKey()} keyed>
                      {(key) => {
                        const initialRow = rows()[vRow.index];
                        if (!initialRow) return null;
                        if (initialRow.kind === "loadOlder") {
                          return (
                            <div class="load-older-wrap">
                              <button
                                type="button"
                                class="ns-btn ns-btn-text"
                                id="loadOlderBtn"
                                disabled={props.loadingOlderMessages()}
                                aria-busy={props.loadingOlderMessages()}
                                onClick={() => props.onLoadOlder()}
                              >
                                {props.loadingOlderMessages()
                                  ? props.dict().loadingOlderMessages
                                  : props.dict().loadOlderMessages}
                              </button>
                            </div>
                          );
                        }
                        if (initialRow.kind === "dateDivider") {
                          return (
                            <div
                              class="date-divider-row"
                              data-testid="date-divider"
                              data-day-key={initialRow.dayKey}
                            >
                              <span class="date-divider-pill">
                                {formatDateDividerLabel(
                                  initialRow.timestampMs,
                                  Date.now(),
                                  props.locale(),
                                  {
                                    today: props.dict().today,
                                    yesterday: props.dict().yesterday,
                                  },
                                )}
                              </span>
                            </div>
                          );
                        }
                        if (initialRow.kind === "message") {
                          let lastValid = initialRow;
                          const msgRow = createMemo(() => {
                            const cur = rows()[vRow.index];
                            if (
                              cur &&
                              cur.kind === "message" &&
                              cur.key === key
                            ) {
                              lastValid = cur;
                            }
                            return lastValid;
                          });
                          return renderMessageRow(msgRow);
                        }
                        if (initialRow.kind === "failed") {
                          let lastValid = initialRow;
                          const failedRow = createMemo(() => {
                            const cur = rows()[vRow.index];
                            if (
                              cur &&
                              cur.kind === "failed" &&
                              cur.key === key
                            ) {
                              lastValid = cur;
                            }
                            return lastValid;
                          });
                          return renderFailedRow(failedRow);
                        }
                        return null;
                      }}
                    </Show>
                  </div>
                );
              }}
            </For>
          </div>
        </Show>
      </div>

      <Show when={scrolledUp()}>
        <button
          type="button"
          class="jump-to-bottom-btn"
          data-testid="jump-to-bottom-btn"
          aria-label={
            unseenCount() > 0
              ? props.dict().newMessagesCount(unseenCount())
              : props.dict().jumpToLatest
          }
          onClick={() => scrollToBottom(true)}
        >
          <ArrowDownIcon size={14} />
          <Show
            when={unseenCount() > 0}
            fallback={<span>{props.dict().jumpToLatest}</span>}
          >
            <span>{props.dict().newMessagesCount(unseenCount())}</span>
            <span class="jump-unread-badge" data-testid="jump-unread-badge">
              {unseenCount() > 99 ? "99+" : unseenCount()}
            </span>
          </Show>
        </button>
      </Show>
    </div>
  );
}

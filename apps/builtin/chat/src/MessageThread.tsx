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
  EmptyState,
  MemberAvatar,
  MessageSquareIcon,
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
  formatMessageTime,
  reactionDisplayLabel,
  resolveEffectiveDeliveryStatus,
  type AggregatedReaction,
  type BoardMessageContent,
  type ConversationAttachmentRef,
  type ConversationMessage,
  type ConversationReceiptsResult,
  type ConversationSummary,
  type EffectiveMessageDeliveryStatus,
  type ReactionToken,
} from "./chatModel";
import { streamReadAttachmentBytes } from "./chatTransfer";
import type { FailedOutgoingDraft } from "./draftStore";
import type { ChatDict } from "./locales";
import {
  buildChatThreadRows,
  computeNextStickState,
  computePrependAnchorScrollTop,
  estimateChatThreadRowHeight,
  shouldAutoLoadOlder,
  type ChatThreadRow,
} from "./threadVirtual";

export interface MessageThreadHandle {
  scrollToBottom: (force?: boolean) => void;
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
  hasOlderMessages: Accessor<boolean>;
  loadingOlderMessages: Accessor<boolean>;
  openPickerMsgId: Accessor<string | null>;
  isDark: Accessor<boolean>;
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
  onRegisterApi?: (api: MessageThreadHandle | null) => void;
}

interface PendingPrependAnchor {
  key: string;
  offsetWithinItem: number;
}

export function MessageThread(props: MessageThreadProps) {
  const [trackEl, setTrackEl] = createSignal<HTMLDivElement | null>(null);
  const [containerWidth, setContainerWidth] = createSignal<number>(800);
  const [pickerAboveMsgId, setPickerAboveMsgId] = createSignal<string | null>(
    null,
  );

  let scrollEl: HTMLDivElement | undefined;
  let stickToBottom = true;
  let lastScrollTop = 0;
  let programmaticWrite = false;
  let chaseRaf: number | null = null;
  let settleRaf: number | null = null;
  let pendingPrependAnchor: PendingPrependAnchor | null = null;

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
      stickToBottom = true;
      pendingPrependAnchor = null;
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
        const dist = scrollEl.scrollHeight - scrollEl.scrollTop - scrollEl.clientHeight;
        if (dist > 2) {
          snapToBottomNow();
        }
      });
    });
  }

  function capturePrependAnchor() {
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
      if (!r || r.kind === "loadOlder") continue;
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
      }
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

    const isMediaOnlyImage = () => {
      const c = msg().content;
      return (
        c.kind === "text" &&
        c.body.length === 0 &&
        c.attachments.length > 0 &&
        c.attachments.every((a) => isImageFileName(a.name))
      );
    };
    const isTextOnly = () => {
      const c = msg().content;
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
      return (
        <span
          class={`msg-inline-meta ${variant}`}
          title={isOwn() ? props.deliveryLabel(status()) : undefined}
        >
          <span class="msg-inline-time">{formatMessageTime(msg().sentAtMs)}</span>
          <Show when={isOwn()}>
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

    return (
      <div
        class={`msg-row${isOwn() ? " own" : " peer"} cluster-${clusterPos()}${isGrouped() ? " grouped" : ""}${isPickerOpen() ? " picker-open" : ""}${isPopoverAbove() ? " popover-above" : ""}`}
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
            tabIndex={props.canSend() ? 0 : undefined}
          >
            <Show when={props.canSend()}>
              <div
                class="quick-reaction-bar"
                role="toolbar"
                aria-label={props.dict().addReaction}
              >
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
              </div>
              <Show when={isPickerOpen()}>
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
                        return c.body.length === 0
                          ? " has-image media-only"
                          : " has-image";
                      }
                      return c.attachments.length > 0 ? " has-file" : "";
                    })()
              }`}
            >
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
                              return c.kind === "text" ? c.body : "";
                            })()}
                          </div>
                        </Show>
                        <Show
                          when={(() => {
                            const c = msg().content;
                            return c.kind === "text" && c.attachments.length > 0;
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
                                              spacekernel.vfs,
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
                                          spacekernel.vfs,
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
                            if (c.kind !== "text" || c.attachments.length === 0) {
                              return true;
                            }
                            const lastAtt = c.attachments[c.attachments.length - 1];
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
                          return c.kind === "text" ? c.body : "";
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
                      refreshKey={props.boardRefreshById()[board().boardId] ?? 0}
                      onOpen={() => props.onOpenBoardModal(board())}
                    />
                    {renderInlineMeta("block-foot")}
                  </>
                )}
              </Show>
            </div>
          </div>
        </div>

        <Show when={msgReactions().length > 0}>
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
    return (
      <div
        class="msg-row own failed"
        data-failed-id={draft().clientMessageId}
      >
        <div class="msg-bubble">
          <Show when={draft().body.length > 0}>
            <div>{draft().body}</div>
          </Show>
          <Show
            when={(() => {
              const att = draft().attachment;
              return att.kind === "ready" ? att.file : null;
            })()}
          >
            {(att) => <span class="ns-pill">{att().name}</span>}
          </Show>
          <Show
            when={(() => {
              const att = draft().attachment;
              return att.kind === "corrupt" ? att : null;
            })()}
          >
            {(corrupt) => (
              <span class="ns-pill ns-pill-warn">
                {corrupt().name
                  ? `${corrupt().name} · ${props.dict().draftAttachmentCorruptShort}`
                  : props.dict().draftAttachmentCorruptShort}
              </span>
            )}
          </Show>
        </div>
        <div class="msg-foot">
          <span>{props.dict().failedToSend}</span>
          <Show when={draft().attachment.kind !== "corrupt"}>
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
                  parts.push(
                    r.kind === "message" && r.isGrouped ? "grouped" : "spaced",
                  );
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
                      if (initialRow.kind === "message") {
                        let lastValid = initialRow;
                        const msgRow = createMemo(() => {
                          const cur = rows()[vRow.index];
                          if (cur && cur.kind === "message" && cur.key === key) {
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
                          if (cur && cur.kind === "failed" && cur.key === key) {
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
  );
}

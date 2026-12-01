import {
  createEffect,
  createMemo,
  createSignal,
  For,
  onCleanup,
  onMount,
  Show,
  type Accessor,
  type JSX,
} from "solid-js";
import { createVirtualizer } from "@tanstack/solid-virtual";
import type {
  AssistantMessage,
  TextContent,
  ThinkingContent,
  ToolCall,
  ToolResultMessage,
} from "@earendil-works/pi-ai";
import { localizeSpaceKernelErrorCode } from "@spacekernel/sdk";
import { useLocale } from "@spacekernel/sdk-solid";
import {
  BranchIcon,
  CheckIcon,
  ChevronRightIcon,
  CompressIcon,
  CopyIcon,
  FileIcon,
  ImageIcon,
  NsCollapsible,
  NsCollapsibleContent,
  NsCollapsibleTrigger,
  RefreshCwIcon,
  SparklesIcon,
} from "@spacekernel/ui";
import {
  middleTruncateAttachmentName,
  parseUserMessageSegments,
} from "../attachments/attachmentStore";
import type {
  ActivePlanSummary,
  ApprovalRequestRecord,
  DelegationRecord,
  PlanApprovalRequestPayload,
  PlanApprovalRequestRecord,
  RuntimeRequestRecord,
  RuntimeRequestResolution,
  TimelineItem,
  TurnSpeedMetrics,
} from "../domain/types";
import { resolveModelDisplayName } from "../llm/modelCatalog";
import type { AgentMessages } from "../locales";
import {
  formatDurationCompact,
  formatSpeedMetrics,
} from "../plugins/features/tokenSpeedPlugin";
import {
  resolveProviderLogoId,
  type ModelsDevCatalogMap,
} from "../query/queryClient";
import type { FeedApiHandle } from "../state/useAgentState";
import {
  presentUserTimelineItem,
  type UserTimelineItem,
} from "../threads/syntheticBlocks";
import { findFeedBlockIndexByEntryUuid } from "../threads/threadUiHelpers";
import { extractAssistantTurnText } from "../utils/clipboard";
import { MarkdownView, renderInlineMarkdown } from "./MarkdownView";
import { ProviderLogoMask } from "./ProviderLogoMask";
import { ProposedPlanCard, SystemNoticeChip } from "./RuntimeRequestPanels";
import { computeNextStickState } from "./scrollFollow";
import { SkillEnvelopePill, SyntheticEnvelopeCard } from "./SyntheticUserBubble";
import { ToolCallCard } from "./ToolCard";

export interface AssistantStep {
  msg: AssistantMessage;
  entryUuid: string | null;
  isLive: boolean;
}

export type FeedBlock =
  | {
      kind: "compaction";
      key: string;
      entryUuid: string;
      item: Extract<TimelineItem, { kind: "compaction" }>;
    }
  | {
      kind: "notice";
      key: string;
      entryUuid: string;
      item: Extract<TimelineItem, { kind: "notice" }>;
    }
  | {
      kind: "custom";
      key: string;
      entryUuid: string;
      item: Extract<TimelineItem, { kind: "custom" }>;
    }
  | {
      kind: "user";
      key: string;
      entryUuid: string;
      item: UserTimelineItem;
    }
  | {
      kind: "assistant_turn";
      key: string;
      entryUuid?: string;
      steps: AssistantStep[];
      isLive: boolean;
    };

export function formatTokenCount(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1000) return `${(n / 1000).toFixed(1)}k`;
  return String(n);
}

export function buildToolResultsMap(
  timeline: ReadonlyArray<TimelineItem>,
): Map<string, ToolResultMessage> {
  const map = new Map<string, ToolResultMessage>();
  for (const item of timeline) {
    if (item.kind === "tool_result") {
      map.set(item.message.toolCallId, item.message);
    }
  }
  return map;
}

export function projectHistoricalBlocks(
  timeline: ReadonlyArray<TimelineItem>,
  opts?: { includeCompactions?: boolean },
): FeedBlock[] {
  const includeCompactions = opts?.includeCompactions ?? true;
  const blocks: FeedBlock[] = [];
  let currentTurn: Extract<FeedBlock, { kind: "assistant_turn" }> | null = null;
  let lastAnchorKey = "root";

  for (const item of timeline) {
    if (item.kind === "tool_result") continue;
    if (item.kind === "compaction") {
      if (!includeCompactions) continue;
      currentTurn = null;
      const key = `compact_${item.id}`;
      lastAnchorKey = key;
      blocks.push({
        kind: "compaction",
        key,
        entryUuid: item.id,
        item,
      });
    } else if (item.kind === "notice") {
      currentTurn = null;
      const key = `notice_${item.id}`;
      lastAnchorKey = key;
      blocks.push({
        kind: "notice",
        key,
        entryUuid: item.id,
        item,
      });
    } else if (item.kind === "custom") {
      currentTurn = null;
      const key = `custom_${item.id}`;
      lastAnchorKey = key;
      blocks.push({
        kind: "custom",
        key,
        entryUuid: item.id,
        item,
      });
    } else if (item.kind === "user") {
      currentTurn = null;
      const key = `user_${item.id}`;
      lastAnchorKey = key;
      blocks.push({
        kind: "user",
        key,
        entryUuid: item.id,
        item,
      });
    } else if (item.kind === "assistant") {
      const step: AssistantStep = {
        msg: item.message,
        entryUuid: item.id,
        isLive: false,
      };
      if (currentTurn) {
        currentTurn.steps.push(step);
      } else {
        currentTurn = {
          kind: "assistant_turn",
          key: `turn_after_${lastAnchorKey}`,
          entryUuid: item.id,
          steps: [step],
          isLive: false,
        };
        blocks.push(currentTurn);
      }
    }
  }
  return blocks;
}

export function appendLiveStreamingStep(
  base: FeedBlock[],
  live: AssistantMessage | null,
): FeedBlock[] {
  if (!live) return base;
  const liveStep: AssistantStep = { msg: live, entryUuid: null, isLive: true };
  const tail = base[base.length - 1];
  if (tail && tail.kind === "assistant_turn") {
    return [
      ...base.slice(0, -1),
      {
        ...tail,
        steps: [...tail.steps, liveStep],
        isLive: true,
      },
    ];
  }
  const prevAnchorKey = tail ? tail.key : "root";
  return [
    ...base,
    {
      kind: "assistant_turn",
      key: `turn_after_${prevAnchorKey}`,
      steps: [liveStep],
      isLive: true,
    },
  ];
}

export interface ConversationFeedProps {
  variant: "main" | "side";
  timeline: Accessor<TimelineItem[]>;
  streamingMessage: Accessor<AssistantMessage | null>;
  isRunning: Accessor<boolean>;
  showStreamingPill?: Accessor<boolean>;
  pendingToolIds: Accessor<Set<string>>;
  toolLiveDetails?: Accessor<Record<string, Record<string, unknown>>>;
  requests?: Accessor<RuntimeRequestRecord[]>;
  activePlan?: Accessor<ActivePlanSummary | null>;
  delegations?: Accessor<DelegationRecord[]>;
  runningThreadIds: Accessor<Set<string>>;
  isDark: Accessor<boolean>;
  providerLogos: Accessor<Record<string, string>>;
  modelsCatalog: Accessor<ModelsDevCatalogMap | null>;
  fallbackProviderId?: Accessor<string | undefined>;
  fallbackModelId?: Accessor<string | undefined>;
  t: Accessor<AgentMessages>;
  showTurnHeader?: boolean;
  showTurnFooter?: boolean;
  showUserActions?: boolean;
  includeCompactions?: boolean;
  copiedMsgKey?: Accessor<string | null>;
  onCopyMessage?: (key: string, text: string) => void;
  canFork?: Accessor<boolean>;
  onForkFromEntry?: (entryUuid: string) => void;
  onRetryTurn?: (entryUuid?: string) => void;
  getTurnSpeedMetrics?: (msg: AssistantMessage) => TurnSpeedMetrics | null;
  liveSpeedBadge?: Accessor<string | null>;
  vfsPreviewUrlCache?: Accessor<Record<string, string>>;
  ensureVfsImagePreviewUrl?: (path: string) => void;
  onPreviewImage?: (img: { src: string; alt: string }) => void;
  onResolveRequest?: (
    reqId: string,
    res: RuntimeRequestResolution,
  ) => void | Promise<void>;
  onOpenThread?: (threadId: string) => void;
  onCancelTask?: (taskId: string) => void;
  onCompactedMatchNotice?: () => void;
  composerInsetPx?: Accessor<number>;
  isAtBottom?: Accessor<boolean>;
  onAtBottomChange?: (atBottom: boolean) => void;
  onFeedClick?: () => void;
  onRegisterFeedApi?: (api: FeedApiHandle) => void;
  emptyFallback?: JSX.Element;
  renderJumpToLatest?: (
    scrollToBottom: (force?: boolean, opts?: { smooth?: boolean }) => void,
  ) => JSX.Element;
}

function summarizeTurnFooter(
  steps: AssistantStep[],
  getTurnSpeedMetrics?: (msg: AssistantMessage) => TurnSpeedMetrics | null,
) {
  let totalTokens = 0;
  let totalPrompt = 0;
  let totalOutput = 0;
  let totalCached = 0;
  let modelName = "";
  let providerId = "";
  let lastEntryUuid: string | null = null;
  let speedOutTokens = 0;
  let speedDurationMs = 0;
  let firstTtftMs: number | null = null;
  let speedEstimated = false;

  for (const step of steps) {
    if (step.msg.model) modelName = step.msg.model;
    if (step.msg.provider) providerId = step.msg.provider;
    if (step.entryUuid) lastEntryUuid = step.entryUuid;
    const u = step.msg.usage;
    totalTokens += u.totalTokens;
    totalOutput += u.output;
    totalCached += u.cacheRead;
    const stepPrompt =
      step.msg.api === "anthropic-messages"
        ? u.input + u.cacheRead + u.cacheWrite
        : Math.max(u.input, u.cacheRead);
    totalPrompt += stepPrompt;

    const m = getTurnSpeedMetrics?.(step.msg);
    if (m) {
      speedOutTokens += m.outputTokens;
      speedDurationMs += m.durationMs;
      if (firstTtftMs === null) firstTtftMs = m.ttftMs;
      if (m.estimated) speedEstimated = true;
    }
  }

  const cachePct =
    totalPrompt > 0 && totalCached > 0
      ? Math.min(100, Math.round((totalCached / totalPrompt) * 100))
      : 0;
  const speed: TurnSpeedMetrics | null =
    speedOutTokens > 0 && firstTtftMs !== null
      ? {
          ttftMs: firstTtftMs,
          durationMs: Math.max(1, speedDurationMs),
          outputTokens: speedOutTokens,
          tokPerSec: Number(
            (speedOutTokens / Math.max(0.05, speedDurationMs / 1000)).toFixed(1),
          ),
          estimated: speedEstimated,
        }
      : null;

  return {
    modelName,
    providerId,
    totalTokens,
    totalPrompt,
    totalOutput,
    totalCached,
    cachePct,
    lastEntryUuid,
    speed,
  };
}

export function ConversationFeed(props: ConversationFeedProps) {
  const [highlightedJump, setHighlightedJump] = createSignal<{
    entryUuid: string;
    query?: string;
    seq: number;
  } | null>(null);

  let feedEl: HTMLDivElement | undefined;
  let contentEl: HTMLDivElement | undefined;
  let stickToBottom = true;
  let lastScrollTop = 0;
  let programmaticWrite = false;
  let chaseRaf: number | null = null;
  let settleRaf: number | null = null;
  let smoothSettleTimer: ReturnType<typeof setTimeout> | null = null;
  let jumpSeq = 0;
  let jumpClearTimer: ReturnType<typeof setTimeout> | null = null;

  const isMain = () => props.variant === "main";
  const showHeader = () => props.showTurnHeader ?? isMain();
  const showFooter = () => props.showTurnFooter ?? isMain();
  const showUserActions = () => props.showUserActions ?? isMain();
  const includeCompactions = () => props.includeCompactions ?? isMain();

  const toolResultsById = createMemo(() => buildToolResultsMap(props.timeline()));

  const historicalBlocks = createMemo<FeedBlock[]>(() =>
    projectHistoricalBlocks(props.timeline(), {
      includeCompactions: includeCompactions(),
    }),
  );

  const feedBlocks = createMemo<FeedBlock[]>(() =>
    appendLiveStreamingStep(historicalBlocks(), props.streamingMessage()),
  );

  const feedVirtualizer = createVirtualizer({
    get count() {
      return isMain() ? feedBlocks().length : 0;
    },
    getScrollElement: () => (isMain() ? (feedEl ?? null) : null),
    getItemKey: (index) => feedBlocks()[index]?.key ?? index,
    estimateSize: (index) => {
      const b = feedBlocks()[index];
      if (!b) return 96;
      if (b.kind === "compaction") return 46;
      if (b.kind === "notice") return 34;
      if (b.kind === "user" || b.kind === "custom") return 56;
      return 160;
    },
    measureElement: (el) => Math.ceil(el.getBoundingClientRect().height),
    overscan: 6,
  });

  const remeasureVisible = () => {
    if (!isMain() || !feedEl) return;
    for (const node of feedEl.querySelectorAll<HTMLElement>(".feed-virtual-item[data-index]")) {
      feedVirtualizer.measureElement(node);
    }
  };

  const scheduleRemeasure = () => {
    if (isMain()) requestAnimationFrame(remeasureVisible);
  };

  const clearScheduledScrolls = () => {
    if (chaseRaf !== null) {
      cancelAnimationFrame(chaseRaf);
      chaseRaf = null;
    }
    if (settleRaf !== null) {
      cancelAnimationFrame(settleRaf);
      settleRaf = null;
    }
    if (smoothSettleTimer !== null) {
      clearTimeout(smoothSettleTimer);
      smoothSettleTimer = null;
    }
  };

  const snapToBottomNow = () => {
    if (!feedEl) return;
    programmaticWrite = true;
    feedEl.scrollTop = feedEl.scrollHeight;
    lastScrollTop = feedEl.scrollTop;
    queueMicrotask(() => {
      programmaticWrite = false;
    });
  };

  const scrollToBottom = (force = false, opts?: { smooth?: boolean }) => {
    if (!force && !stickToBottom) return;
    if (force) {
      stickToBottom = true;
      props.onAtBottomChange?.(true);
    }
    const smooth = Boolean(opts?.smooth);
    if (force || smooth) {
      clearScheduledScrolls();
    } else if (chaseRaf !== null) {
      return;
    }
    chaseRaf = requestAnimationFrame(() => {
      chaseRaf = null;
      if (!feedEl) return;
      if (!force && !stickToBottom) return;
      if (isMain()) remeasureVisible();
      if (smooth && typeof feedEl.scrollTo === "function") {
        feedEl.scrollTo({ top: feedEl.scrollHeight, behavior: "smooth" });
        smoothSettleTimer = setTimeout(() => {
          smoothSettleTimer = null;
          if (!feedEl || !stickToBottom) return;
          if (isMain()) remeasureVisible();
          const dist = feedEl.scrollHeight - feedEl.scrollTop - feedEl.clientHeight;
          if (dist > 4) {
            snapToBottomNow();
          }
        }, 260);
      } else {
        snapToBottomNow();
        if (isMain()) {
          settleRaf = requestAnimationFrame(() => {
            settleRaf = null;
            if (!feedEl || !stickToBottom) return;
            remeasureVisible();
            const dist = feedEl.scrollHeight - feedEl.scrollTop - feedEl.clientHeight;
            if (dist > 4) {
              snapToBottomNow();
            }
          });
        }
      }
    });
  };

  const triggerJumpHighlight = (entryUuid: string, query?: string) => {
    if (jumpClearTimer) {
      clearTimeout(jumpClearTimer);
      jumpClearTimer = null;
    }
    const seq = ++jumpSeq;
    setHighlightedJump({ entryUuid, query: query?.trim() || undefined, seq });
    jumpClearTimer = setTimeout(() => {
      setHighlightedJump((cur) => (cur?.seq === seq ? null : cur));
      jumpClearTimer = null;
    }, 3200);
  };

  const jumpToEventId = (eventId: string, highlightQuery?: string) => {
    const blocks = feedBlocks();
    let idx = findFeedBlockIndexByEntryUuid(blocks, eventId);
    if (idx < 0) {
      idx = blocks.findIndex(
        (b) =>
          b.kind === "assistant_turn" &&
          b.steps.some((st) => st.entryUuid === eventId),
      );
    }
    let highlightTargetUuid = eventId;
    let compactedFallback = false;

    if (idx < 0) {
      for (let i = blocks.length - 1; i >= 0; i -= 1) {
        const b = blocks[i];
        if (b?.kind === "compaction") {
          idx = i;
          highlightTargetUuid = b.item.id;
          compactedFallback = true;
          break;
        }
      }
    }
    if (idx < 0) return;

    stickToBottom = false;
    clearScheduledScrolls();
    props.onAtBottomChange?.(false);

    const scrollPass = (attempt: number) => {
      if (isMain()) feedVirtualizer.scrollToIndex(idx, { align: "center" });
      requestAnimationFrame(() => {
        remeasureVisible();
        requestAnimationFrame(() => {
          const targetEl = feedEl?.querySelector<HTMLElement>(
            `[data-entry-uuid="${highlightTargetUuid}"]`,
          );
          if (targetEl && feedEl) {
            const containerRect = feedEl.getBoundingClientRect();
            const targetRect = targetEl.getBoundingClientRect();
            const safeBottom = containerRect.bottom - (props.composerInsetPx?.() ?? 0);
            if (targetRect.bottom > safeBottom) {
              feedEl.scrollTop += targetRect.bottom - safeBottom + 18;
            } else if (targetRect.top < containerRect.top + 64) {
              feedEl.scrollTop -= containerRect.top + 64 - targetRect.top;
            }
          } else if (attempt < 2) {
            scrollPass(attempt + 1);
            return;
          }
          triggerJumpHighlight(
            highlightTargetUuid,
            compactedFallback ? undefined : highlightQuery,
          );
          if (compactedFallback) props.onCompactedMatchNotice?.();
        });
      });
    };

    requestAnimationFrame(() => scrollPass(0));
  };

  const scrollToMainApproval = () => {
    const el = feedEl?.querySelector<HTMLElement>(
      '[data-testid="tool-approval-card"], [data-testid="proposed-plan-card"]',
    );
    if (el) el.scrollIntoView({ behavior: "smooth", block: "center" });
    else scrollToBottom(true);
  };

  onMount(() => {
    props.onRegisterFeedApi?.({
      scrollToBottom,
      remeasureVisible,
      jumpToEventId,
      scrollToMainApproval,
    });

    let lastFeedWidth = feedEl?.clientWidth ?? 0;
    const feedRo =
      typeof ResizeObserver !== "undefined" && feedEl
        ? new ResizeObserver(() => {
            const w = feedEl?.clientWidth ?? 0;
            if (isMain() && w > 0 && w !== lastFeedWidth) {
              lastFeedWidth = w;
              requestAnimationFrame(() => {
                remeasureVisible();
                if (stickToBottom) scrollToBottom(false);
              });
            }
          })
        : null;
    if (feedEl && feedRo) feedRo.observe(feedEl);

    const contentRo =
      typeof ResizeObserver !== "undefined" && contentEl
        ? new ResizeObserver(() => {
            if (stickToBottom) {
              scrollToBottom(false);
            }
          })
        : null;
    if (contentEl && contentRo) contentRo.observe(contentEl);

    onCleanup(() => {
      feedRo?.disconnect();
      contentRo?.disconnect();
      clearScheduledScrolls();
      if (jumpClearTimer) clearTimeout(jumpClearTimer);
    });
  });

  createEffect(() => {
    feedBlocks();
    props.streamingMessage();
    props.requests?.();
    if (isMain()) {
      requestAnimationFrame(() => {
        remeasureVisible();
        if (stickToBottom) scrollToBottom(false);
      });
    } else if (stickToBottom) {
      scrollToBottom(false);
    }
  });

  let prevInset = props.composerInsetPx?.() ?? 124;
  createEffect(() => {
    if (!isMain() || !props.composerInsetPx) return;
    const nextInset = props.composerInsetPx();
    const delta = nextInset - prevInset;
    prevInset = nextInset;
    if (delta > 0 && stickToBottom && feedEl) {
      requestAnimationFrame(() => {
        if (feedEl && stickToBottom) {
          programmaticWrite = true;
          feedEl.scrollTop += delta;
          lastScrollTop = feedEl.scrollTop;
          queueMicrotask(() => {
            programmaticWrite = false;
          });
        }
      });
    }
  });

  const handleScroll = () => {
    if (!feedEl) return;
    if (programmaticWrite) {
      lastScrollTop = feedEl.scrollTop;
      return;
    }
    const nextStick = computeNextStickState({
      scrollTop: feedEl.scrollTop,
      scrollHeight: feedEl.scrollHeight,
      clientHeight: feedEl.clientHeight,
      lastScrollTop,
      wasSticking: stickToBottom,
    });
    lastScrollTop = feedEl.scrollTop;
    if (nextStick !== stickToBottom) {
      stickToBottom = nextStick;
      if (!nextStick) {
        clearScheduledScrolls();
      }
      props.onAtBottomChange?.(nextStick);
    }
  };

  const matchApprovalRequestForCall = (
    callId: string,
    mode: "pending" | "expired",
  ): ApprovalRequestRecord | undefined => {
    const reqs = props.requests?.() ?? [];
    for (let i = reqs.length - 1; i >= 0; i -= 1) {
      const r = reqs[i]!;
      if (r.kind !== "approval") continue;
      const p = r.payload;
      if (p.toolCallId !== callId && p.parentToolCallId !== callId) continue;
      if (mode === "pending") {
        if (r.status === "pending" && r.responseCapability === "live") return r;
      } else if (
        r.status === "expired" ||
        (r.status === "pending" && r.responseCapability === "not_resumable")
      ) {
        return r;
      }
    }
    return undefined;
  };

  const matchPlanRequestForCall = (
    callId: string,
  ): PlanApprovalRequestRecord | undefined => {
    const reqs = props.requests?.() ?? [];
    for (let i = reqs.length - 1; i >= 0; i -= 1) {
      const r = reqs[i]!;
      if (r.kind !== "plan_approval") continue;
      if (r.payload.toolCallId === callId) return r;
    }
    return undefined;
  };

  const resolvePlanCardData = (
    tc: ToolCall,
    res: ToolResultMessage | undefined,
    planReq: PlanApprovalRequestRecord | undefined,
  ): {
    payload: PlanApprovalRequestPayload;
    statusOverride?: "proposed" | "approved";
  } | null => {
    if (res?.isError) return null;
    const active = props.activePlan?.() ?? null;
    if (planReq) {
      const payload = planReq.payload;
      const statusOverride =
        planReq.status === "resolved" &&
        planReq.resolution.decision === "approve_plan"
          ? "approved"
          : planReq.status === "pending"
            ? "proposed"
            : active?.planId === payload.planId
              ? active.status
              : "proposed";
      return { payload, statusOverride };
    }
    const d =
      res?.details && typeof res.details === "object"
        ? (res.details as Record<string, unknown>)
        : null;
    const args = (tc.arguments ?? {}) as Record<string, unknown>;
    const markdown =
      (typeof d?.markdown === "string" && d.markdown) ||
      (typeof args.markdown === "string" && args.markdown) ||
      (typeof args.plan === "string" && args.plan) ||
      "";
    const title =
      (typeof d?.title === "string" && d.title) ||
      (typeof args.title === "string" && args.title) ||
      "";
    const path = typeof d?.path === "string" ? d.path : "";
    const planId = typeof d?.planId === "string" ? d.planId : tc.id;
    if (!markdown && !path) return null;
    return {
      payload: {
        planId,
        title: title || "Proposed Plan",
        path: path || active?.path || "/var/plans/plan.md",
        markdown,
        toolCallId: tc.id,
      },
      statusOverride:
        active && (active.planId === planId || active.path === path)
          ? active.status
          : "proposed",
    };
  };

  const renderAssistantStepContent = (step: AssistantStep) => {
    const msg = step.msg;
    const thinkingBlocks = msg.content.filter(
      (b): b is ThinkingContent => b.type === "thinking" && b.thinking.length > 0,
    );
    const textBlocks = msg.content.filter(
      (b): b is TextContent => b.type === "text" && b.text.length > 0,
    );
    const toolCalls = msg.content.filter(
      (b): b is ToolCall => b.type === "toolCall",
    );
    const isJumpHit = () =>
      Boolean(step.entryUuid && highlightedJump()?.entryUuid === step.entryUuid);
    const jumpQuery = () => (isJumpHit() ? highlightedJump()?.query : undefined);

    return (
      <div
        class={`flex flex-col gap-2${isJumpHit() ? " is-jump-highlighted" : ""}`}
        data-entry-uuid={step.entryUuid ?? undefined}
      >
        <Show when={thinkingBlocks.length > 0}>
          <NsCollapsible
            defaultOpen={step.isLive && textBlocks.length === 0}
            onOpenChange={scheduleRemeasure}
            class="overflow-visible bg-transparent"
          >
            <NsCollapsibleTrigger class="group -ml-1.5 inline-flex min-h-[26px] w-auto items-center gap-[7px] rounded-[7px] px-1.5 py-[3px] text-[0.75rem] leading-[1.2] font-normal text-ui-muted select-none hover:bg-ui-ink/[0.045] hover:text-ui-ink">
              <span class="inline-block h-[5px] w-[5px] shrink-0 rounded-full bg-ui-primary opacity-55" />
              <span>{props.t().thinking}</span>
              <span
                class="ml-0.5 inline-flex shrink-0 items-center justify-center text-ui-muted opacity-55 transition duration-150 group-data-[expanded]:rotate-90 group-data-[expanded]:opacity-90"
                aria-hidden="true"
              >
                <ChevronRightIcon size={12} />
              </span>
            </NsCollapsibleTrigger>
            <NsCollapsibleContent>
              <div class="my-1 ml-1 border-l-2 border-ag-rim-strong py-1 pl-3 text-[0.75rem] break-words whitespace-pre-wrap text-ui-muted">
                {thinkingBlocks.map((b) => b.thinking).join("\n\n")}
              </div>
            </NsCollapsibleContent>
          </NsCollapsible>
        </Show>

        <Show when={textBlocks.length > 0}>
          <MarkdownView
            text={textBlocks.map((b) => b.text).join("\n\n")}
            isDark={props.isDark()}
            copyLabel={props.t().copyCode}
            copiedLabel={props.t().copied}
            viewDiagramLabel={props.t().viewDiagram}
            viewCodeLabel={props.t().viewCode}
            highlightQuery={jumpQuery()}
          />
        </Show>

        <Show when={toolCalls.length > 0}>
          <div class="flex flex-col gap-px">
            <For each={toolCalls}>
              {(tc) => {
                const res = () => toolResultsById().get(tc.id);
                if (tc.name === "propose_plan") {
                  const planReq = () => matchPlanRequestForCall(tc.id);
                  const planData = () =>
                    resolvePlanCardData(tc, res(), planReq());
                  return (
                    <Show
                      when={planData()}
                      fallback={
                        <ToolCallCard
                          toolCall={tc}
                          result={res()}
                          liveDetails={props.toolLiveDetails?.()[tc.id]}
                          running={props.pendingToolIds().has(tc.id)}
                          t={props.t}
                        />
                      }
                    >
                      {(pd) => (
                        <ProposedPlanCard
                          request={planReq()}
                          payload={pd().payload}
                          statusOverride={pd().statusOverride}
                          isDark={props.isDark()}
                          t={props.t}
                          onResolve={
                            planReq()?.status === "pending" && props.onResolveRequest
                              ? (resolution) =>
                                  props.onResolveRequest!(
                                    planReq()!.requestId,
                                    resolution,
                                  )
                              : undefined
                          }
                        />
                      )}
                    </Show>
                  );
                }

                const approval = () =>
                  matchApprovalRequestForCall(tc.id, "pending");
                const expired = () =>
                  approval()
                    ? undefined
                    : matchApprovalRequestForCall(tc.id, "expired");
                const detailsObj = () => {
                  const r = res();
                  if (r?.details && typeof r.details === "object") {
                    return r.details as Record<string, unknown>;
                  }
                  const live = props.toolLiveDetails?.()[tc.id];
                  return live && typeof live === "object" ? live : null;
                };
                const liveSub = () => {
                  const d = detailsObj();
                  const tid =
                    (typeof d?.childThreadId === "string" && d.childThreadId) ||
                    (typeof d?.targetThreadId === "string" &&
                      d.targetThreadId) ||
                    (typeof d?.threadId === "string" && d.threadId) ||
                    null;
                  const taskId = typeof d?.taskId === "string" ? d.taskId : null;
                  const subs = props.delegations?.() ?? [];
                  return (
                    (taskId && subs.find((x) => x.taskId === taskId)) ||
                    (tid && subs.find((x) => x.childThreadId === tid)) ||
                    undefined
                  );
                };
                const linkedTid = () => {
                  const d = detailsObj();
                  return (
                    (typeof d?.childThreadId === "string" && d.childThreadId) ||
                    (typeof d?.targetThreadId === "string" &&
                      d.targetThreadId) ||
                    (typeof d?.threadId === "string" && d.threadId) ||
                    liveSub()?.childThreadId ||
                    null
                  );
                };
                return (
                  <ToolCallCard
                    toolCall={tc}
                    result={res()}
                    liveDetails={props.toolLiveDetails?.()[tc.id]}
                    running={props.pendingToolIds().has(tc.id)}
                    pendingApproval={approval()}
                    expiredRequest={expired()}
                    onResolveRequest={props.onResolveRequest}
                    liveSubagent={liveSub()}
                    isLinkedThreadRunning={Boolean(
                      linkedTid() && props.runningThreadIds().has(linkedTid()!),
                    )}
                    onOpenThread={props.onOpenThread}
                    onCancelTask={props.onCancelTask}
                    t={props.t}
                  />
                );
              }}
            </For>
          </div>
        </Show>

        <Show when={msg.errorMessage}>
          <div class="rounded-[9px] bg-ui-error-container px-2.5 py-2 text-[0.75rem] text-ui-on-error-container">
            <span>
              {props.t().errorPrefix}{" "}
              {(() => {
                const raw = (msg.errorMessage ?? "").trim();
                const d = props.t();
                if (raw === "Assistant run failed") return d.assistantRunFailed;
                if (raw === "Aborted" || raw === "Cancelled") {
                  return localizeSpaceKernelErrorCode("Cancelled", useLocale()());
                }
                return raw;
              })()}
            </span>
            <Show
              when={
                !props.isRunning() &&
                msg.stopReason === "error" &&
                props.onRetryTurn
              }
            >
              <button
                type="button"
                class="ml-1.5 inline-flex cursor-pointer items-center gap-1 rounded-md border border-ui-error/45 bg-transparent px-[7px] py-0.5 font-[inherit] text-[0.6875rem] font-semibold text-inherit hover:bg-ui-error/14"
                data-testid="agent-retry-btn"
                onClick={() => props.onRetryTurn?.(step.entryUuid ?? undefined)}
              >
                <RefreshCwIcon size={10} />
                <span>{props.t().retryTurn}</span>
              </button>
            </Show>
          </div>
        </Show>
      </div>
    );
  };

  const renderFeedBlock = (b: FeedBlock) => {
    if (b.kind === "compaction") {
      return (
        <NsCollapsible
          onOpenChange={scheduleRemeasure}
          class={`overflow-visible bg-transparent${
            highlightedJump()?.entryUuid === b.item.id
              ? " is-jump-highlighted"
              : ""
          }`}
          data-entry-uuid={b.item.id}
          data-testid="agent-compaction-card"
        >
          <NsCollapsibleTrigger class="group flex items-center gap-3 py-0.5 select-none">
            <span class="h-px flex-1 bg-ag-rim" aria-hidden="true" />
            <span class="inline-flex min-h-7 items-center gap-[7px] rounded-full border border-ag-rim bg-ag-chat px-[11px] py-1 text-[0.7188rem] leading-[1.2] font-medium text-ui-muted transition group-hover:border-ag-rim-strong group-hover:bg-ag-card group-hover:text-ui-ink">
              <span
                class="inline-flex shrink-0 items-center justify-center text-ui-primary opacity-85"
                aria-hidden="true"
              >
                <CompressIcon size={12} />
              </span>
              <span>
                {props.t().compactedBanner(formatTokenCount(b.item.tokensBefore))}
              </span>
              <span class="text-[0.6875rem] font-medium opacity-78">
                {props.t().compactionViewSummary}
              </span>
              <span
                class="inline-flex shrink-0 items-center justify-center text-ui-muted opacity-70 transition duration-150 group-data-[expanded]:rotate-90 group-data-[expanded]:opacity-100"
                aria-hidden="true"
              >
                <ChevronRightIcon size={12} />
              </span>
            </span>
            <span class="h-px flex-1 bg-ag-rim" aria-hidden="true" />
          </NsCollapsibleTrigger>
          <NsCollapsibleContent>
            <div class="mt-2 max-h-[240px] overflow-y-auto rounded-[10px] border border-ag-rim bg-ag-well px-3 py-2.5 text-[0.75rem]">
              <MarkdownView
                text={b.item.summary}
                isDark={props.isDark()}
                copyLabel={props.t().copyCode}
                copiedLabel={props.t().copied}
                viewDiagramLabel={props.t().viewDiagram}
                viewCodeLabel={props.t().viewCode}
              />
            </div>
          </NsCollapsibleContent>
        </NsCollapsible>
      );
    }

    if (b.kind === "notice") {
      return (
        <div class="ag-fade-up flex justify-center" data-entry-uuid={b.item.id}>
          <SystemNoticeChip item={b.item} />
        </div>
      );
    }

    if (b.kind === "custom") {
      return (
        <article
          class={`ag-fade-up flex w-full justify-start${
            highlightedJump()?.entryUuid === b.item.id
              ? " is-jump-highlighted"
              : ""
          }`}
          data-entry-uuid={b.item.id}
        >
          <div class="w-full overflow-hidden rounded-xl border border-ag-rim bg-ag-card">
            <div class="px-[11px] pt-2 pb-2.5 text-[0.7813rem]">
              <MarkdownView
                text={b.item.content}
                isDark={props.isDark()}
                copyLabel={props.t().copyCode}
                copiedLabel={props.t().copied}
                viewDiagramLabel={props.t().viewDiagram}
                viewCodeLabel={props.t().viewCode}
                highlightQuery={
                  highlightedJump()?.entryUuid === b.item.id
                    ? highlightedJump()?.query
                    : undefined
                }
              />
            </div>
          </div>
        </article>
      );
    }

    if (b.kind === "user") {
      const presented = createMemo(() => presentUserTimelineItem(b.item));
      const isJumpHit = () => highlightedJump()?.entryUuid === b.entryUuid;
      const jumpQuery = () => (isJumpHit() ? highlightedJump()?.query : undefined);
      const renderedText = createMemo(() => {
        const p = presented();
        if (p.kind === "normal") return p.text;
        if (p.kind === "skill") return p.args;
        return "";
      });
      const segments = createMemo(() => parseUserMessageSegments(renderedText()));
      const isStandaloneImageAt = (idx: number) => {
        const segs = segments();
        const prev = idx > 0 ? segs[idx - 1] : undefined;
        const next = idx + 1 < segs.length ? segs[idx + 1] : undefined;
        const prevOk =
          !prev ||
          (prev.type === "text" &&
            (/(?:^|\n)[ \t]*$/.test(prev.text) || prev.text.trim().length === 0));
        const nextOk =
          !next ||
          (next.type === "text" &&
            (/^[ \t]*\n/.test(next.text) || next.text.trim().length === 0));
        return prevOk && nextOk;
      };
      const isCopied = () => props.copiedMsgKey?.() === b.key;
      const syntheticItem = createMemo(() => {
        const p = presented();
        return p.kind === "normal" || p.kind === "skill" ? null : p;
      });
      const skillItem = createMemo(() => {
        const p = presented();
        return p.kind === "skill" ? p : null;
      });

      return (
        <Show
          when={syntheticItem()}
          fallback={
            <article
              class={`group ag-fade-up flex flex-col items-end gap-0.5${
                isJumpHit() ? " is-jump-highlighted" : ""
              }`}
              data-role="user"
              data-entry-uuid={b.entryUuid}
            >
              <div
                class="flex max-w-[84%] items-center gap-2 rounded-[16px_16px_4px_16px] border border-ag-rim/85 bg-ag-bubble-user px-3.5 py-[9px] text-ui-ink shadow-[var(--ag-shadow-xs)]"
                data-raw-text={b.item.text}
              >
                <div class="flex min-w-0 flex-col gap-2">
                  <Show when={skillItem()}>
                    {(sk) => (
                      <SkillEnvelopePill
                        name={sk().skillName}
                        skillPath={sk().skillPath}
                        t={props.t}
                      />
                    )}
                  </Show>
                  <div class="text-[0.8125rem] leading-[1.58] break-words whitespace-pre-wrap sm:text-[0.8438rem] [&_strong]:font-[650]">
                  <For each={segments()}>
                    {(seg, idx) => {
                      if (seg.type === "text") {
                        const segs = segments();
                        const i = idx();
                        const prevStandalone =
                          i > 0 &&
                          segs[i - 1]?.type === "image" &&
                          isStandaloneImageAt(i - 1);
                        const nextStandalone =
                          i + 1 < segs.length &&
                          segs[i + 1]?.type === "image" &&
                          isStandaloneImageAt(i + 1);
                        let display = seg.text;
                        if (prevStandalone && display.startsWith("\n")) {
                          display = display.slice(1);
                        }
                        if (nextStandalone && display.endsWith("\n")) {
                          display = display.slice(0, -1);
                        }
                        return display.length > 0 ? (
                          <>{renderInlineMarkdown(display, jumpQuery())}</>
                        ) : null;
                      }
                      if (seg.type === "file") {
                        return (
                          <span
                            class="mx-0.5 my-px inline-flex h-6 items-center gap-1 rounded-[7px] border border-ag-rim-strong/75 bg-ui-ink/[0.07] px-[7px] align-middle text-[0.75rem] leading-none font-medium text-ui-ink dark:bg-white/[0.09]"
                            title={seg.path}
                          >
                            <FileIcon size={11} />
                            <span>
                              {middleTruncateAttachmentName(seg.label, 34)}
                            </span>
                          </span>
                        );
                      }
                      const src = () => props.vfsPreviewUrlCache?.()[seg.path];
                      if (!src()) {
                        props.ensureVfsImagePreviewUrl?.(seg.path);
                      }
                      const standalone = isStandaloneImageAt(idx());
                      return standalone ? (
                        <div class="my-[5px] block">
                          <button
                            type="button"
                            class="inline-flex max-h-[150px] max-w-[220px] cursor-pointer items-center justify-center overflow-hidden rounded-[10px] border border-ag-rim-strong/80 bg-ag-card/70 p-0"
                            title={`${seg.label} (${seg.path})`}
                            onClick={() => {
                              const url = src();
                              if (url) {
                                props.onPreviewImage?.({
                                  src: url,
                                  alt: seg.label,
                                });
                              }
                            }}
                          >
                            <Show
                              when={src()}
                              fallback={
                                <span class="inline-flex h-12 w-16 items-center justify-center text-ui-muted">
                                  <ImageIcon size={16} />
                                </span>
                              }
                            >
                              <img
                                class="block h-auto max-h-[150px] w-auto max-w-[220px] object-cover"
                                src={src()!}
                                alt={seg.label}
                              />
                            </Show>
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          class="mx-[3px] my-px inline-flex h-6 cursor-pointer items-center gap-[5px] rounded-[7px] border border-ag-rim-strong/80 bg-ui-ink/[0.07] py-0 pr-[7px] pl-[3px] align-middle font-[inherit] text-[0.75rem] leading-none font-medium text-ui-ink transition hover:border-ui-primary/42 hover:bg-ui-ink/[0.11] dark:bg-white/[0.09]"
                          title={`${seg.label} (${seg.path})`}
                          onClick={() => {
                            const url = src();
                            if (url) {
                              props.onPreviewImage?.({
                                src: url,
                                alt: seg.label,
                              });
                            }
                          }}
                        >
                          <Show
                            when={src()}
                            fallback={
                              <span class="inline-flex h-[18px] w-[18px] items-center justify-center rounded-[4px] text-ui-muted">
                                <ImageIcon size={11} />
                              </span>
                            }
                          >
                            <img
                              class="block h-[18px] w-[18px] shrink-0 rounded-[4px] object-cover"
                              src={src()!}
                              alt={seg.label}
                            />
                          </Show>
                          <span>
                            {middleTruncateAttachmentName(seg.label, 34)}
                          </span>
                        </button>
                      );
                    }}
                  </For>
                </div>
              </div>
            </div>

            <Show when={showUserActions()}>
              <div class="-mr-1 inline-flex items-center gap-0.5">
                <Show when={(renderedText() || b.item.text).trim().length > 0}>
                  <button
                    type="button"
                    class={`inline-flex h-[22px] w-[22px] cursor-pointer items-center justify-center rounded-md border-none bg-transparent transition hover:bg-ui-surface-high hover:text-ui-ink hover:opacity-100 ${
                      isCopied()
                        ? "text-ui-success opacity-100"
                        : "text-ui-muted opacity-40 group-focus-within:opacity-78 group-hover:opacity-78"
                    }`}
                    data-testid="user-copy-msg-btn"
                    data-copied={isCopied() ? "true" : "false"}
                    title={isCopied() ? props.t().copied : props.t().copyMessage}
                    aria-label={
                      isCopied() ? props.t().copied : props.t().copyMessage
                    }
                    onClick={() =>
                      props.onCopyMessage?.(
                        b.key,
                        renderedText() || b.item.text,
                      )
                    }
                  >
                    <Show when={isCopied()} fallback={<CopyIcon size={12} />}>
                      <CheckIcon size={12} />
                    </Show>
                  </button>
                </Show>
                <Show when={props.canFork?.() && props.onForkFromEntry}>
                  <button
                    type="button"
                    class="inline-flex h-[22px] w-[22px] cursor-pointer items-center justify-center rounded-md border-none bg-transparent text-ui-muted opacity-40 transition group-focus-within:opacity-78 group-hover:opacity-78 hover:bg-ui-surface-high hover:text-ui-ink hover:opacity-100"
                    data-testid="user-fork-msg-btn"
                    title={props.t().forkFromHere}
                    aria-label={props.t().forkFromHere}
                    onClick={() => props.onForkFromEntry?.(b.entryUuid)}
                  >
                    <BranchIcon size={12} />
                  </button>
                </Show>
              </div>
            </Show>
          </article>
          }
        >
          {(syn) => (
            <article
              class={`ag-fade-up flex w-full justify-start${
                isJumpHit() ? " is-jump-highlighted" : ""
              }`}
              data-role="user"
              data-entry-uuid={b.entryUuid}
            >
              <SyntheticEnvelopeCard
                item={syn()}
                isDark={props.isDark()}
                highlightQuery={jumpQuery()}
                onOpenThread={props.onOpenThread}
                t={props.t}
              />
            </article>
          )}
        </Show>
      );
    }

    const lastStep = () => b.steps[b.steps.length - 1]!;
    const metaSummary = createMemo(() =>
      summarizeTurnFooter(b.steps, props.getTurnSpeedMetrics),
    );
    const turnCopyText = createMemo(() =>
      extractAssistantTurnText(b.steps.map((st) => st.msg)),
    );
    const logoUrl = () => {
      const ms = metaSummary();
      const lid = resolveProviderLogoId(
        ms.providerId || props.fallbackProviderId?.(),
        ms.modelName || props.fallbackModelId?.(),
        props.modelsCatalog() ?? undefined,
      );
      return lid ? props.providerLogos()[lid] : undefined;
    };
    const hasTelemetry = () => {
      const ms = metaSummary();
      return ms.totalTokens > 0 || ms.cachePct > 0 || Boolean(ms.speed);
    };
    const isCopied = () => props.copiedMsgKey?.() === b.key;

    return (
      <article
        class="group ag-fade-up flex flex-col gap-1.5"
        data-role="assistant"
      >
        <Show when={showHeader()}>
          <div class="flex items-center gap-1.5 leading-[1.25]">
            <span
              class={`inline-flex shrink-0 items-center justify-center text-ui-muted opacity-72${
                b.isLive ? " ag-pulse" : ""
              }`}
            >
              <Show when={logoUrl()} fallback={<SparklesIcon size={13} />}>
                {(url) => <ProviderLogoMask dataUrl={url()} size={13} />}
              </Show>
            </span>
            <span
              class="text-[0.75rem] leading-[1.2] font-medium tracking-[-0.01em] text-ui-muted"
              data-testid="agent-turn-sender"
            >
              {resolveModelDisplayName(
                lastStep().msg.model || props.t().assistantLabel,
                lastStep().msg.provider || props.fallbackProviderId?.(),
                props.modelsCatalog() ?? undefined,
              )}
            </span>
            <Show when={b.isLive && props.liveSpeedBadge?.()}>
              {(badge) => (
                <span
                  class="ml-auto text-[0.6563rem] leading-[1.2] font-normal text-ui-muted opacity-48 tabular-nums"
                  data-testid="agent-live-speed"
                >
                  {badge()}
                </span>
              )}
            </Show>
          </div>
        </Show>

        <div class="flex flex-col gap-2.5">
          <For each={b.steps}>
            {(step) => renderAssistantStepContent(step)}
          </For>

          <Show when={showFooter() && !b.isLive}>
            <div class="-mt-0.5 flex flex-wrap items-center gap-1.5">
              <div class="-ml-1 inline-flex items-center gap-0.5">
                <Show when={turnCopyText().length > 0}>
                  <button
                    type="button"
                    class={`inline-flex h-[22px] w-[22px] cursor-pointer items-center justify-center rounded-md border-none bg-transparent transition hover:bg-ui-surface-high hover:text-ui-ink hover:opacity-100 ${
                      isCopied()
                        ? "text-ui-success opacity-100"
                        : "text-ui-muted opacity-40 group-focus-within:opacity-78 group-hover:opacity-78"
                    }`}
                    data-testid="agent-copy-msg-btn"
                    data-copied={isCopied() ? "true" : "false"}
                    title={isCopied() ? props.t().copied : props.t().copyMessage}
                    aria-label={
                      isCopied() ? props.t().copied : props.t().copyMessage
                    }
                    onClick={() => props.onCopyMessage?.(b.key, turnCopyText())}
                  >
                    <Show when={isCopied()} fallback={<CopyIcon size={12} />}>
                      <CheckIcon size={12} />
                    </Show>
                  </button>
                </Show>
                <Show
                  when={
                    metaSummary().lastEntryUuid &&
                    props.canFork?.() &&
                    props.onForkFromEntry
                  }
                >
                  <button
                    type="button"
                    class="inline-flex h-[22px] w-[22px] cursor-pointer items-center justify-center rounded-md border-none bg-transparent text-ui-muted opacity-40 transition group-focus-within:opacity-78 group-hover:opacity-78 hover:bg-ui-surface-high hover:text-ui-ink hover:opacity-100"
                    data-testid="agent-fork-msg-btn"
                    title={props.t().forkFromHere}
                    aria-label={props.t().forkFromHere}
                    onClick={() =>
                      props.onForkFromEntry?.(metaSummary().lastEntryUuid!)
                    }
                  >
                    <BranchIcon size={12} />
                  </button>
                </Show>
              </div>

              <Show when={hasTelemetry()}>
                <div
                  class="ml-1 inline-flex flex-wrap items-center gap-[5px] text-[0.625rem] font-normal tracking-[0.01em] text-ui-muted/74 opacity-54 tabular-nums [&>span:not(:first-child)]:before:mr-[5px] [&>span:not(:first-child)]:before:opacity-45 [&>span:not(:first-child)]:before:content-['·']"
                  data-testid="agent-turn-telemetry"
                  title={[
                    metaSummary().modelName
                      ? `Model: ${metaSummary().modelName}`
                      : "",
                    metaSummary().totalTokens > 0
                      ? `Tokens: ${metaSummary().totalPrompt} in / ${metaSummary().totalOutput} out (${metaSummary().totalTokens} total)`
                      : "",
                    metaSummary().cachePct > 0
                      ? `KV Cache: ${metaSummary().totalCached} read (${metaSummary().cachePct}%)`
                      : "",
                    metaSummary().speed
                      ? props.t().speedTooltip(
                          metaSummary().speed!.tokPerSec.toFixed(1),
                          formatDurationCompact(metaSummary().speed!.ttftMs),
                          metaSummary().speed!.outputTokens,
                        )
                      : "",
                  ]
                    .filter(Boolean)
                    .join(" · ")}
                >
                  <Show when={metaSummary().totalTokens > 0}>
                    <span class="inline-flex items-center">
                      {formatTokenCount(metaSummary().totalTokens)} tok
                    </span>
                  </Show>
                  <Show when={metaSummary().speed}>
                    {(sp) => (
                      <span
                        class="inline-flex items-center"
                        data-testid="agent-speed-badge"
                      >
                        {formatSpeedMetrics(sp())}
                      </span>
                    )}
                  </Show>
                  <Show when={metaSummary().cachePct > 0}>
                    <span
                      class="inline-flex items-center"
                      data-testid="agent-cache-badge"
                    >
                      {props.t().cachedPct(metaSummary().cachePct)}
                    </span>
                  </Show>
                </div>
              </Show>
            </div>
          </Show>
        </div>
      </article>
    );
  };

  const streamingPill = () => (
    <Show when={props.showStreamingPill?.() ?? (props.isRunning() && !props.streamingMessage())}>
      <div class="ag-fade-up mt-1 inline-flex items-center gap-[7px] rounded-full bg-ui-surface-low px-[11px] py-1.5 text-[0.75rem] text-ui-muted">
        <span class="ag-pulse inline-block h-[5px] w-[5px] shrink-0 rounded-full bg-ui-primary" />
        <span class="leading-[1.2]">{props.t().streaming}</span>
      </div>
    </Show>
  );

  return (
    <Show
      when={isMain()}
      fallback={
        <div class="relative flex min-h-0 flex-1 flex-col overflow-hidden">
          <div
            class="flex min-h-0 flex-1 flex-col overflow-y-auto p-3.5"
            ref={feedEl}
            onScroll={handleScroll}
          >
            <div class="flex flex-col gap-3.5" ref={contentEl}>
              <For each={feedBlocks()}>{(b) => renderFeedBlock(b)}</For>
              {streamingPill()}
            </div>
          </div>
          {props.renderJumpToLatest?.(scrollToBottom)}
        </div>
      }
    >
      <>
        <main
          class="flex-1 overflow-y-auto px-4 pt-[18px] pb-3 sm:px-8 sm:pt-[26px] sm:pb-3 sm:text-[0.875rem] sm:leading-[1.68]"
          ref={feedEl}
          onScroll={handleScroll}
          onClick={props.onFeedClick}
        >
          <div class="mx-auto w-full max-w-[clamp(42.5rem,64cqi,54rem)]" ref={contentEl}>
            <Show when={feedBlocks().length > 0} fallback={props.emptyFallback}>
              <div
                class="relative w-full"
                style={{ height: `${feedVirtualizer.getTotalSize()}px` }}
              >
                <For each={feedVirtualizer.getVirtualItems()}>
                  {(vRow) => {
                    const block = () => feedBlocks()[vRow.index];
                    return (
                      <Show when={block()}>
                        {(b) => (
                          <div
                            class="feed-virtual-item absolute top-0 left-0 w-full pb-[26px]"
                            data-index={vRow.index}
                            ref={(el) =>
                              queueMicrotask(
                                () =>
                                  el.isConnected &&
                                  feedVirtualizer.measureElement(el),
                              )
                            }
                            style={{ transform: `translateY(${vRow.start}px)` }}
                          >
                            {renderFeedBlock(b())}
                          </div>
                        )}
                      </Show>
                    );
                  }}
                </For>
              </div>
              {streamingPill()}
            </Show>

            <div
              class="w-full shrink-0 pointer-events-none"
              aria-hidden="true"
              style={{ height: `${props.composerInsetPx?.() ?? 124}px` }}
            />
          </div>
        </main>

        {props.renderJumpToLatest?.(scrollToBottom)}
      </>
    </Show>
  );
}

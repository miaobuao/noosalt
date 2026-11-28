import { createSignal, For, Show } from "solid-js";
import {
  AlertTriangleIcon,
  ArrowDownIcon,
  ArrowUpIcon,
  CheckCircleIcon,
  EditIcon,
  ExternalLinkIcon,
  FileTextIcon,
  LayersIcon,
  PlugIcon,
  SlidersIcon,
  SparklesIcon,
  XIcon,
  ZapIcon,
} from "@spacekernel/ui";
import type { AgentMessages } from "../locales";
import type {
  ApprovalRequestRecord,
  DelegationRecord,
  PlanApprovalRequestRecord,
  QueuedInputItem,
  RetryStatus,
  RuntimeRequestResolution,
  UserInputRequestRecord,
} from "../domain/types";
import { formatDurationCompact } from "../plugins/features/tokenSpeedPlugin";
import type {
  CommandInspectorCard,
  ComposerNoticeState,
} from "../state/useAgentState";
import { ApprovalCard } from "./ToolCard";
import { AskUserPanel, ProposedPlanCard } from "./RuntimeRequestPanels";

export function ComposerBannerStack(props: {
  extensionStatuses: Array<{ key: string; text: string }>;
  runningSubagents: DelegationRecord[];
  pendingChildApprovals: ApprovalRequestRecord[];
  pendingUserInputRequest: UserInputRequestRecord | null;
  pendingPlanApprovalRequest: PlanApprovalRequestRecord | null;
  retryStatus: RetryStatus | null;
  isCompacting: boolean;
  isDark?: boolean;
  hasHiddenMainApproval: boolean;
  mainPendingApproval: ApprovalRequestRecord | null;
  queuedPrompts: QueuedInputItem[];
  queueHeld: boolean;
  commandCard: CommandInspectorCard | null;
  composerNotice: ComposerNoticeState | null;
  errorBanner: string | null;
  t: () => AgentMessages;
  onDismissCommandCard: () => void;
  onSelectSkillFromCard: (skillName: string) => void;
  onOpenMcpSettings: () => void;
  onDismissNotice: () => void;
  onPauseNotice: () => void;
  onResumeNotice: () => void;
  onDismissError: () => void;
  onOpenSubagentThread: (threadId: string) => void;
  onCancelSubagent: (taskId: string) => void;
  onCancelAllSubagents: () => void;
  onCancelRetry: () => void;
  onCancelCompacting: () => void;
  onScrollToMainApproval: () => void;
  onResolveRequest: (
    requestId: string,
    resolution: RuntimeRequestResolution,
  ) => void | Promise<void>;
  onToggleQueueKind: (id: string) => void;
  onEditQueued: (id: string) => void;
  onMoveQueued: (id: string, direction: "up" | "down") => void;
  onPromoteQueuedToSteer: (id: string) => void;
  onResumeHeldQueue: () => void;
  onClearQueue: () => void;
  onRemoveQueued: (id: string) => void;
}) {
  const [childApprovalIdx, setChildApprovalIdx] = createSignal(0);

  const activeChildApproval = () => {
    const list = props.pendingChildApprovals;
    if (list.length === 0) return null;
    return list[childApprovalIdx() % list.length] ?? list[0]!;
  };

  const cycleChildApproval = (delta: number) => {
    const len = props.pendingChildApprovals.length;
    if (len <= 1) return;
    setChildApprovalIdx((i) => (i + delta + len) % len);
  };

  const childToolName = () => activeChildApproval()?.payload.toolName ?? "";

  const mainToolName = () => props.mainPendingApproval?.payload.toolName ?? "";

  const skillSourceLabel = (src: "builtin" | "home" | "workspace") => {
    if (src === "home") return props.t().skillSourceHome;
    if (src === "workspace") return props.t().skillSourceWorkspace;
    return props.t().skillSourceBuiltin;
  };

  const hasAnyBanner = () =>
    Boolean(props.pendingUserInputRequest) ||
    Boolean(props.pendingPlanApprovalRequest) ||
    Boolean(props.commandCard) ||
    Boolean(props.composerNotice) ||
    Boolean(props.errorBanner) ||
    props.extensionStatuses.length > 0 ||
    props.runningSubagents.length > 0 ||
    props.pendingChildApprovals.length > 0 ||
    Boolean(props.retryStatus) ||
    props.isCompacting ||
    props.hasHiddenMainApproval ||
    props.queuedPrompts.length > 0;

  const queueActionBtnCls =
    "inline-flex h-5 w-5 shrink-0 cursor-pointer items-center justify-center rounded-[5px] border border-transparent bg-transparent p-0 font-[inherit] text-[0.6875rem] text-ui-muted transition hover:border-ag-rim hover:bg-ag-well hover:text-ui-ink";
  const statusCancelBtnCls =
    "shrink-0 cursor-pointer rounded-md border border-ag-rim bg-ag-floating px-2 py-0.5 font-[inherit] text-[0.6875rem] font-semibold text-ui-muted transition hover:border-ag-rim-strong hover:text-ui-ink";

  return (
    <Show when={hasAnyBanner()}>
      <div
        class="pointer-events-auto mb-2 flex flex-col gap-1.5"
        data-testid="composer-banner-stack"
      >
        <Show when={props.pendingUserInputRequest}>
          {(req) => (
            <AskUserPanel
              request={req()}
              t={props.t}
              onResolve={(res) => props.onResolveRequest(req().requestId, res)}
            />
          )}
        </Show>

        <Show when={props.pendingPlanApprovalRequest}>
          {(req) => (
            <ProposedPlanCard
              request={req()}
              payload={req().payload}
              isDark={props.isDark}
              t={props.t}
              onResolve={(res) => props.onResolveRequest(req().requestId, res)}
            />
          )}
        </Show>

        <Show when={props.runningSubagents.length > 0}>
          <div
            class="ns-anim-slide-up flex flex-col gap-[5px] rounded-xl border border-ag-rim bg-ag-card/92 px-[9px] py-1.5 shadow-[var(--ag-shadow-xs)] backdrop-blur-[10px]"
            data-testid="active-subagents-strip"
          >
            <div class="flex items-center justify-between gap-2">
              <div class="inline-flex items-center gap-1.5 text-[0.7188rem] font-semibold text-ui-ink">
                <LayersIcon size={12} />
                <span>
                  {props.t().runningSubagentsCount(props.runningSubagents.length)}
                </span>
              </div>
              <Show when={props.runningSubagents.length > 1}>
                <button
                  type="button"
                  class="shrink-0 cursor-pointer rounded-md border-none bg-transparent px-1.5 py-0.5 font-[inherit] text-[0.6875rem] font-semibold text-ui-error hover:bg-ui-error/12"
                  onClick={props.onCancelAllSubagents}
                >
                  {props.t().cancelAllSubagents}
                </button>
              </Show>
            </div>
            <div class="flex flex-wrap gap-1.5">
              <For each={props.runningSubagents}>
                {(sub) => (
                  <div
                    class="inline-flex max-w-full items-center gap-1 rounded-full border border-ag-rim bg-ag-well py-0.5 pr-1 pl-2 text-[0.7188rem]"
                    data-testid={`active-subagent-chip-${sub.taskId}`}
                  >
                    <button
                      type="button"
                      class="inline-flex min-w-0 cursor-pointer items-center gap-1.5 border-none bg-transparent p-0 font-[inherit] text-ui-ink hover:text-ui-primary"
                      onClick={() => props.onOpenSubagentThread(sub.childThreadId)}
                    >
                      <span class="ag-pulse h-1.5 w-1.5 shrink-0 rounded-full bg-ui-primary" />
                      <span class="max-w-[160px] truncate font-medium">
                        {sub.title}
                      </span>
                      <span class="shrink-0 rounded-full bg-ui-primary-container px-1.5 py-px text-[0.625rem] font-semibold text-ui-on-primary-container">
                        {sub.hasPendingRequest
                          ? props.t().waitingBadge
                          : sub.policy.runtimeMode}
                      </span>
                      <ExternalLinkIcon size={10} />
                    </button>
                    <button
                      type="button"
                      class="inline-flex h-4 w-4 shrink-0 cursor-pointer items-center justify-center rounded-full border-none bg-transparent text-ui-muted hover:bg-ui-error/14 hover:text-ui-error"
                      title={props.t().stopSubagent}
                      aria-label={props.t().stopSubagent}
                      onClick={() => props.onCancelSubagent(sub.taskId)}
                    >
                      <XIcon size={10} />
                    </button>
                  </div>
                )}
              </For>
            </div>
          </div>
        </Show>

        <Show when={activeChildApproval()}>
          {(approval) => (
            <div class="w-full">
              <Show when={props.pendingChildApprovals.length > 1}>
                <div class="mb-1 flex items-center gap-1.5 px-1 text-[0.6875rem] font-semibold text-ui-primary">
                  <span>{props.t().pendingApprovalJump}:</span>
                  <span>{childToolName()}</span>
                </div>
              </Show>
              <ApprovalCard
                request={approval()}
                onResolve={(res) =>
                  props.onResolveRequest(approval().requestId, res)
                }
                compact
                childContext={{
                  threadId: approval().threadId,
                  threadTitle: approval().threadTitle || approval().threadId,
                  onOpenThread: props.onOpenSubagentThread,
                }}
                queueMeta={
                  props.pendingChildApprovals.length > 1
                    ? {
                        index:
                          childApprovalIdx() % props.pendingChildApprovals.length,
                        total: props.pendingChildApprovals.length,
                        onPrev: () => cycleChildApproval(-1),
                        onNext: () => cycleChildApproval(1),
                      }
                    : undefined
                }
                t={props.t}
              />
            </div>
          )}
        </Show>

        <Show when={props.hasHiddenMainApproval && props.mainPendingApproval}>
          <div class="ns-anim-slide-up flex w-full items-center justify-between gap-2 rounded-[10px] border border-ui-primary/42 bg-ui-primary/10 px-2.5 py-1.5 font-[inherit] text-[0.75rem] font-semibold text-ui-primary shadow-[var(--ag-shadow-xs)]">
            <span>
              {props.t().pendingApprovalJump}:{" "}
              <strong>{mainToolName()}</strong>
            </span>
            <button
              type="button"
              class={statusCancelBtnCls}
              onClick={props.onScrollToMainApproval}
            >
              {props.t().jumpToLatest}
            </button>
          </div>
        </Show>

        <Show when={props.retryStatus}>
          {(rs) => (
            <div
              class="flex w-full items-center justify-between gap-2 rounded-[10px] border border-ag-rim bg-ag-card/94 px-2.5 py-1.5 font-[inherit] text-[0.75rem] text-ui-ink shadow-[var(--ag-shadow-xs)]"
              data-testid="agent-retry-status"
            >
              <span>
                {props.t().retryingStatus(
                  rs().attempt,
                  rs().max,
                  Math.max(0, Math.ceil((rs().untilTs - Date.now()) / 1000)),
                )}
              </span>
              <button
                type="button"
                class={statusCancelBtnCls}
                onClick={props.onCancelRetry}
              >
                {props.t().cancelAction}
              </button>
            </div>
          )}
        </Show>

        <Show when={props.isCompacting}>
          <div
            class="flex w-full items-center justify-between gap-2 rounded-[10px] border border-ag-rim bg-ag-card/94 px-2.5 py-1.5 font-[inherit] text-[0.75rem] text-ui-ink shadow-[var(--ag-shadow-xs)]"
            data-testid="agent-compacting-status"
          >
            <span>{props.t().compactingStatus}</span>
            <button
              type="button"
              class={statusCancelBtnCls}
              onClick={props.onCancelCompacting}
            >
              {props.t().cancelAction}
            </button>
          </div>
        </Show>

        <Show when={props.extensionStatuses.length > 0}>
          <div class="mb-1.5 flex flex-wrap items-center gap-1.5">
            <For each={props.extensionStatuses}>
              {(st) => (
                <span
                  class="inline-flex items-center rounded-full border border-ui-border/80 bg-ui-surface-high px-2 py-0.5 font-mono text-[0.6563rem] font-semibold text-ui-muted"
                  title={st.key}
                >
                  {st.text}
                </span>
              )}
            </For>
          </div>
        </Show>

        <Show when={props.queuedPrompts.length > 0 || props.queueHeld}>
          <div class="flex flex-col gap-1" data-testid="agent-queue-strip">
            <Show when={props.queueHeld}>
              <div
                class="flex items-center justify-between gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5"
                data-testid="queue-held-bar"
              >
                <span class="text-[0.7188rem] font-semibold text-amber-700 dark:text-amber-400">
                  {props.t().queueHeldBadge}
                </span>
                <div class="inline-flex items-center gap-1.5">
                  <button
                    type="button"
                    class="inline-flex h-7 cursor-pointer items-center justify-center gap-[5px] rounded-lg border border-transparent bg-ui-primary px-3 font-[inherit] text-[0.75rem] font-semibold whitespace-nowrap text-ui-on-primary transition hover:brightness-106"
                    data-testid="resume-held-queue-btn"
                    onClick={props.onResumeHeldQueue}
                  >
                    {props.t().resumeQueueAction}
                  </button>
                  <button
                    type="button"
                    class={statusCancelBtnCls}
                    data-testid="clear-held-queue-btn"
                    onClick={props.onClearQueue}
                  >
                    {props.t().clearQueueAction}
                  </button>
                </div>
              </div>
            </Show>
            <For each={props.queuedPrompts}>
              {(q, idx) => (
                <div
                  class="flex items-center gap-[7px] rounded-[9px] border border-ui-border/85 bg-ui-surface-low px-[9px] py-[5px] text-[0.75rem]"
                  data-testid={`queue-item-${q.id}`}
                >
                  <button
                    type="button"
                    class={`shrink-0 cursor-pointer rounded-full border-none px-[7px] py-0.5 font-[inherit] text-[0.6563rem] font-bold ${
                      q.kind === "steer"
                        ? "bg-ui-primary-container text-ui-on-primary-container"
                        : "bg-ui-secondary-container text-ui-on-secondary-container"
                    }`}
                    title={props.t().toggleQueueKind}
                    onClick={() => props.onToggleQueueKind(q.id)}
                  >
                    {q.kind === "steer" ? props.t().steer : props.t().queueFollowUp}
                  </button>
                  <span class="min-w-0 flex-1 truncate text-ui-ink">
                    {q.text}
                  </span>
                  <div class="ml-auto inline-flex items-center gap-1">
                    <Show when={q.kind !== "steer"}>
                      <button
                        type="button"
                        class={queueActionBtnCls}
                        data-testid={`promote-steer-${q.id}`}
                        title={props.t().promoteToSteerAction}
                        aria-label={props.t().promoteToSteerAction}
                        onClick={() => props.onPromoteQueuedToSteer(q.id)}
                      >
                        <ArrowUpIcon size={10} />
                      </button>
                    </Show>
                    <Show when={idx() > 0}>
                      <button
                        type="button"
                        class={queueActionBtnCls}
                        title={props.t().moveUpAction}
                        onClick={() => props.onMoveQueued(q.id, "up")}
                      >
                        ↑
                      </button>
                    </Show>
                    <Show when={idx() + 1 < props.queuedPrompts.length}>
                      <button
                        type="button"
                        class={queueActionBtnCls}
                        title={props.t().moveDownAction}
                        onClick={() => props.onMoveQueued(q.id, "down")}
                      >
                        <ArrowDownIcon size={10} />
                      </button>
                    </Show>
                    <button
                      type="button"
                      class={queueActionBtnCls}
                      title={props.t().editQueuedPrompt}
                      aria-label={props.t().editQueuedPrompt}
                      onClick={() => props.onEditQueued(q.id)}
                    >
                      <EditIcon size={10} />
                    </button>
                    <button
                      type="button"
                      class={`${queueActionBtnCls} hover:!text-red-600 dark:hover:!text-red-400`}
                      title={props.t().removeQueuedPrompt}
                      aria-label={props.t().removeQueuedPrompt}
                      onClick={() => props.onRemoveQueued(q.id)}
                    >
                      <XIcon size={10} />
                    </button>
                  </div>
                </div>
              )}
            </For>
          </div>
        </Show>

        <Show when={props.commandCard} keyed>
          {(c) => (
            <div
              class="ag-fade-up flex flex-col overflow-hidden rounded-[13px] border border-[var(--ag-composer-glass-border)] bg-[var(--ag-popover-glass-bg)] shadow-[var(--ag-composer-glass-highlight),var(--ag-shadow-md)] backdrop-blur-[14px] backdrop-saturate-130"
              data-testid="agent-command-card"
            >
              {(() => {
                const closeBtn = (
                  <button
                    type="button"
                    class="inline-flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded-md border-none bg-transparent text-ui-muted transition hover:bg-ui-ink/8 hover:text-ui-ink"
                    aria-label={props.t().dismissLabel}
                    title={props.t().dismissLabel}
                    onClick={props.onDismissCommandCard}
                  >
                    <XIcon size={12} />
                  </button>
                );

                if (c.kind === "skills") {
                  return (
                    <>
                      <div class="flex items-center justify-between gap-2 border-b border-ag-rim/70 px-3 py-2">
                        <div class="inline-flex items-center gap-1.5 text-[0.75rem] font-semibold text-ui-ink">
                          <SparklesIcon size={13} class="text-ui-primary" />
                          <span>{props.t().cardSkillsTitle}</span>
                          <span class="rounded-full bg-ui-ink/[0.07] px-1.5 py-px font-mono text-[0.6563rem] font-medium text-ui-muted">
                            {c.skills.length}
                          </span>
                        </div>
                        {closeBtn}
                      </div>
                      <Show
                        when={c.skills.length > 0}
                        fallback={
                          <div class="px-3 py-3 text-[0.75rem] text-ui-muted">
                            {props.t().cardSkillsEmpty}
                          </div>
                        }
                      >
                        <div class="flex max-h-[210px] flex-col gap-0.5 overflow-y-auto p-1.5">
                          <For each={c.skills}>
                            {(skill) => (
                              <button
                                type="button"
                                class="group flex w-full cursor-pointer items-start justify-between gap-2.5 rounded-lg border-none bg-transparent px-2.5 py-1.5 text-left transition hover:bg-ui-ink/[0.06]"
                                onClick={() => props.onSelectSkillFromCard(skill.name)}
                              >
                                <div class="flex min-w-0 flex-1 flex-col gap-0.5">
                                  <div class="flex items-center gap-1.5">
                                    <span class="font-mono text-[0.75rem] font-semibold text-ui-ink group-hover:text-ui-primary">
                                      /skill:{skill.name}
                                    </span>
                                    <span class="rounded-full bg-ui-ink/[0.07] px-1.5 py-px text-[0.625rem] font-medium text-ui-muted">
                                      {skillSourceLabel(skill.source)}
                                    </span>
                                  </div>
                                  <Show when={skill.description}>
                                    <span class="line-clamp-2 text-[0.7188rem] leading-[1.4] text-ui-muted">
                                      {skill.description}
                                    </span>
                                  </Show>
                                </div>
                                <span class="shrink-0 pt-0.5 text-[0.6875rem] font-medium text-ui-primary opacity-0 transition group-hover:opacity-100">
                                  {props.t().cardSkillsClickHint}
                                </span>
                              </button>
                            )}
                          </For>
                        </div>
                      </Show>
                    </>
                  );
                }

                if (c.kind === "mcp") {
                  return (
                    <>
                      <div class="flex items-center justify-between gap-2 border-b border-ag-rim/70 px-3 py-2">
                        <div class="inline-flex items-center gap-1.5 text-[0.75rem] font-semibold text-ui-ink">
                          <PlugIcon size={13} class="text-ui-primary" />
                          <span>{props.t().cardMcpTitle}</span>
                          <span class="rounded-full bg-ui-ink/[0.07] px-1.5 py-px font-mono text-[0.6563rem] font-medium text-ui-muted">
                            {c.servers.length}
                          </span>
                        </div>
                        <div class="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            class="inline-flex h-6 cursor-pointer items-center gap-1 rounded-md border border-ag-rim-strong bg-ag-card px-2 font-[inherit] text-[0.6875rem] font-semibold text-ui-ink transition hover:border-ui-primary/45 hover:text-ui-primary"
                            data-testid="agent-mcp-card-manage-btn"
                            onClick={props.onOpenMcpSettings}
                          >
                            <SlidersIcon size={11} />
                            <span>{props.t().cardMcpManageAction}</span>
                          </button>
                          {closeBtn}
                        </div>
                      </div>
                      <Show
                        when={c.servers.length > 0}
                        fallback={
                          <div class="px-3 py-3 text-[0.75rem] text-ui-muted">
                            {props.t().cardMcpEmpty}
                          </div>
                        }
                      >
                        <div class="flex max-h-[190px] flex-col gap-1 overflow-y-auto p-2">
                          <For each={c.servers}>
                            {(srv) => (
                              <div class="flex items-center justify-between gap-2 rounded-lg border border-ag-rim/70 bg-ag-well/70 px-2.5 py-1.5">
                                <div class="flex min-w-0 flex-1 flex-col">
                                  <span class="truncate text-[0.75rem] font-semibold text-ui-ink">
                                    {srv.name}
                                  </span>
                                  <span class="truncate font-mono text-[0.6875rem] text-ui-muted">
                                    {srv.url}
                                  </span>
                                </div>
                                <span class="shrink-0 rounded-full bg-ui-primary/12 px-2 py-0.5 font-mono text-[0.6563rem] font-semibold text-ui-primary">
                                  {props.t().cardMcpToolsCount(srv.toolCount)}
                                </span>
                              </div>
                            )}
                          </For>
                        </div>
                      </Show>
                    </>
                  );
                }

                if (c.kind === "speed") {
                  return (
                    <>
                      <div class="flex items-center justify-between gap-2 border-b border-ag-rim/70 px-3 py-2">
                        <div class="inline-flex items-center gap-1.5 text-[0.75rem] font-semibold text-ui-ink">
                          <ZapIcon size={13} class="text-ui-primary" />
                          <span>{props.t().cardSpeedTitle}</span>
                        </div>
                        {closeBtn}
                      </div>
                      <Show
                        when={c.turns > 0 && c.last}
                        fallback={
                          <div class="px-3 py-3 text-[0.75rem] text-ui-muted">
                            {props.t().cardSpeedEmpty}
                          </div>
                        }
                      >
                        <div class="flex flex-col gap-2 p-2.5">
                          <div class="grid grid-cols-2 gap-2">
                            <div class="rounded-lg border border-ag-rim/70 bg-ag-well/70 px-2.5 py-1.5">
                              <div class="text-[0.6563rem] font-medium text-ui-muted">
                                {props.t().cardSpeedLastTurn}
                              </div>
                              <div class="mt-0.5 font-mono text-[0.7813rem] font-semibold text-ui-ink">
                                {c.last!.tokPerSec} tok/s
                              </div>
                              <div class="font-mono text-[0.6875rem] text-ui-muted">
                                TTFT {formatDurationCompact(c.last!.ttftMs)}
                              </div>
                            </div>
                            <div class="rounded-lg border border-ag-rim/70 bg-ag-well/70 px-2.5 py-1.5">
                              <div class="text-[0.6563rem] font-medium text-ui-muted">
                                {props.t().cardSpeedSessionAvg}
                              </div>
                              <div class="mt-0.5 font-mono text-[0.7813rem] font-semibold text-ui-ink">
                                {c.avgTokPerSec ?? c.last!.tokPerSec} tok/s
                              </div>
                              <div class="font-mono text-[0.6875rem] text-ui-muted">
                                TTFT {formatDurationCompact(c.avgTtftMs ?? c.last!.ttftMs)}
                              </div>
                            </div>
                          </div>
                          <div class="px-0.5 text-[0.6875rem] text-ui-muted">
                            {props.t().cardSpeedTurnsSummary(
                              c.turns,
                              c.totalOutputTokens ?? c.last!.outputTokens,
                            )}
                          </div>
                        </div>
                      </Show>
                    </>
                  );
                }

                return (
                  <>
                    <div class="flex items-center justify-between gap-2 border-b border-ag-rim/70 px-3 py-2">
                      <div class="inline-flex items-center gap-1.5 text-[0.75rem] font-semibold text-ui-ink">
                        <FileTextIcon size={13} class="text-ui-primary" />
                        <span>{props.t().cardPlanStatusTitle}</span>
                        <span
                          class={`rounded-full px-2 py-px text-[0.6563rem] font-semibold ${
                            c.mode === "plan"
                              ? "bg-ui-primary/14 text-ui-primary"
                              : "bg-ui-ink/[0.07] text-ui-muted"
                          }`}
                        >
                          {c.mode === "plan"
                            ? props.t().planStatusOn
                            : props.t().planStatusOff}
                        </span>
                      </div>
                      {closeBtn}
                    </div>
                    <div class="px-3 py-2.5 text-[0.75rem] text-ui-muted">
                      <Show
                        when={c.activePlan}
                        fallback={<span>{props.t().cardPlanNone}</span>}
                      >
                        {(plan) => (
                          <div class="flex items-center justify-between gap-2">
                            <span class="truncate font-medium text-ui-ink">
                              {plan().title}
                            </span>
                            <span class="shrink-0 rounded-full border border-ag-rim bg-ag-well px-2 py-0.5 text-[0.6563rem] font-semibold text-ui-muted">
                              {plan().status === "approved"
                                ? props.t().planApprovedBadge
                                : props.t().planProposedBadge}
                            </span>
                          </div>
                        )}
                      </Show>
                    </div>
                  </>
                );
              })()}
            </div>
          )}
        </Show>

        <Show when={props.composerNotice}>
          {(notice) => (
            <div
              class={`ag-fade-up flex w-full items-center justify-between gap-2 rounded-[11px] border px-3 py-1.5 text-[0.75rem] shadow-[var(--ag-shadow-xs)] backdrop-blur-md ${
                notice().level === "warn"
                  ? "border-amber-500/38 bg-amber-500/12 text-amber-800 dark:text-amber-300"
                  : "border-ag-rim-strong bg-[var(--ag-popover-glass-bg)] text-ui-ink"
              }`}
              data-testid="agent-info-notice"
              onMouseEnter={props.onPauseNotice}
              onMouseLeave={props.onResumeNotice}
            >
              <div class="inline-flex min-w-0 items-center gap-2">
                <Show
                  when={notice().level === "warn"}
                  fallback={
                    <CheckCircleIcon
                      size={13}
                      class="shrink-0 text-ui-primary"
                    />
                  }
                >
                  <AlertTriangleIcon size={13} class="shrink-0" />
                </Show>
                <span class="min-w-0 break-words leading-[1.4]">
                  {notice().message}
                </span>
              </div>
              <button
                type="button"
                class="inline-flex h-5 w-5 shrink-0 cursor-pointer items-center justify-center rounded-md border-none bg-transparent text-current opacity-65 transition hover:bg-ui-ink/8 hover:opacity-100"
                aria-label={props.t().dismissLabel}
                onClick={props.onDismissNotice}
              >
                <XIcon size={12} />
              </button>
            </div>
          )}
        </Show>

        <Show when={props.errorBanner}>
          {(err) => (
            <div
              class="ag-fade-up flex w-full items-center justify-between gap-2 rounded-[11px] border border-ui-error/35 bg-ui-error-container/95 px-3 py-2 text-[0.75rem] font-medium text-ui-on-error-container shadow-[var(--ag-shadow-xs)] backdrop-blur-md"
              data-testid="agent-error-banner"
            >
              <div class="inline-flex min-w-0 items-center gap-2">
                <AlertTriangleIcon size={13} class="shrink-0" />
                <span class="min-w-0 break-words leading-[1.4]">{err()}</span>
              </div>
              <button
                type="button"
                class="inline-flex h-5 w-5 shrink-0 cursor-pointer items-center justify-center rounded-md border-none bg-transparent text-current opacity-70 transition hover:bg-ui-surface-high hover:opacity-100"
                aria-label={props.t().dismissLabel}
                onClick={props.onDismissError}
              >
                <XIcon size={12} />
              </button>
            </div>
          )}
        </Show>
      </div>
    </Show>
  );
}

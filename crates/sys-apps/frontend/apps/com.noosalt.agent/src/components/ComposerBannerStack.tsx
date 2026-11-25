import { createSignal, For, Show } from "solid-js";
import {
  ArrowDownIcon,
  ArrowUpIcon,
  EditIcon,
  ExternalLinkIcon,
  LayersIcon,
  XIcon,
} from "@noosalt/ui";
import type { AgentMessages } from "../locales";
import type {
  DelegationRecord,
  QueuedInputItem,
  RetryStatus,
  RuntimeRequestRecord,
  RuntimeRequestResolution,
} from "../domain/types";
import { ApprovalCard } from "./ToolCard";
import { AskUserPanel, ProposedPlanCard } from "./RuntimeRequestPanels";

export function ComposerBannerStack(props: {
  extensionStatuses: Array<{ key: string; text: string }>;
  runningSubagents: DelegationRecord[];
  pendingChildApprovals: RuntimeRequestRecord[];
  pendingUserInputRequest: RuntimeRequestRecord | null;
  pendingPlanApprovalRequest: RuntimeRequestRecord | null;
  retryStatus: RetryStatus | null;
  isCompacting: boolean;
  isDark?: boolean;
  hasHiddenMainApproval: boolean;
  mainPendingApproval: RuntimeRequestRecord | null;
  queuedPrompts: QueuedInputItem[];
  queueHeld: boolean;
  t: () => AgentMessages;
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

  const childToolName = () => {
    const req = activeChildApproval();
    if (!req || req.kind !== "approval") return "";
    return "toolName" in req.payload ? req.payload.toolName : "";
  };

  const mainToolName = () => {
    const req = props.mainPendingApproval;
    if (!req || req.kind !== "approval") return "";
    return "toolName" in req.payload ? req.payload.toolName : "";
  };

  const hasAnyBanner = () =>
    Boolean(props.pendingUserInputRequest) ||
    Boolean(props.pendingPlanApprovalRequest) ||
    props.extensionStatuses.length > 0 ||
    props.runningSubagents.length > 0 ||
    props.pendingChildApprovals.length > 0 ||
    Boolean(props.retryStatus) ||
    props.isCompacting ||
    props.hasHiddenMainApproval ||
    props.queuedPrompts.length > 0;

  const queueActionBtnCls =
    "inline-flex h-5 w-5 shrink-0 cursor-pointer items-center justify-center rounded-[5px] border border-transparent bg-transparent p-0 font-[inherit] text-[11px] text-ns-muted transition hover:border-ag-rim hover:bg-ag-well hover:text-ns-ink";
  const statusCancelBtnCls =
    "shrink-0 cursor-pointer rounded-md border border-ag-rim bg-ag-floating px-2 py-0.5 font-[inherit] text-[11px] font-semibold text-ns-muted transition hover:border-ag-rim-strong hover:text-ns-ink";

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
            <Show when={"planId" in req().payload}>
              <ProposedPlanCard
                request={req()}
                payload={req().payload as any}
                isDark={props.isDark}
                t={props.t}
                onResolve={(res) => props.onResolveRequest(req().requestId, res)}
              />
            </Show>
          )}
        </Show>

        <Show when={props.runningSubagents.length > 0}>
          <div
            class="flex flex-col gap-[5px] rounded-xl border border-ag-rim bg-ag-card/92 px-[9px] py-1.5 shadow-[var(--ag-shadow-xs)] backdrop-blur-[10px]"
            data-testid="active-subagents-strip"
          >
            <div class="flex items-center justify-between gap-2">
              <div class="inline-flex items-center gap-1.5 text-[11.5px] font-semibold text-ns-ink">
                <LayersIcon size={12} />
                <span>
                  {props.t().runningSubagentsCount(props.runningSubagents.length)}
                </span>
              </div>
              <Show when={props.runningSubagents.length > 1}>
                <button
                  type="button"
                  class="shrink-0 cursor-pointer rounded-md border-none bg-transparent px-1.5 py-0.5 font-[inherit] text-[11px] font-semibold text-ns-error hover:bg-ns-error/12"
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
                    class="inline-flex max-w-full items-center gap-1 rounded-full border border-ag-rim bg-ag-well py-0.5 pr-1 pl-2 text-[11.5px]"
                    data-testid={`active-subagent-chip-${sub.taskId}`}
                  >
                    <button
                      type="button"
                      class="inline-flex min-w-0 cursor-pointer items-center gap-1.5 border-none bg-transparent p-0 font-[inherit] text-ns-ink hover:text-ns-primary"
                      onClick={() => props.onOpenSubagentThread(sub.childThreadId)}
                    >
                      <span class="ag-pulse h-1.5 w-1.5 shrink-0 rounded-full bg-ns-primary" />
                      <span class="max-w-[160px] truncate font-medium">
                        {sub.title}
                      </span>
                      <span class="shrink-0 rounded-full bg-ns-primary-container px-1.5 py-px text-[10px] font-semibold text-ns-on-primary-container">
                        {sub.hasPendingRequest
                          ? props.t().waitingBadge
                          : sub.policy.runtimeMode}
                      </span>
                      <ExternalLinkIcon size={10} />
                    </button>
                    <button
                      type="button"
                      class="inline-flex h-4 w-4 shrink-0 cursor-pointer items-center justify-center rounded-full border-none bg-transparent text-ns-muted hover:bg-ns-error/14 hover:text-ns-error"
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
                <div class="mb-1 flex items-center gap-1.5 px-1 text-[11px] font-semibold text-ns-primary">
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
          <div class="flex w-full items-center justify-between gap-2 rounded-[10px] border border-ns-primary/42 bg-ns-primary/10 px-2.5 py-1.5 font-[inherit] text-[12px] font-semibold text-ns-primary shadow-[var(--ag-shadow-xs)]">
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
              class="flex w-full items-center justify-between gap-2 rounded-[10px] border border-ag-rim bg-ag-card/94 px-2.5 py-1.5 font-[inherit] text-[12px] text-ns-ink shadow-[var(--ag-shadow-xs)]"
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
            class="flex w-full items-center justify-between gap-2 rounded-[10px] border border-ag-rim bg-ag-card/94 px-2.5 py-1.5 font-[inherit] text-[12px] text-ns-ink shadow-[var(--ag-shadow-xs)]"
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
                  class="inline-flex items-center rounded-full border border-ns-border/80 bg-ns-surface-high px-2 py-0.5 font-mono text-[10.5px] font-semibold text-ns-muted"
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
                <span class="text-[11.5px] font-semibold text-amber-700 dark:text-amber-400">
                  {props.t().queueHeldBadge}
                </span>
                <div class="inline-flex items-center gap-1.5">
                  <button
                    type="button"
                    class="inline-flex h-7 cursor-pointer items-center justify-center gap-[5px] rounded-lg border border-transparent bg-ns-primary px-3 font-[inherit] text-[12px] font-semibold whitespace-nowrap text-ns-on-primary transition hover:brightness-106"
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
                  class="flex items-center gap-[7px] rounded-[9px] border border-ns-border/85 bg-ns-surface-low px-[9px] py-[5px] text-[12px]"
                  data-testid={`queue-item-${q.id}`}
                >
                  <button
                    type="button"
                    class={`shrink-0 cursor-pointer rounded-full border-none px-[7px] py-0.5 font-[inherit] text-[10.5px] font-bold ${
                      q.kind === "steer"
                        ? "bg-ns-primary-container text-ns-on-primary-container"
                        : "bg-ns-secondary-container text-ns-on-secondary-container"
                    }`}
                    title={props.t().toggleQueueKind}
                    onClick={() => props.onToggleQueueKind(q.id)}
                  >
                    {q.kind === "steer" ? props.t().steer : props.t().queueFollowUp}
                  </button>
                  <span class="min-w-0 flex-1 truncate text-ns-ink">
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
      </div>
    </Show>
  );
}

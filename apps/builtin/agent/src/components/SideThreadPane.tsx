import { createMemo, createSignal, For, Show } from "solid-js";
import type { AssistantMessage } from "@earendil-works/pi-ai";
import {
  ArrowDownIcon,
  ArrowUpIcon,
  CheckCircleIcon,
  Columns2Icon,
  ExternalLinkIcon,
  LockIcon,
  MessageSquareIcon,
  StopIcon,
  XIcon,
} from "@spacekernel/ui";
import type {
  ApprovalRequestRecord,
  RuntimeRequestResolution,
  ThreadState,
} from "../domain/types";
import { resolveModelDisplayName } from "../llm/modelCatalog";
import type { AgentMessages } from "../locales";
import {
  resolveProviderLogoId,
  type ModelsDevCatalogMap,
} from "../query/queryClient";
import { ConversationFeed } from "./ConversationFeed";
import { ProviderLogoMask } from "./ProviderLogoMask";
import { ApprovalCard } from "./ToolCard";

function formatElapsedCompact(ms: number): string {
  const sec = Math.max(0, Math.floor(ms / 1000));
  if (sec < 60) return `${sec}s`;
  const m = Math.floor(sec / 60);
  const rem = sec % 60;
  return `${m}m ${String(rem).padStart(2, "0")}s`;
}

export function SideThreadPane(props: {
  thread: ThreadState;
  isRunning: boolean;
  runningThreadIds: Set<string>;
  streamingMessage: AssistantMessage | null;
  pendingToolIds: Set<string>;
  approvals: ApprovalRequestRecord[];
  onResolveRequest: (
    requestId: string,
    resolution: RuntimeRequestResolution,
  ) => void | Promise<void>;
  providerLogos: Record<string, string>;
  modelsCatalog: ModelsDevCatalogMap | null;
  isDark: boolean;
  nowMs: number;
  t: () => AgentMessages;
  onSend: (text: string, mode: "auto" | "steer" | "queue") => Promise<void>;
  onStop: () => void;
  onExpandToMain: () => void;
  onClose: () => void;
  onOpenThread: (threadId: string) => void;
}) {
  const [replyOpen, setReplyOpen] = createSignal(false);
  const [replyText, setReplyText] = createSignal("");
  const [sending, setSending] = createSignal(false);
  const [sideAtBottom, setSideAtBottom] = createSignal(true);
  let textareaEl: HTMLTextAreaElement | undefined;

  const isReadOnly = () => props.thread.policy.runtimeMode === "read-only";

  const providerLogo = createMemo(() => {
    const logoId = resolveProviderLogoId(
      props.thread.providerId ?? undefined,
      props.thread.modelId ?? undefined,
      props.modelsCatalog ?? undefined,
    );
    return logoId ? (props.providerLogos[logoId] ?? null) : null;
  });

  const modelLabel = createMemo(() => {
    const id = props.thread.modelId;
    if (!id) return props.t().assistantLabel;
    return (
      resolveModelDisplayName(
        id,
        props.thread.providerId ?? undefined,
        props.modelsCatalog ?? undefined,
      ) || props.t().assistantLabel
    );
  });

  const elapsedStr = createMemo(() => {
    const lastRun = props.thread.runs[props.thread.runs.length - 1];
    if (!lastRun || !props.isRunning) return "";
    return formatElapsedCompact(props.nowMs - lastRun.startedAt);
  });

  const submitReply = async (mode: "auto" | "steer" | "queue") => {
    const clean = replyText().trim();
    if (!clean || sending()) return;
    setSending(true);
    try {
      await props.onSend(clean, mode);
      setReplyText("");
      setReplyOpen(false);
    } finally {
      setSending(false);
    }
  };

  return (
    <aside
      class="@container/pane ns-anim-slide-right z-[25] flex min-h-0 w-[clamp(320px,38%,460px)] shrink-0 flex-col border-l border-ag-rim bg-ag-chat"
      data-testid="agent-side-thread-pane"
      aria-label={props.thread.title}
    >
      <div class="flex h-[38px] shrink-0 items-center justify-between gap-2 border-b border-ag-rim bg-ag-canvas pr-2.5 pl-3">
        <div class="flex min-w-0 flex-1 items-center gap-1.5">
          <Show when={props.isRunning}>
            <span
              class="ag-pulse h-1.5 w-1.5 shrink-0 rounded-full bg-ui-primary"
              title={props.t().threadRunning}
            />
          </Show>
          <Show when={!props.isRunning && props.thread.status === "waiting"}>
            <span
              class="h-1.5 w-1.5 shrink-0 rounded-full bg-amber-500 shadow-[0_0_0_2px_rgba(245,158,11,0.24)]"
              title={props.t().waitingBadge}
            />
          </Show>
          <span
            class="truncate text-[0.75rem] font-semibold text-ui-ink"
            title={props.thread.title}
          >
            {props.thread.title || props.t().untitledSession}
          </span>
          <Show when={props.thread.origin.kind === "side_chat"}>
            <span class="inline-flex shrink-0 items-center gap-1 rounded-[5px] border border-ui-primary/35 bg-ui-primary/10 px-[5px] py-px text-[0.625rem] font-semibold text-ui-primary">
              <Columns2Icon size={9} />
              <span>{props.t().openSideChatAction}</span>
            </span>
          </Show>
          <Show when={isReadOnly()}>
            <span class="inline-flex shrink-0 items-center gap-[5px] rounded-[5px] bg-ui-ink/[0.07] px-[5px] py-px text-[0.625rem] font-semibold text-ui-muted">
              {props.t().runtimeModeReadOnly}
            </span>
          </Show>
        </div>

        <div class="inline-flex shrink-0 items-center gap-0.5">
          <button
            type="button"
            class="inline-flex h-[22px] w-[22px] cursor-pointer items-center justify-center rounded-md border-none bg-transparent text-ui-muted opacity-72 transition hover:bg-ui-ink/[0.08] hover:text-ui-ink hover:opacity-100"
            data-testid="side-pane-expand-btn"
            title={props.t().expandToFullView}
            aria-label={props.t().expandToFullView}
            onClick={props.onExpandToMain}
          >
            <ExternalLinkIcon size={13} />
          </button>
          <button
            type="button"
            class="inline-flex h-[22px] w-[22px] cursor-pointer items-center justify-center rounded-md border-none bg-transparent text-ui-muted opacity-72 transition hover:bg-ui-ink/[0.08] hover:text-ui-ink hover:opacity-100"
            data-testid="side-pane-close-btn"
            title={props.t().closeSidePane}
            aria-label={props.t().closeSidePane}
            onClick={props.onClose}
          >
            <XIcon size={13} />
          </button>
        </div>
      </div>

      <ConversationFeed
        variant="side"
        timeline={() => props.thread.timeline}
        streamingMessage={() => props.streamingMessage}
        isRunning={() => props.isRunning}
        pendingToolIds={() => props.pendingToolIds}
        requests={() => props.thread.requests}
        activePlan={() => props.thread.activePlan}
        delegations={() => props.thread.delegations}
        runningThreadIds={() => props.runningThreadIds}
        isDark={() => props.isDark}
        providerLogos={() => props.providerLogos}
        modelsCatalog={() => props.modelsCatalog}
        fallbackProviderId={() => props.thread.providerId ?? undefined}
        fallbackModelId={() => props.thread.modelId ?? undefined}
        t={props.t}
        showTurnHeader={false}
        showTurnFooter={false}
        showUserActions={false}
        includeCompactions={false}
        isAtBottom={sideAtBottom}
        onAtBottomChange={setSideAtBottom}
        onResolveRequest={props.onResolveRequest}
        onOpenThread={props.onOpenThread}
        renderJumpToLatest={(scrollToBottom) => (
          <Show
            when={
              !sideAtBottom() &&
              (props.thread.timeline.length > 0 || props.streamingMessage !== null)
            }
          >
            <button
              type="button"
              class="ag-fade-up absolute bottom-2.5 left-1/2 z-[20] inline-flex h-8 w-8 -translate-x-1/2 cursor-pointer items-center justify-center rounded-full border border-ag-rim-strong bg-ag-floating/95 text-ui-ink shadow-[var(--ag-shadow-md)] backdrop-blur-md transition hover:border-ui-primary/45 hover:bg-ag-floating hover:text-ui-primary active:scale-94"
              data-testid="side-jump-to-latest"
              title={props.t().jumpToLatest}
              aria-label={props.t().jumpToLatest}
              onClick={() => scrollToBottom(true, { smooth: true })}
            >
              <ArrowDownIcon size={15} strokeWidth={2.2} />
            </button>
          </Show>
        )}
      />

      <Show when={props.approvals.length > 0}>
        <div class="flex max-h-[220px] flex-col gap-1.5 overflow-y-auto border-t border-ag-rim bg-ag-canvas px-3 py-2">
          <For each={props.approvals}>
            {(ap) => (
              <ApprovalCard
                request={ap}
                onResolve={(res) => props.onResolveRequest(ap.requestId, res)}
                compact
                t={props.t}
              />
            )}
          </For>
        </div>
      </Show>

      <div class="flex shrink-0 flex-col gap-2 border-t border-ag-rim bg-ag-canvas px-2.5 py-2">
        <Show when={replyOpen()}>
          <div class="ns-anim-slide-up flex flex-col gap-1.5 rounded-[10px] border border-ag-rim-strong bg-ag-card px-2.5 py-2">
            <textarea
              ref={textareaEl}
              class="side-mini-textarea w-full resize-none border-none bg-transparent font-[inherit] text-[0.7813rem] leading-[1.45] text-ui-ink outline-none"
              rows={2}
              placeholder={
                props.isRunning
                  ? props.t().steerSubagentPlaceholder
                  : props.t().replyThreadPlaceholder
              }
              value={replyText()}
              onInput={(e) => setReplyText(e.currentTarget.value)}
              onKeyDown={(e) => {
                if (e.isComposing || e.keyCode === 229) return;
                if (e.key === "Escape") {
                  e.preventDefault();
                  setReplyOpen(false);
                } else if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  void submitReply(
                    e.altKey ? "queue" : props.isRunning ? "steer" : "auto",
                  );
                }
              }}
            />
            <div class="flex items-center justify-between gap-2">
              <Show when={isReadOnly()}>
                <span class="inline-flex items-center gap-1 text-[0.6875rem] text-ui-muted">
                  <LockIcon size={10} />
                  <span>{props.t().readOnlyToolsHint}</span>
                </span>
              </Show>
              <div class="ml-auto inline-flex items-center gap-1.5">
                <button
                  type="button"
                  class="inline-flex h-[22px] w-[22px] cursor-pointer items-center justify-center rounded-md border-none bg-transparent text-ui-muted opacity-72 transition hover:bg-ui-ink/[0.08] hover:text-ui-ink hover:opacity-100"
                  onClick={() => setReplyOpen(false)}
                >
                  <XIcon size={12} />
                </button>
                <button
                  type="button"
                  class="inline-flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-full border-none bg-ui-primary text-ui-on-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.25),0_2px_6px_color-mix(in_srgb,var(--ui-primary)_30%,transparent)] transition hover:brightness-107 active:not-disabled:scale-94 disabled:cursor-not-allowed disabled:opacity-34 disabled:shadow-none"
                  disabled={!replyText().trim() || sending()}
                  onClick={() =>
                    void submitReply(props.isRunning ? "steer" : "auto")
                  }
                >
                  <ArrowUpIcon size={13} />
                </button>
              </div>
            </div>
          </div>
        </Show>

        <div
          class="flex min-h-7 items-center justify-between gap-2"
          data-testid="side-readonly-composer-bar"
        >
          <div class="flex min-w-0 flex-1 items-center gap-1.5 text-[0.7188rem] text-ui-muted">
            <Show
              when={props.isRunning}
              fallback={<CheckCircleIcon size={12} />}
            >
              <span class="ag-pulse h-1.5 w-1.5 shrink-0 rounded-full bg-ui-primary" />
            </Show>
            <span class="font-medium whitespace-nowrap text-ui-ink">
              {props.isRunning
                ? `${props.t().threadRunning}${elapsedStr() ? ` · ${elapsedStr()}` : ""}`
                : props.thread.status === "waiting"
                  ? props.t().waitingBadge
                  : props.t().toolDone}
            </span>
            <Show when={isReadOnly()}>
              <span class="inline-flex h-[18px] shrink-0 items-center justify-center gap-1 rounded-[5px] bg-ui-ink/[0.07] px-[5px] text-[0.625rem] leading-none font-semibold text-ui-muted">
                <LockIcon size={9} />
                <span class="ag-cap-center">{props.t().runtimeModeReadOnly}</span>
              </span>
            </Show>
            <Show when={providerLogo()}>
              {(logo) => <ProviderLogoMask dataUrl={logo()} size={13} />}
            </Show>
            <span class="truncate">{modelLabel()}</span>
          </div>

          <div class="inline-flex shrink-0 items-center gap-1.5">
            <Show when={props.isRunning}>
              <button
                type="button"
                class="inline-flex h-[22px] w-[22px] shrink-0 cursor-pointer items-center justify-center rounded-full border border-ui-error/28 bg-ui-error-container text-ui-on-error-container transition hover:brightness-96 active:scale-94"
                title={props.t().stop}
                aria-label={props.t().stop}
                onClick={props.onStop}
              >
                <StopIcon size={9} />
              </button>
            </Show>
            <button
              type="button"
              class="inline-flex h-[22px] cursor-pointer items-center gap-1 rounded-ui-pill border border-ui-border/80 bg-ui-surface-low px-[7px] text-[0.6875rem] font-semibold whitespace-nowrap text-ui-muted transition hover:bg-ui-surface-high hover:text-ui-ink"
              data-testid="side-steer-toggle-btn"
              onClick={() => {
                setReplyOpen((v) => !v);
                requestAnimationFrame(() => textareaEl?.focus());
              }}
            >
              <MessageSquareIcon size={11} />
              <span class="leading-[1.2]">
                {props.isRunning ? props.t().steer : props.t().replyAction}
              </span>
            </button>
          </div>
        </div>
      </div>
    </aside>
  );
}

import { createEffect, createSignal, For, onCleanup, Show } from "solid-js";
import {
  ArrowRightIcon,
  CheckCircleIcon,
  CheckIcon,
  EditIcon,
  FileTextIcon,
  LayersIcon,
  NsCollapsible,
  NsCollapsibleContent,
  NsCollapsibleTrigger,
  SparklesIcon,
  XIcon,
} from "@spacekernel/ui";
import type {
  PlanApprovalRequestPayload,
  PlanApprovalRequestRecord,
  PlanApprovalResolution,
  TimelineItem,
  UserInputRequestRecord,
  UserInputResolution,
} from "../domain/types.ts";
import type { AgentMessages } from "../locales";
import { MarkdownView } from "./MarkdownView";

export function ProposedPlanCard(props: {
  request?: PlanApprovalRequestRecord;
  payload: PlanApprovalRequestPayload;
  statusOverride?: "proposed" | "approved";
  isDark?: boolean;
  t: () => AgentMessages;
  onResolve?: (resolution: PlanApprovalResolution) => void | Promise<void>;
}) {
  const [reviseOpen, setReviseOpen] = createSignal(false);
  const [feedback, setFeedback] = createSignal("");
  const [expanded, setExpanded] = createSignal(true);
  const [submitting, setSubmitting] = createSignal(false);

  const isPending = () => props.request?.status === "pending";
  const isApproved = () => {
    if (props.statusOverride === "approved") return true;
    const req = props.request;
    return Boolean(
      req && req.status !== "pending" && req.resolution?.decision === "approve_plan",
    );
  };
  const statusLabel = () =>
    isApproved() ? props.t().planApprovedBadge : props.t().planProposedBadge;

  async function submitDecision(decision: "approve_plan" | "revise_plan") {
    if (!props.onResolve || submitting()) return;
    setSubmitting(true);
    try {
      await props.onResolve({
        decision,
        ...(decision === "revise_plan" && feedback().trim()
          ? { feedback: feedback().trim() }
          : {}),
      });
      setReviseOpen(false);
      setFeedback("");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <NsCollapsible
      open={expanded()}
      onOpenChange={setExpanded}
      class={`my-1.5 flex flex-col gap-2.5 rounded-xl border border-ag-rim-strong border-l-[3px] bg-ag-card px-3.5 py-3 shadow-[var(--ag-shadow-xs)] ${
        isApproved() ? "border-l-emerald-500" : "border-l-ui-primary"
      }`}
      data-testid="proposed-plan-card"
    >
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="inline-flex min-w-0 items-center gap-[7px]">
          <FileTextIcon size={14} />
          <span class="font-semibold text-ui-ink">{props.payload.title}</span>
          <span
            class={`inline-flex h-5 items-center rounded-full border px-[7px] text-[0.6563rem] font-semibold ${
              isApproved()
                ? "border-emerald-500/35 bg-emerald-500/12 text-emerald-600 dark:text-emerald-400"
                : "border-ag-rim bg-ag-well text-ui-muted"
            }`}
          >
            {statusLabel()}
          </span>
        </div>
        <div class="inline-flex items-center gap-2">
          <code class="rounded-[5px] bg-ag-well px-1.5 py-0.5 font-mono text-[0.6875rem] text-ui-muted">
            {props.payload.path}
          </code>
          <NsCollapsibleTrigger class="h-[26px] w-auto justify-center rounded-[7px] border border-ag-rim-strong bg-ag-floating px-[9px] font-[inherit] text-[0.6875rem] leading-[1.2] font-semibold text-ui-ink shadow-[var(--ag-top-light),var(--ag-shadow-xs)] hover:bg-ag-card">
            {expanded() ? props.t().collapseLabel : props.t().expandLabel}
          </NsCollapsibleTrigger>
        </div>
      </div>

      <NsCollapsibleContent>
        <div class="max-h-[360px] overflow-y-auto rounded-lg border border-ag-rim bg-ag-well px-2.5 py-2">
          <MarkdownView
            text={props.payload.markdown}
            isDark={Boolean(props.isDark)}
            copyLabel={props.t().copyCode}
            copiedLabel={props.t().copied}
            viewDiagramLabel={props.t().viewDiagram}
            viewCodeLabel={props.t().viewCode}
          />
        </div>
      </NsCollapsibleContent>

      <Show when={isPending() && props.onResolve}>
        <div class="flex flex-wrap items-center gap-2">
          <Show
            when={reviseOpen()}
            fallback={
              <>
                <button
                  type="button"
                  class="inline-flex h-7 cursor-pointer items-center gap-[5px] rounded-lg border border-ui-primary/70 bg-ui-primary px-[11px] font-[inherit] text-[0.75rem] font-semibold text-white disabled:cursor-not-allowed disabled:opacity-60"
                  data-testid="approve-plan-btn"
                  disabled={submitting()}
                  onClick={() => void submitDecision("approve_plan")}
                >
                  <CheckIcon size={13} />
                  <span>{props.t().approvePlanAction}</span>
                </button>
                <button
                  type="button"
                  class="inline-flex h-7 cursor-pointer items-center gap-[5px] rounded-lg border border-ag-rim-strong bg-ag-card px-2.5 font-[inherit] text-[0.75rem] font-medium text-ui-ink hover:not-disabled:bg-ag-well"
                  data-testid="revise-plan-btn"
                  disabled={submitting()}
                  onClick={() => setReviseOpen(true)}
                >
                  <EditIcon size={12} />
                  <span>{props.t().revisePlanAction}</span>
                </button>
              </>
            }
          >
            <div class="flex flex-1 items-center gap-1.5">
              <input
                type="text"
                class="h-[33px] min-w-0 flex-1 rounded-[9px] border border-ag-rim-strong bg-ag-card px-2.5 font-[inherit] text-[0.75rem] text-ui-ink shadow-[var(--ag-shadow-inset)] outline-none transition focus:border-ui-primary focus:bg-ag-floating"
                data-testid="plan-revise-input"
                value={feedback()}
                placeholder={props.t().revisePlanPlaceholder}
                onInput={(e) => setFeedback(e.currentTarget.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    void submitDecision("revise_plan");
                  }
                }}
              />
              <button
                type="button"
                class="inline-flex h-7 cursor-pointer items-center gap-[5px] rounded-lg border border-ui-primary/70 bg-ui-primary px-[11px] font-[inherit] text-[0.75rem] font-semibold text-white disabled:cursor-not-allowed disabled:opacity-60"
                data-testid="submit-plan-revise-btn"
                disabled={submitting()}
                onClick={() => void submitDecision("revise_plan")}
              >
                <ArrowRightIcon size={12} />
                <span>{props.t().sendRevisionAction}</span>
              </button>
              <button
                type="button"
                class="inline-flex h-[26px] w-[26px] shrink-0 cursor-pointer items-center justify-center rounded-[7px] border border-transparent bg-transparent text-ui-muted transition hover:bg-ui-surface-low hover:text-ui-ink"
                onClick={() => setReviseOpen(false)}
              >
                <XIcon size={12} />
              </button>
            </div>
          </Show>
        </div>
      </Show>
    </NsCollapsible>
  );
}

export function AskUserPanel(props: {
  request: UserInputRequestRecord;
  t: () => AgentMessages;
  onResolve: (resolution: UserInputResolution) => void | Promise<void>;
}) {
  const payload = () => props.request.payload;
  const [activeIdx, setActiveIdx] = createSignal(0);
  const [selectedMap, setSelectedMap] = createSignal<Record<string, string[]>>({});
  const [customTextMap, setCustomTextMap] = createSignal<Record<string, string>>({});
  const [submitting, setSubmitting] = createSignal(false);

  const questions = () => payload().questions ?? [];
  const currentQuestion = () => questions()[activeIdx()] ?? questions()[0];

  function toggleOption(qId: string, label: string, multiSelect?: boolean) {
    setSelectedMap((prev) => {
      const existing = prev[qId] ?? [];
      if (!multiSelect) {
        return { ...prev, [qId]: [label] };
      }
      const next = existing.includes(label)
        ? existing.filter((x) => x !== label)
        : [...existing, label];
      return { ...prev, [qId]: next };
    });
  }

  function buildAnswers(): Record<string, string[]> {
    const out: Record<string, string[]> = {};
    for (const q of questions()) {
      const chosen = [...(selectedMap()[q.id] ?? [])];
      const custom = (customTextMap()[q.id] ?? "").trim();
      if (custom) chosen.push(custom);
      out[q.id] = chosen;
    }
    return out;
  }

  async function submit() {
    if (submitting()) return;
    setSubmitting(true);
    try {
      await props.onResolve({
        decision: "answered",
        answers: buildAnswers(),
      });
    } finally {
      setSubmitting(false);
    }
  }

  createEffect(() => {
    const handler = (ev: KeyboardEvent) => {
      if (ev.target instanceof HTMLInputElement || ev.target instanceof HTMLTextAreaElement) {
        return;
      }
      if (ev.key >= "1" && ev.key <= "9") {
        const q = currentQuestion();
        if (!q) return;
        const opt = q.options[Number(ev.key) - 1];
        if (!opt) return;
        ev.preventDefault();
        toggleOption(q.id, opt.label, q.multiSelect);
      }
    };
    window.addEventListener("keydown", handler);
    onCleanup(() => window.removeEventListener("keydown", handler));
  });

  return (
    <div
      class="flex flex-col gap-2.5 rounded-xl border border-ui-primary/35 bg-ag-card px-3.5 py-3 shadow-[var(--ag-shadow-sm)]"
      data-testid="ask-user-panel"
    >
      <div class="flex items-center justify-between gap-2">
        <div class="inline-flex items-center gap-1.5 text-[0.7813rem] font-semibold text-ui-ink">
          <SparklesIcon size={14} />
          <span>{props.t().askUserPanelTitle}</span>
        </div>
        <Show when={questions().length > 1}>
          <div class="inline-flex items-center gap-1">
            <For each={questions()}>
              {(_q, idx) => (
                <button
                  type="button"
                  class={`h-[22px] cursor-pointer rounded-md border px-2 font-[inherit] text-[0.6875rem] font-semibold ${
                    idx() === activeIdx()
                      ? "border-ui-primary/50 bg-ui-primary/14 text-ui-primary"
                      : "border-ag-rim bg-ag-well text-ui-muted"
                  }`}
                  onClick={() => setActiveIdx(idx())}
                >
                  Q{idx() + 1}
                </button>
              )}
            </For>
          </div>
        </Show>
      </div>

      <Show when={currentQuestion()}>
        {(q) => (
          <div class="flex flex-col gap-2">
            <div class="text-[0.8125rem] leading-[1.45] font-medium text-ui-ink">
              {q().question}
            </div>
            <div class="flex flex-col gap-1.5">
              <For each={q().options}>
                {(opt, optIdx) => {
                  const isSelected = () =>
                    (selectedMap()[q().id] ?? []).includes(opt.label);
                  return (
                    <button
                      type="button"
                      class={`flex w-full cursor-pointer items-center gap-[9px] rounded-lg border px-2.5 py-2 text-left font-[inherit] text-ui-ink transition ${
                        isSelected()
                          ? "border-ui-primary bg-ui-primary/11"
                          : "border-ag-rim bg-ag-well hover:border-ag-rim-strong"
                      }`}
                      data-testid={`ask-user-opt-${q().id}-${optIdx()}`}
                      onClick={() => toggleOption(q().id, opt.label, q().multiSelect)}
                    >
                      <span class="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-[5px] border border-ag-rim-strong bg-ag-card font-mono text-[0.6875rem] font-semibold text-ui-muted">
                        {optIdx() + 1}
                      </span>
                      <div class="flex min-w-0 flex-1 flex-col gap-0.5">
                        <span class="text-[0.7813rem] font-medium">{opt.label}</span>
                        <Show when={opt.description}>
                          <span class="text-[0.7188rem] text-ui-muted">
                            {opt.description}
                          </span>
                        </Show>
                      </div>
                      <Show when={isSelected()}>
                        <CheckCircleIcon size={14} />
                      </Show>
                    </button>
                  );
                }}
              </For>
            </div>
            <Show when={q().allowCustom !== false}>
              <input
                type="text"
                class="mt-0.5 h-[33px] w-full rounded-[9px] border border-ag-rim-strong bg-ag-card px-2.5 font-[inherit] text-[0.75rem] text-ui-ink shadow-[var(--ag-shadow-inset)] outline-none transition focus:border-ui-primary focus:bg-ag-floating"
                data-testid={`ask-user-custom-${q().id}`}
                value={customTextMap()[q().id] ?? ""}
                placeholder={props.t().askUserCustomPlaceholder}
                onInput={(ev) => {
                  const v = ev.currentTarget.value;
                  setCustomTextMap((prev) => ({ ...prev, [q().id]: v }));
                }}
              />
            </Show>
          </div>
        )}
      </Show>

      <div class="flex items-center justify-end gap-2">
        <button
          type="button"
          class="inline-flex h-7 cursor-pointer items-center gap-[5px] rounded-lg border border-ag-rim-strong bg-ag-card px-2.5 font-[inherit] text-[0.75rem] font-medium text-ui-ink hover:not-disabled:bg-ag-well"
          disabled={submitting()}
          onClick={() => void props.onResolve({ decision: "cancel" })}
        >
          {props.t().cancelAction}
        </button>
        <button
          type="button"
          class="inline-flex h-7 cursor-pointer items-center gap-[5px] rounded-lg border border-ui-primary/70 bg-ui-primary px-[11px] font-[inherit] text-[0.75rem] font-semibold text-white disabled:cursor-not-allowed disabled:opacity-60"
          data-testid="ask-user-submit-btn"
          disabled={submitting()}
          onClick={() => void submit()}
        >
          <CheckIcon size={13} />
          <span>{props.t().submitAnswersAction}</span>
        </button>
      </div>
    </div>
  );
}

export function SystemNoticeChip(props: {
  item: Extract<TimelineItem, { kind: "notice" }>;
}) {
  return (
    <div
      class="mx-auto my-1 inline-flex items-center gap-1.5 rounded-full border border-ag-rim bg-ag-well px-2.5 py-1 text-[0.6875rem] leading-[1.35] text-ui-muted"
      data-testid={`system-notice-${props.item.code}`}
    >
      <LayersIcon size={12} />
      <span>{props.item.summary}</span>
    </div>
  );
}

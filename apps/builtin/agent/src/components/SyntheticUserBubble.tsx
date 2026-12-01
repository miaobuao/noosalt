import { createSignal, Show } from "solid-js";
import {
  BranchIcon,
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  Columns2Icon,
  ExternalLinkIcon,
  LayersIcon,
  NsCollapsible,
  NsCollapsibleContent,
  NsCollapsibleTrigger,
  SparklesIcon,
} from "@spacekernel/ui";
import type { AgentMessages } from "../locales";
import type { PresentedUserItem } from "../threads/syntheticBlocks";
import { MarkdownView } from "./MarkdownView";

export type SyntheticCardItem = Exclude<
  PresentedUserItem,
  { kind: "normal" | "skill" }
>;

const ROLE_TAG_CLS =
  "inline-flex shrink-0 items-center gap-[5px] rounded-[5px] bg-ui-ink/[0.07] px-[5px] py-px text-[0.625rem] font-semibold text-ui-muted";
const OPEN_THREAD_BTN_CLS =
  "inline-flex h-5 shrink-0 cursor-pointer items-center gap-1 rounded-md border border-ui-primary/30 bg-ui-primary/9 px-[7px] font-[inherit] text-[0.6563rem] font-semibold text-ui-primary transition hover:border-ui-primary/50 hover:bg-ui-primary/16";
const CARD_HEAD_CLS =
  "flex items-center justify-between gap-2 bg-ag-canvas/65 px-2.5 py-[7px]";
const CARD_BODY_CLS =
  "border-t border-ag-rim px-[11px] pt-2 pb-2.5 text-[0.7813rem]";
const TOGGLE_CLS =
  "min-w-0 flex-1 items-center gap-1.5 text-[0.75rem] font-semibold text-ui-ink";

export function SyntheticEnvelopeCard(props: {
  item: SyntheticCardItem;
  isDark?: boolean;
  highlightQuery?: string;
  onOpenThread?: (threadId: string) => void;
  t: () => AgentMessages;
}) {
  const [expanded, setExpanded] = createSignal(
    props.item.kind === "delegated_task" || props.item.kind === "side_chat_seed",
  );

  if (props.item.kind === "delegated_task") {
    const env = props.item;
    return (
      <div
        class="w-full overflow-hidden rounded-xl border border-ag-rim border-l-[3px] border-l-ui-primary bg-ag-card"
        data-testid="synthetic-delegated-task-card"
      >
        <div class={CARD_HEAD_CLS}>
          <div class="flex items-center gap-1.5 text-[0.75rem] font-semibold text-ui-ink">
            <LayersIcon size={13} />
            <span class="shrink-0">{props.t().delegatedTaskLabel}</span>
            <span class={ROLE_TAG_CLS}>{env.runtimeMode}</span>
          </div>
          <Show when={env.parentThreadId && props.onOpenThread}>
            <button
              type="button"
              class={OPEN_THREAD_BTN_CLS}
              onClick={() => props.onOpenThread?.(env.parentThreadId!)}
            >
              <ExternalLinkIcon size={10} />
              <span>{props.t().backToParent}</span>
            </button>
          </Show>
        </div>
        <div class={CARD_BODY_CLS}>
          <MarkdownView
            text={env.text}
            isDark={props.isDark}
            copyLabel={props.t().copyCode}
            copiedLabel={props.t().copied}
            viewDiagramLabel={props.t().viewDiagram}
            viewCodeLabel={props.t().viewCode}
            highlightQuery={props.highlightQuery}
          />
        </div>
      </div>
    );
  }

  if (props.item.kind === "delegated_completed") {
    const env = props.item;
    const isErr = env.status === "failed" || env.status === "interrupted";
    return (
      <NsCollapsible
        open={expanded()}
        onOpenChange={setExpanded}
        class={`w-full overflow-hidden rounded-xl border bg-ag-card ${
          isErr ? "border-ui-error/45" : "border-ag-rim"
        }`}
        data-testid="synthetic-delegated-completed-card"
      >
        <div class={CARD_HEAD_CLS}>
          <NsCollapsibleTrigger class={TOGGLE_CLS}>
            <span
              class={`h-[7px] w-[7px] shrink-0 rounded-full ${
                isErr ? "bg-ui-error" : "bg-ui-success"
              }`}
            />
            <span class="shrink-0">{props.t().subagentCompletedLabel}</span>
            <Show when={env.title}>
              <span class="truncate font-medium text-ui-muted">{env.title}</span>
            </Show>
            <span class={ROLE_TAG_CLS}>{env.runtimeMode}</span>
            {expanded() ? (
              <ChevronDownIcon size={12} />
            ) : (
              <ChevronRightIcon size={12} />
            )}
          </NsCollapsibleTrigger>
          <Show when={env.childThreadId && props.onOpenThread}>
            <button
              type="button"
              class={OPEN_THREAD_BTN_CLS}
              onClick={() => props.onOpenThread?.(env.childThreadId)}
            >
              <ExternalLinkIcon size={10} />
              <span>{props.t().openThread}</span>
            </button>
          </Show>
        </div>
        <NsCollapsibleContent>
          <div class={CARD_BODY_CLS}>
            <MarkdownView
              text={env.text}
              isDark={props.isDark}
              copyLabel={props.t().copyCode}
              copiedLabel={props.t().copied}
              viewDiagramLabel={props.t().viewDiagram}
              viewCodeLabel={props.t().viewCode}
              highlightQuery={props.highlightQuery}
            />
          </div>
        </NsCollapsibleContent>
      </NsCollapsible>
    );
  }

  if (props.item.kind === "side_chat_seed") {
    const env = props.item;
    return (
      <NsCollapsible
        open={expanded()}
        onOpenChange={setExpanded}
        class="w-full overflow-hidden rounded-xl border border-ag-rim border-l-[3px] border-l-ui-primary bg-ag-card"
        data-testid="synthetic-side-chat-card"
      >
        <div class={CARD_HEAD_CLS}>
          <NsCollapsibleTrigger class={TOGGLE_CLS}>
            <Columns2Icon size={12} />
            <span class="shrink-0">{props.t().sideChatSeedLabel}</span>
            <Show when={env.parentTitle}>
              <span class="truncate font-medium text-ui-muted">
                {env.parentTitle}
              </span>
            </Show>
            {expanded() ? (
              <ChevronDownIcon size={12} />
            ) : (
              <ChevronRightIcon size={12} />
            )}
          </NsCollapsibleTrigger>
          <Show when={env.parentThreadId && props.onOpenThread}>
            <button
              type="button"
              class={OPEN_THREAD_BTN_CLS}
              onClick={() => props.onOpenThread?.(env.parentThreadId)}
            >
              <ExternalLinkIcon size={10} />
              <span>{props.t().backToParent}</span>
            </button>
          </Show>
        </div>
        <NsCollapsibleContent>
          <div class={CARD_BODY_CLS}>
            <MarkdownView
              text={env.text}
              isDark={props.isDark}
              copyLabel={props.t().copyCode}
              copiedLabel={props.t().copied}
              viewDiagramLabel={props.t().viewDiagram}
              viewCodeLabel={props.t().viewCode}
              highlightQuery={props.highlightQuery}
            />
          </div>
        </NsCollapsibleContent>
      </NsCollapsible>
    );
  }

  if (props.item.kind === "request_resume") {
    const env = props.item;
    return (
      <NsCollapsible
        open={expanded()}
        onOpenChange={setExpanded}
        class="w-full overflow-hidden rounded-xl border border-ag-rim border-l-[3px] border-l-emerald-500 bg-ag-card"
        data-testid="synthetic-request-resume-card"
      >
        <div class={CARD_HEAD_CLS}>
          <NsCollapsibleTrigger class={TOGGLE_CLS}>
            <CheckIcon size={12} />
            <span class="shrink-0">{props.t().requestResumeLabel}</span>
            <Show when={env.decision}>
              <span class={ROLE_TAG_CLS}>{env.decision}</span>
            </Show>
            {expanded() ? (
              <ChevronDownIcon size={12} />
            ) : (
              <ChevronRightIcon size={12} />
            )}
          </NsCollapsibleTrigger>
        </div>
        <NsCollapsibleContent>
          <div class={CARD_BODY_CLS}>
            <MarkdownView
              text={env.text}
              isDark={props.isDark}
              copyLabel={props.t().copyCode}
              copiedLabel={props.t().copied}
              viewDiagramLabel={props.t().viewDiagram}
              viewCodeLabel={props.t().viewCode}
              highlightQuery={props.highlightQuery}
            />
          </div>
        </NsCollapsibleContent>
      </NsCollapsible>
    );
  }

  const env = props.item;
  return (
    <NsCollapsible
      open={expanded()}
      onOpenChange={setExpanded}
      class="w-full overflow-hidden rounded-xl border border-ag-rim bg-ag-card"
      data-testid="synthetic-merge-back-card"
    >
      <div class={CARD_HEAD_CLS}>
        <NsCollapsibleTrigger class={TOGGLE_CLS}>
          <BranchIcon size={12} />
          <span class="shrink-0">{props.t().mergeBackLabel}</span>
          <Show when={env.sourceTitle || env.sourceThreadId}>
            <span class={ROLE_TAG_CLS}>
              {env.sourceTitle || env.sourceThreadId}
            </span>
          </Show>
          {expanded() ? (
            <ChevronDownIcon size={12} />
          ) : (
            <ChevronRightIcon size={12} />
          )}
        </NsCollapsibleTrigger>
        <Show when={env.sourceThreadId && props.onOpenThread}>
          <button
            type="button"
            class={OPEN_THREAD_BTN_CLS}
            onClick={() => props.onOpenThread?.(env.sourceThreadId)}
          >
            <ExternalLinkIcon size={10} />
            <span>{props.t().openThread}</span>
          </button>
        </Show>
      </div>
      <NsCollapsibleContent>
        <div class={CARD_BODY_CLS}>
          <MarkdownView
            text={env.text}
            isDark={props.isDark}
            copyLabel={props.t().copyCode}
            copiedLabel={props.t().copied}
            viewDiagramLabel={props.t().viewDiagram}
            viewCodeLabel={props.t().viewCode}
            highlightQuery={props.highlightQuery}
          />
        </div>
      </NsCollapsibleContent>
    </NsCollapsible>
  );
}

export function SkillEnvelopePill(props: {
  name: string;
  skillPath?: string;
  t: () => AgentMessages;
}) {
  const [open, setOpen] = createSignal(false);
  return (
    <NsCollapsible
      open={open()}
      onOpenChange={setOpen}
      class="flex flex-col gap-[5px]"
    >
      <NsCollapsibleTrigger class="w-auto self-start rounded-full border border-ui-primary/30 bg-ui-primary/10 px-2 py-0.5 text-[0.6875rem] font-semibold text-ui-primary">
        <SparklesIcon size={11} />
        <span>
          {props.t().skillLabel}: {props.name}
        </span>
        <Show when={props.skillPath}>
          {open() ? <ChevronDownIcon size={10} /> : <ChevronRightIcon size={10} />}
        </Show>
      </NsCollapsibleTrigger>
      <Show when={props.skillPath}>
        <NsCollapsibleContent>
          <pre class="m-0 max-h-[180px] overflow-y-auto rounded-lg border border-ag-rim bg-ag-well px-[9px] py-[7px] font-mono text-[0.6875rem] leading-[1.45] whitespace-pre-wrap">
            {props.skillPath}
          </pre>
        </NsCollapsibleContent>
      </Show>
    </NsCollapsible>
  );
}

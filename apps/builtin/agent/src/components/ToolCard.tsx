import { createSignal, For, Show, type JSX } from "solid-js";
import { diffWordsWithSpace, parsePatch } from "diff";
import type { ToolCall, ToolResultMessage } from "@earendil-works/pi-ai";
import type { AgentMessages } from "../locales";
import type {
  ApprovalRequestRecord,
  ApprovalResolution,
  DelegationRecord,
} from "../domain/types";
import type { CodemodeNestedCallRecord } from "../plugins/features/codemode/codemodePlugin";
import {
  ArrowLeftIcon,
  ArrowRightIcon,
  BranchIcon,
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  CodeIcon,
  EditIcon,
  ExternalLinkIcon,
  FileTextIcon,
  FolderIcon,
  LayersIcon,
  ListIcon,
  MessageSquareIcon,
  NsCollapsible,
  NsCollapsibleContent,
  NsCollapsibleTrigger,
  PinIcon,
  SearchIcon,
  TerminalIcon,
  WrenchIcon,
  XIcon,
} from "@spacekernel/ui";

export interface ChildApprovalContext {
  threadId: string;
  threadTitle: string;
  onOpenThread: (threadId: string) => void;
}

interface DiffSegment {
  text: string;
  highlight: boolean;
}

interface ParsedDiffRow {
  kind: "add" | "del" | "ctx";
  oldLine?: number;
  newLine?: number;
  marker: string;
  text: string;
  segments?: DiffSegment[];
}

interface ParsedDiffHunk {
  index: number;
  oldStart: number;
  oldCount: number;
  newStart: number;
  newCount: number;
  added: number;
  removed: number;
  rows: ParsedDiffRow[];
}

function computeIntralineSegments(
  before: string,
  after: string,
): { delSegs: DiffSegment[]; addSegs: DiffSegment[] } {
  const parts = diffWordsWithSpace(before, after);
  const delSegs: DiffSegment[] = [];
  const addSegs: DiffSegment[] = [];
  for (const part of parts) {
    if (!part.added) delSegs.push({ text: part.value, highlight: Boolean(part.removed) });
    if (!part.removed) addSegs.push({ text: part.value, highlight: Boolean(part.added) });
  }
  return {
    delSegs: delSegs.length > 0 ? delSegs : [{ text: before || " ", highlight: false }],
    addSegs: addSegs.length > 0 ? addSegs : [{ text: after || " ", highlight: false }],
  };
}

function attachIntralineHighlights(rows: ParsedDiffRow[]): void {
  let i = 0;
  while (i < rows.length) {
    if (rows[i]!.kind !== "del") {
      i += 1;
      continue;
    }
    const delStart = i;
    while (i < rows.length && rows[i]!.kind === "del") i += 1;
    const delEnd = i;
    const addStart = i;
    while (i < rows.length && rows[i]!.kind === "add") i += 1;
    const addEnd = i;

    const pairCount = Math.min(delEnd - delStart, addEnd - addStart);
    for (let k = 0; k < pairCount; k += 1) {
      const delRow = rows[delStart + k]!;
      const addRow = rows[addStart + k]!;
      const { delSegs, addSegs } = computeIntralineSegments(
        delRow.text,
        addRow.text,
      );
      delRow.segments = delSegs;
      addRow.segments = addSegs;
    }
  }
}

function parseUnifiedDiffHunks(diff: string): ParsedDiffHunk[] {
  const cleaned = diff.replace(/\n… \(\d+ more lines\)$/, "");
  const trimmed = cleaned.trimStart();
  let normalized = trimmed.startsWith("@@ ")
    ? `--- a\n+++ b\n${trimmed}`
    : cleaned;
  let patches = parsePatch(normalized);

  // Support bare headerless `+/-` snippets by wrapping them in a synthetic hunk
  if (patches.every((p) => p.hunks.length === 0)) {
    const rawDiffLines = cleaned
      .split("\n")
      .filter((l) => l.startsWith("+") || l.startsWith("-") || l.startsWith(" "));
    if (rawDiffLines.length > 0) {
      const oldN = rawDiffLines.filter((l) => !l.startsWith("+")).length;
      const newN = rawDiffLines.filter((l) => !l.startsWith("-")).length;
      normalized = `--- a\n+++ b\n@@ -1,${oldN} +1,${newN} @@\n${rawDiffLines.join("\n")}`;
      patches = parsePatch(normalized);
    }
  }

  const hunks: ParsedDiffHunk[] = [];
  for (const patch of patches) {
    for (const h of patch.hunks) {
      let oldLn = h.oldStart;
      let newLn = h.newStart;
      let added = 0;
      let removed = 0;
      const rows: ParsedDiffRow[] = [];

      for (const line of h.lines) {
        if (line.startsWith("\\")) continue;
        if (line.startsWith("+")) {
          added += 1;
          rows.push({ kind: "add", newLine: newLn, marker: "+", text: line.slice(1) });
          newLn += 1;
        } else if (line.startsWith("-")) {
          removed += 1;
          rows.push({ kind: "del", oldLine: oldLn, marker: "−", text: line.slice(1) });
          oldLn += 1;
        } else {
          rows.push({
            kind: "ctx",
            oldLine: oldLn,
            newLine: newLn,
            marker: "",
            text: line.startsWith(" ") ? line.slice(1) : line,
          });
          oldLn += 1;
          newLn += 1;
        }
      }

      let oldCount = h.oldLines;
      let newCount = h.newLines;
      while (
        rows.length > 1 &&
        rows[rows.length - 1]!.kind === "ctx" &&
        rows[rows.length - 1]!.text === ""
      ) {
        rows.pop();
        if (oldCount > 1) oldCount -= 1;
        if (newCount > 1) newCount -= 1;
      }
      attachIntralineHighlights(rows);
      hunks.push({
        index: hunks.length + 1,
        oldStart: h.oldStart,
        oldCount,
        newStart: h.newStart,
        newCount,
        added,
        removed,
        rows,
      });
    }
  }
  return hunks;
}

function splitFilePath(rawPath: string): { dir: string; file: string } {
  const idx = rawPath.lastIndexOf("/");
  if (idx <= 0) return { dir: "", file: rawPath };
  return {
    dir: rawPath.slice(0, idx + 1),
    file: rawPath.slice(idx + 1),
  };
}

function summarizeCodemodeSource(code: string): string {
  const firstMeaningful = code
    .split("\n")
    .map((l) => l.trim())
    .find((l) => l.length > 0 && !l.startsWith("//"));
  if (!firstMeaningful) return "script";
  return firstMeaningful.length > 56
    ? `${firstMeaningful.slice(0, 53)}…`
    : firstMeaningful;
}

function compactDisplayPath(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("/ctx/")) return trimmed;
  const withoutCtx = trimmed.slice("/ctx/".length);
  if (!withoutCtx) return "/ctx";
  const slashIdx = withoutCtx.indexOf("/");
  if (slashIdx < 0) return withoutCtx;
  const rel = withoutCtx.slice(slashIdx + 1);
  return rel || withoutCtx.slice(0, slashIdx);
}

function summarizeArgs(
  toolName: string,
  args: Record<string, unknown>,
  compact = true,
): string {
  const formatPath = (p: string) => (compact ? compactDisplayPath(p) : p);
  const clip = (s: string, max = 56) =>
    compact && s.length > max ? `${s.slice(0, max - 1)}…` : s;
  if (toolName === "codemode" && typeof args.code === "string") {
    return summarizeCodemodeSource(args.code);
  }
  if (toolName === "delegate_task") {
    const label =
      typeof args.title === "string" && args.title
        ? args.title
        : typeof args.task === "string"
          ? args.task.replace(/\s+/g, " ").trim()
          : "";
    return clip(label);
  }
  if (toolName === "task_status" || toolName === "task_cancel") {
    return typeof args.taskId === "string" ? args.taskId : "";
  }
  if (toolName === "thread_search") {
    return typeof args.query === "string" ? clip(args.query) : "";
  }
  if (toolName === "thread_read") {
    const tid = typeof args.threadId === "string" ? args.threadId : "";
    const view = typeof args.view === "string" ? args.view : "messages";
    return tid ? `${tid} (${view})` : view;
  }
  if (toolName === "thread_send") {
    const tid = typeof args.threadId === "string" ? args.threadId : "";
    const msg =
      typeof args.message === "string"
        ? args.message.replace(/\s+/g, " ").trim()
        : "";
    return clip(`${tid}: ${msg}`);
  }
  if (toolName === "thread_create") {
    const label =
      (typeof args.title === "string" && args.title) ||
      (typeof args.message === "string" && args.message.replace(/\s+/g, " ").trim()) ||
      "new thread";
    return clip(label);
  }
  if (toolName === "thread_wait" || toolName === "thread_interrupt") {
    return typeof args.threadId === "string" ? args.threadId : "";
  }
  if (toolName === "thread_organize") {
    const action = typeof args.action === "string" ? args.action : "";
    const title = typeof args.title === "string" ? `: ${args.title}` : "";
    return clip(`${action}${title}`);
  }
  if (toolName === "thread_transfer") {
    const action = typeof args.action === "string" ? args.action : "";
    const target =
      typeof args.targetThreadId === "string" ? ` -> ${args.targetThreadId}` : "";
    return clip(`${action}${target}`);
  }
  if (toolName === "thread_list") {
    if (typeof args.titleContains === "string" && args.titleContains) {
      return clip(args.titleContains);
    }
    return args.includeSubagents === false ? "top-level" : "all";
  }
  if (toolName === "orchestrator_capabilities") {
    return typeof args.search === "string" ? clip(args.search) : "providers";
  }
  if (toolName === "grep" || toolName === "find") {
    const pat = typeof args.pattern === "string" ? args.pattern : "";
    const p =
      typeof args.path === "string" && args.path
        ? ` in ${formatPath(args.path)}`
        : "";
    const combined = `${pat}${p}`.trim();
    return compact && combined.length > 52
      ? `${combined.slice(0, 49)}…`
      : combined;
  }
  if (typeof args.path === "string" && args.path) return formatPath(args.path);
  if (typeof args.command === "string" && args.command) {
    const cmd = args.command.replace(/\s+/g, " ").trim();
    return compact && cmd.length > 56 ? `${cmd.slice(0, 53)}…` : cmd;
  }
  const keys = Object.keys(args);
  if (keys.length === 0) return toolName === "ls" ? "/ctx" : "";
  return JSON.stringify(args).slice(0, 64);
}

function renderToolIcon(toolName: string, size = 14): JSX.Element {
  switch (toolName) {
    case "ls":
      return <FolderIcon size={size} />;
    case "grep":
    case "find":
    case "thread_search":
      return <SearchIcon size={size} />;
    case "read":
      return <FileTextIcon size={size} />;
    case "write":
    case "edit":
      return <EditIcon size={size} />;
    case "bash":
      return <TerminalIcon size={size} />;
    case "codemode":
      return <CodeIcon size={size} />;
    case "delegate_task":
    case "orchestrator_capabilities":
      return <LayersIcon size={size} />;
    case "thread_list":
      return <ListIcon size={size} />;
    case "thread_read":
    case "thread_create":
    case "thread_send":
    case "thread_wait":
    case "thread_interrupt":
    case "task_status":
    case "task_cancel":
      return <MessageSquareIcon size={size} />;
    case "thread_organize":
      return <PinIcon size={size} />;
    case "thread_transfer":
      return <BranchIcon size={size} />;
    default:
      return <WrenchIcon size={size} />;
  }
}

export function DiffView(props: { diff: string; edgeToEdge?: boolean }) {
  const hunks = () => parseUnifiedDiffHunks(props.diff);
  return (
    <div
      class={
        props.edgeToEdge
          ? "max-h-[280px] overflow-auto bg-ag-chat font-mono text-[0.7188rem] leading-[1.6] dark:bg-[#0d0f16]"
          : "max-h-[280px] overflow-auto rounded-xl border border-ag-rim-strong bg-ag-chat font-mono text-[0.7188rem] leading-[1.6] shadow-[var(--ag-shadow-xs)] dark:bg-[#0d0f16]"
      }
    >
      <For each={hunks()}>
        {(hunk, idx) => (
          <>
            <div
              class={`flex items-center justify-between gap-2 border-b border-ag-rim bg-ui-primary/[0.05] px-3 py-1 text-[0.6563rem] font-medium text-ui-muted select-none dark:bg-ui-primary/[0.11]${
                idx() > 0 ? " border-t border-ag-rim" : ""
              }`}
            >
              <span class="truncate font-mono text-[0.6563rem] text-ui-muted">
                {`@@ -${hunk.oldStart},${hunk.oldCount} +${hunk.newStart},${hunk.newCount} @@`}
              </span>
              <span class="inline-flex shrink-0 items-center gap-1.5 font-mono text-[0.625rem] font-semibold">
                <Show when={hunk.added > 0}>
                  <span class="text-emerald-700 dark:text-emerald-400">
                    +{hunk.added}
                  </span>
                </Show>
                <Show when={hunk.removed > 0}>
                  <span class="text-rose-700 dark:text-rose-400">
                    -{hunk.removed}
                  </span>
                </Show>
              </span>
            </div>
            <div class="flex min-w-max flex-col py-0.5">
              <For each={hunk.rows}>
                {(row) => (
                  <div
                    class={`flex min-h-5 items-stretch whitespace-pre ${
                      row.kind === "add"
                        ? "bg-emerald-500/[0.09] dark:bg-emerald-500/[0.14]"
                        : row.kind === "del"
                          ? "bg-rose-500/[0.09] dark:bg-rose-500/[0.14]"
                          : ""
                    }`}
                  >
                    <span
                      class={`inline-flex w-[30px] shrink-0 items-center justify-end pr-1.5 text-[0.6563rem] tabular-nums select-none ${
                        row.kind === "add"
                          ? "bg-emerald-500/[0.12] text-emerald-700 dark:bg-emerald-500/[0.18] dark:text-emerald-400"
                          : row.kind === "del"
                            ? "bg-rose-500/[0.12] text-rose-700 dark:bg-rose-500/[0.18] dark:text-rose-400"
                            : "bg-ag-well/65 text-ui-muted/55 dark:bg-white/[0.02]"
                      }`}
                    >
                      {row.oldLine ?? ""}
                    </span>
                    <span
                      class={`inline-flex w-[30px] shrink-0 items-center justify-end border-r border-ag-rim pr-1.5 text-[0.6563rem] tabular-nums select-none ${
                        row.kind === "add"
                          ? "bg-emerald-500/[0.12] text-emerald-700 dark:bg-emerald-500/[0.18] dark:text-emerald-400"
                          : row.kind === "del"
                            ? "bg-rose-500/[0.12] text-rose-700 dark:bg-rose-500/[0.18] dark:text-rose-400"
                            : "bg-ag-well/65 text-ui-muted/55 dark:bg-white/[0.02]"
                      }`}
                    >
                      {row.newLine ?? ""}
                    </span>
                    <span
                      class={`inline-flex w-5 shrink-0 items-center justify-center font-bold select-none ${
                        row.kind === "add"
                          ? "text-emerald-600 dark:text-emerald-400"
                          : row.kind === "del"
                            ? "text-rose-600 dark:text-rose-400"
                            : "text-ui-muted/45"
                      }`}
                    >
                      {row.marker}
                    </span>
                    <span class="flex-1 py-px pr-3 text-ui-ink">
                      <Show
                        when={row.segments && row.segments.length > 0}
                        fallback={row.text || " "}
                      >
                        <For each={row.segments}>
                          {(seg) =>
                            seg.highlight ? (
                              <mark
                                class={`rounded-[3px] px-0.5 text-inherit ${
                                  row.kind === "add"
                                    ? "bg-emerald-500/24 dark:bg-emerald-400/28"
                                    : "bg-rose-500/24 dark:bg-rose-400/28"
                                }`}
                              >
                                {seg.text}
                              </mark>
                            ) : (
                              <span>{seg.text}</span>
                            )
                          }
                        </For>
                      </Show>
                    </span>
                  </div>
                )}
              </For>
            </div>
          </>
        )}
      </For>
    </div>
  );
}

const OPEN_THREAD_BTN_CLS =
  "inline-flex h-5 shrink-0 cursor-pointer items-center gap-1 rounded-md border border-ui-primary/30 bg-ui-primary/9 px-[7px] font-[inherit] text-[0.6563rem] font-semibold text-ui-primary transition hover:border-ui-primary/50 hover:bg-ui-primary/16";

export function ApprovalCard(props: {
  request: ApprovalRequestRecord;
  onResolve?: (resolution: ApprovalResolution) => void | Promise<void>;
  childContext?: ChildApprovalContext;
  queueMeta?: {
    index: number;
    total: number;
    onPrev: () => void;
    onNext: () => void;
  };
  compact?: boolean;
  t: () => AgentMessages;
}) {
  const [declineOpen, setDeclineOpen] = createSignal(false);
  const [feedback, setFeedback] = createSignal("");

  const payload = () => props.request.payload;
  const targetPath = (): string => {
    const p = payload().args.path;
    return typeof p === "string" ? p : "";
  };
  const pathParts = () => splitFilePath(targetPath());
  const targetCommand = (): string => {
    const c = payload().args.command;
    return typeof c === "string" ? c : "";
  };
  const isNested = () => Boolean(payload().parentToolCallId);
  const isNotResumable = () =>
    props.request.responseCapability === "not_resumable" ||
    props.request.status === "expired";
  const diffStats = () => {
    const dp = payload().diffPreview;
    if (!dp) return null;
    if (dp.addedLines === 0 && dp.removedLines === 0) return null;
    return { added: dp.addedLines, removed: dp.removedLines };
  };
  const fallbackArgsText = () => {
    if (
      payload().diffPreview ||
      (payload().toolName === "bash" && targetCommand())
    ) {
      return "";
    }
    const keys = Object.keys(payload().args ?? {});
    if (keys.length === 0) return "";
    return JSON.stringify(payload().args, null, 2);
  };

  function submitDecline() {
    const reason = feedback().trim();
    void props.onResolve?.({
      decision: "decline",
      ...(reason ? { feedback: reason } : {}),
    });
    setDeclineOpen(false);
    setFeedback("");
  }

  return (
    <div
      class={`flex flex-col overflow-hidden rounded-[13px] border border-ui-primary/42 bg-ag-floating shadow-[inset_0_1px_0_color-mix(in_srgb,var(--ui-primary)_26%,rgba(255,255,255,0.45)),var(--ag-shadow-md),0_0_0_1px_color-mix(in_srgb,var(--ui-primary)_10%,transparent)]${
        isNotResumable() ? " opacity-85" : ""
      }`}
      data-testid={props.childContext ? "child-approval-card" : "tool-approval-card"}
      data-tool={payload().toolName}
    >
      <Show when={props.childContext || (props.queueMeta && props.queueMeta.total > 1)}>
        <div class="flex items-center justify-between gap-2 border-b border-ag-rim px-2.5 py-1.5">
          <Show when={props.childContext}>
            {(ctx) => (
              <div class="flex min-w-0 items-center gap-1.5">
                <span class="shrink-0 rounded-[5px] bg-ui-surface-high px-[5px] py-px font-mono text-[0.625rem] font-semibold text-ui-muted">
                  {props.t().subagentApprovalTitle} · {ctx().threadTitle}
                </span>
                <button
                  type="button"
                  class={OPEN_THREAD_BTN_CLS}
                  onClick={() => ctx().onOpenThread(ctx().threadId)}
                >
                  <ExternalLinkIcon size={10} />
                  <span>{props.t().openThread}</span>
                </button>
              </div>
            )}
          </Show>
          <Show when={props.queueMeta && props.queueMeta.total > 1 ? props.queueMeta : null}>
            {(qm) => (
              <div class="inline-flex items-center gap-1 text-[0.6875rem] text-ui-muted">
                <button
                  type="button"
                  class="inline-flex h-[26px] w-[26px] shrink-0 cursor-pointer items-center justify-center rounded-[7px] border border-transparent bg-transparent text-ui-muted transition hover:bg-ui-surface-low hover:text-ui-ink"
                  onClick={qm().onPrev}
                  aria-label={props.t().prevPendingApproval}
                >
                  <ArrowLeftIcon size={11} />
                </button>
                <span>
                  {props.t().approvalQueueCounter(qm().index + 1, qm().total)}
                </span>
                <button
                  type="button"
                  class="inline-flex h-[26px] w-[26px] shrink-0 cursor-pointer items-center justify-center rounded-[7px] border border-transparent bg-transparent text-ui-muted transition hover:bg-ui-surface-low hover:text-ui-ink"
                  onClick={qm().onNext}
                  aria-label={props.t().nextPendingApproval}
                >
                  <ArrowRightIcon size={11} />
                </button>
              </div>
            )}
          </Show>
        </div>
      </Show>

      <div class="flex items-center gap-[9px] bg-ag-card px-[11px] py-[9px]">
        <span
          class={`inline-flex h-[26px] w-[26px] shrink-0 items-center justify-center rounded-lg ${
            payload().toolName === "bash"
              ? "bg-ui-error/13 text-ui-error"
              : "bg-ui-primary/14 text-ui-primary"
          }`}
          aria-hidden="true"
        >
          {renderToolIcon(payload().toolName, 13)}
        </span>

        <div class="flex min-w-0 flex-1 flex-col gap-px">
          <div class="flex min-w-0 items-center gap-1.5">
            <span class="shrink-0 font-mono text-[0.6875rem] leading-[1.2] font-bold tracking-[0.03em] text-ui-primary uppercase">
              {payload().toolName}
            </span>
            <Show when={isNested()}>
              <span class="shrink-0 rounded-[5px] bg-ui-surface-high px-[5px] py-px font-mono text-[0.625rem] font-semibold text-ui-muted">
                codemode
              </span>
            </Show>
            <Show when={pathParts().file}>
              <span
                class="truncate font-mono text-[0.7813rem] font-bold text-ui-ink"
                title={targetPath()}
              >
                {pathParts().file}
              </span>
            </Show>
          </div>
          <Show when={pathParts().dir}>
            <div
              class="truncate font-mono text-[0.6563rem] text-ui-muted"
              title={targetPath()}
            >
              {pathParts().dir}
            </div>
          </Show>
        </div>

        <Show when={diffStats()}>
          {(s) => (
            <span class="inline-flex shrink-0 items-center gap-[5px] rounded-full bg-ui-surface-high px-2 py-0.5 font-mono text-[0.6875rem] leading-[1.2] font-bold">
              <Show when={s().added > 0}>
                <span class="text-ui-success">+{s().added}</span>
              </Show>
              <Show when={s().removed > 0}>
                <span class="text-ui-error">−{s().removed}</span>
              </Show>
            </span>
          )}
        </Show>
      </div>

      <Show when={isNotResumable()}>
        <div
          class="mx-2.5 my-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-2.5 py-[7px] text-[0.7188rem] font-medium text-amber-700 dark:text-amber-400"
          data-testid="approval-not-resumable-banner"
        >
          {props.t().requestNotResumableLabel}
        </div>
      </Show>

      <Show when={payload().diffPreview?.diff}>
        {(diff) => (
          <div class={props.compact ? "max-h-[180px] overflow-y-auto" : undefined}>
            <DiffView diff={diff()} edgeToEdge />
          </div>
        )}
      </Show>

      <Show when={payload().toolName === "bash" && targetCommand()}>
        <div class="flex items-start gap-2 overflow-x-auto border-t border-ui-border/75 bg-ui-surface px-3 py-[9px] font-mono text-[0.75rem] leading-normal">
          <span class="shrink-0 font-bold text-ui-primary select-none" aria-hidden="true">
            $
          </span>
          <pre class="m-0 break-words whitespace-pre-wrap text-ui-ink">
            <code>{targetCommand()}</code>
          </pre>
        </div>
      </Show>

      <Show when={fallbackArgsText()}>
        {(raw) => (
          <div class="flex items-start gap-2 overflow-x-auto border-t border-ui-border/75 bg-ui-surface px-3 py-[9px] font-mono text-[0.75rem] leading-normal">
            <pre class="m-0 break-words whitespace-pre-wrap text-ui-ink">
              <code>{raw()}</code>
            </pre>
          </div>
        )}
      </Show>

      <Show when={!isNotResumable() && props.onResolve}>
        <Show
          when={!declineOpen()}
          fallback={
            <div class="flex items-center gap-1.5 border-t border-ui-border/80 bg-ui-surface-low/90 px-2.5 py-2">
              <input
                type="text"
                class="h-[33px] min-w-0 flex-1 rounded-[9px] border border-ag-rim-strong bg-ag-card px-2.5 font-[inherit] text-[0.75rem] text-ui-ink shadow-[var(--ag-shadow-inset)] outline-none transition focus:border-ui-primary focus:bg-ag-floating"
                data-testid="decline-feedback-input"
                value={feedback()}
                placeholder={props.t().declineFeedbackPlaceholder}
                onInput={(e) => setFeedback(e.currentTarget.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    submitDecline();
                  }
                }}
              />
              <button
                type="button"
                class="inline-flex h-7 cursor-pointer items-center justify-center gap-[5px] rounded-lg border border-transparent bg-transparent px-2 font-[inherit] text-[0.75rem] leading-[1.2] font-semibold whitespace-nowrap text-ui-muted transition hover:bg-ui-error/12 hover:text-ui-error active:scale-98"
                data-testid="confirm-decline-tool-btn"
                onClick={submitDecline}
              >
                {props.t().confirmDeclineAction}
              </button>
              <button
                type="button"
                class="inline-flex h-[26px] w-[26px] shrink-0 cursor-pointer items-center justify-center rounded-[7px] border border-transparent bg-transparent text-ui-muted transition hover:bg-ui-surface-low hover:text-ui-ink"
                onClick={() => setDeclineOpen(false)}
              >
                <XIcon size={12} />
              </button>
            </div>
          }
        >
          <div class="flex items-center justify-between gap-2 border-t border-ui-border/80 bg-ui-surface-low/90 px-2.5 py-2">
            <button
              type="button"
              class="inline-flex h-7 cursor-pointer items-center justify-center gap-[5px] rounded-lg border border-transparent bg-transparent px-2 font-[inherit] text-[0.75rem] leading-[1.2] font-semibold whitespace-nowrap text-ui-muted transition hover:bg-ui-error/12 hover:text-ui-error active:scale-98"
              data-testid="deny-tool-btn"
              onClick={() => setDeclineOpen(true)}
            >
              <XIcon size={12} />
              <span>{props.t().denyTool}</span>
            </button>

            <div class="flex shrink-0 items-center gap-1.5">
              <button
                type="button"
                class="inline-flex h-7 cursor-pointer items-center justify-center gap-[5px] rounded-lg border border-ui-border/95 bg-ui-surface px-2.5 font-[inherit] text-[0.75rem] leading-[1.2] font-semibold whitespace-nowrap text-ui-ink transition hover:border-ui-outline-variant hover:bg-ui-surface-high active:scale-98"
                data-testid="approve-session-btn"
                title={props.t().autoApproveTooltip}
                onClick={() => void props.onResolve?.({ decision: "approve_session" })}
              >
                {props.t().approveSession}
              </button>
              <button
                type="button"
                class="inline-flex h-7 cursor-pointer items-center justify-center gap-[5px] rounded-lg border border-transparent bg-ui-primary px-3 font-[inherit] text-[0.75rem] leading-[1.2] font-semibold whitespace-nowrap text-ui-on-primary transition hover:brightness-106 active:scale-98"
                data-testid="approve-once-btn"
                onClick={() => void props.onResolve?.({ decision: "approve_once" })}
              >
                <CheckIcon size={12} />
                <span>{props.t().approveOnce}</span>
              </button>
            </div>
          </div>
        </Show>
      </Show>
    </div>
  );
}

export function ToolCallCard(props: {
  toolCall: ToolCall;
  result?: ToolResultMessage;
  liveDetails?: Record<string, unknown>;
  running: boolean;
  pendingApproval?: ApprovalRequestRecord;
  expiredRequest?: ApprovalRequestRecord;
  onResolveRequest?: (requestId: string, resolution: ApprovalResolution) => void | Promise<void>;
  liveSubagent?: DelegationRecord;
  isLinkedThreadRunning?: boolean;
  onOpenThread?: (threadId: string) => void;
  onCancelTask?: (taskId: string) => void;
  t: () => AgentMessages;
}) {
  const [expanded, setExpanded] = createSignal(false);

  const summary = () =>
    summarizeArgs(
      props.toolCall.name,
      (props.toolCall.arguments ?? {}) as Record<string, unknown>,
      true,
    );

  const rawSummary = () =>
    summarizeArgs(
      props.toolCall.name,
      (props.toolCall.arguments ?? {}) as Record<string, unknown>,
      false,
    );

  const details = () => {
    if (props.result?.details && typeof props.result.details === "object") {
      return props.result.details as Record<string, unknown>;
    }
    return props.liveDetails ?? null;
  };

  const nestedCalls = (): CodemodeNestedCallRecord[] => {
    const nativeCalls = props.result?.nestedCalls?.calls;
    if (Array.isArray(nativeCalls) && nativeCalls.length > 0) {
      return nativeCalls.map((c): CodemodeNestedCallRecord => {
        const base = {
          id: c.id,
          name: c.name,
          args: c.arguments
            ? JSON.stringify(c.arguments)
            : c.argumentsBytes
              ? `(${c.argumentsBytes}B)`
              : "",
        };
        if (c.status === "ok") {
          return { ...base, status: "ok", durationMs: c.durationMs ?? 0 };
        }
        if (c.status === "error") {
          return {
            ...base,
            status: "error",
            durationMs: c.durationMs ?? 0,
            error: c.error ?? "Tool error",
          };
        }
        return { ...base, status: "running" };
      });
    }
    const d = details();
    return Array.isArray(d?.calls) ? (d.calls as CodemodeNestedCallRecord[]) : [];
  };

  const diffText = () => {
    const dp = props.pendingApproval?.payload.diffPreview;
    if (dp?.diff) return dp.diff;
    const d = details();
    return typeof d?.diff === "string" ? d.diff : "";
  };

  const diffStats = () => {
    const dp = props.pendingApproval?.payload.diffPreview;
    const added =
      dp?.addedLines ??
      (typeof details()?.addedLines === "number"
        ? (details()!.addedLines as number)
        : undefined);
    const removed =
      dp?.removedLines ??
      (typeof details()?.removedLines === "number"
        ? (details()!.removedLines as number)
        : undefined);
    if (added === undefined && removed === undefined) return null;
    if ((added ?? 0) === 0 && (removed ?? 0) === 0) return null;
    return { added: added ?? 0, removed: removed ?? 0 };
  };

  const extraTelemetry = () => {
    const d = details();
    if (!d) return "";
    if (props.toolCall.name === "codemode") {
      const count = nestedCalls().length;
      const wall =
        typeof d.wallTimeSeconds === "number" ? `${d.wallTimeSeconds}s` : "";
      if (count > 0 && wall) return `${props.t().nestedCallsCount(count)} · ${wall}`;
      if (count > 0) return props.t().nestedCallsCount(count);
      return wall;
    }
    if (props.toolCall.name === "grep" && typeof d.matchCount === "number") {
      return `${d.matchCount} hits`;
    }
    if (props.toolCall.name === "find" && typeof d.count === "number") {
      return `${d.count} files`;
    }
    if (
      props.toolCall.name === "read" &&
      typeof d.startLine === "number" &&
      typeof d.endLine === "number" &&
      typeof d.totalLines === "number"
    ) {
      return `L${d.startLine}-${d.endLine}/${d.totalLines}`;
    }
    if (props.toolCall.name === "bash" && typeof d.wallTimeSeconds === "number") {
      return `${d.wallTimeSeconds}s`;
    }
    if (props.toolCall.name === "thread_search" && typeof d.matchCount === "number") {
      return `${d.matchCount} hits`;
    }
    if (
      props.toolCall.name === "thread_list" &&
      typeof d.count === "number" &&
      typeof d.total === "number"
    ) {
      return `${d.count}/${d.total}`;
    }
    if (
      props.toolCall.name === "thread_read" &&
      typeof d.itemCount === "number" &&
      typeof d.totalItems === "number"
    ) {
      return `${d.itemCount}/${d.totalItems}`;
    }
    if (
      props.toolCall.name === "delegate_task" ||
      props.toolCall.name === "task_status"
    ) {
      const liveStatus = props.isLinkedThreadRunning
        ? "running"
        : props.liveSubagent?.status ??
          (typeof d?.status === "string" ? d.status : "");
      const perm =
        props.liveSubagent?.policy ??
        (d?.policy && typeof d.policy === "object"
          ? (d.policy as { runtimeMode?: string })
          : undefined);
      const modeStr =
        typeof perm?.runtimeMode === "string"
          ? perm.runtimeMode
          : typeof props.toolCall.arguments?.runtimeMode === "string"
            ? props.toolCall.arguments.runtimeMode
            : "";
      if (liveStatus) {
        return modeStr ? `${modeStr} · ${liveStatus}` : liveStatus;
      }
    }
    return "";
  };

  const delegateTaskId = (): string | null => {
    if (props.toolCall.name !== "delegate_task") return null;
    if (props.liveSubagent?.taskId) return props.liveSubagent.taskId;
    const d = details();
    return typeof d?.taskId === "string" ? d.taskId : null;
  };

  const canCancelDelegate = () =>
    props.toolCall.name === "delegate_task" &&
    Boolean(props.onCancelTask) &&
    Boolean(delegateTaskId()) &&
    (props.isLinkedThreadRunning ||
      props.liveSubagent?.status === "running" ||
      (props.running && !props.result));

  const linkedThreadId = (): string | null => {
    const n = props.toolCall.name;
    if (
      n !== "delegate_task" &&
      n !== "task_status" &&
      n !== "thread_create" &&
      n !== "thread_read" &&
      n !== "thread_send" &&
      n !== "thread_wait" &&
      n !== "thread_transfer"
    ) {
      return null;
    }
    const d = details();
    if (!d) return null;
    const candidate =
      (typeof d.childThreadId === "string" && d.childThreadId) ||
      (typeof d.targetThreadId === "string" && d.targetThreadId) ||
      (typeof d.threadId === "string" && d.threadId) ||
      "";
    return candidate || null;
  };

  const isTruncated = () => details()?.truncated === true;

  const resultText = () => {
    if (!props.result) return "";
    return props.result.content
      .filter((b) => b.type === "text")
      .map((b) => b.text)
      .join("\n");
  };

  const statusLabel = () => {
    if (props.pendingApproval) return props.t().toolPendingApproval;
    if (props.expiredRequest) return props.t().requestNotResumableLabel;
    if (props.running) return props.t().toolRunning;
    if (props.result?.isError) return props.t().toolError;
    if (props.result) return props.t().toolDone;
    return props.t().toolRunning;
  };

  const statusTone = () => {
    if (props.pendingApproval || props.expiredRequest) return "warn";
    if (props.running) return "info";
    if (props.result?.isError) return "err";
    return "ok";
  };

  const shouldShowBody = () =>
    expanded() ||
    Boolean(props.expiredRequest) ||
    (props.toolCall.name === "codemode" && props.running && nestedCalls().length > 0);

  const toneBadgeCls = () => {
    switch (statusTone()) {
      case "warn":
        return "bg-ui-primary-container text-ui-on-primary-container";
      case "info":
        return "bg-ui-secondary-container text-ui-on-secondary-container";
      case "err":
        return "bg-ui-error-container text-ui-on-error-container";
      default:
        return "bg-ui-success/15 text-ui-success";
    }
  };

  const preCls =
    "m-0 max-h-[220px] overflow-x-auto rounded-lg border border-ag-rim-strong/75 bg-ag-well px-2.5 py-2 font-mono text-[0.7188rem] leading-[1.48] whitespace-pre shadow-[var(--ag-shadow-inset)]";

  const isPureEdgeDiff = () =>
    Boolean(diffText()) &&
    !props.expiredRequest &&
    props.toolCall.name !== "delegate_task" &&
    props.toolCall.name !== "bash" &&
    props.toolCall.name !== "codemode" &&
    nestedCalls().length === 0;

  return (
    <Show
      when={props.pendingApproval}
      fallback={
        <NsCollapsible
          open={shouldShowBody()}
          onOpenChange={setExpanded}
          class={`group overflow-hidden border transition ${
            shouldShowBody()
              ? "my-1.5 -mx-1 rounded-xl border-ag-rim-strong bg-ag-card shadow-[var(--ag-top-light),var(--ag-shadow-sm)]"
              : "mx-[-6px] rounded-[7px] border-transparent bg-transparent hover:border-ag-rim hover:bg-ui-ink/[0.035]"
          }${
            statusTone() === "warn"
              ? " !border-ui-primary shadow-[0_0_0_1px_color-mix(in_srgb,var(--ui-primary)_26%,transparent)]"
              : statusTone() === "err"
                ? " !border-ui-error/50 !bg-ui-error/5"
                : ""
          }`}
          data-testid={`tool-card-${props.toolCall.name}`}
        >
          <div
            class={`flex w-full items-center gap-1 text-[0.75rem] leading-[1.2] text-ui-muted ${
              shouldShowBody()
                ? "min-h-[30px] bg-ag-well/75 px-1.5 py-1 dark:bg-white/[0.03]"
                : "min-h-[26px] py-0.5 pr-1.5 pl-0"
            }`}
          >
            <NsCollapsibleTrigger class="min-h-6 flex-1 items-center gap-1.5 px-1.5 py-0.5 leading-[1.2] text-inherit max-[440px]:gap-[5px] max-[440px]:px-[5px] @max-[440px]/pane:gap-[5px] @max-[440px]/pane:px-[5px]">
              <span
                class="inline-flex shrink-0 items-center justify-center text-ui-muted opacity-78"
                aria-hidden="true"
              >
                {renderToolIcon(props.toolCall.name, 13)}
              </span>
              <span class="shrink-0 font-sans leading-[1.2] font-semibold text-ui-ink/85">
                {props.toolCall.name}
              </span>
              <Show when={summary()}>
                <span
                  class="min-w-0 flex-1 truncate font-mono text-[0.7188rem] leading-[1.3] text-ui-muted/90"
                  title={rawSummary()}
                >
                  {summary()}
                </span>
              </Show>
              <Show when={diffStats()}>
                {(s) => (
                  <span class="inline-flex shrink-0 items-center gap-1 font-mono text-[0.6875rem] leading-[1.2] font-semibold max-[440px]:hidden @max-[440px]/pane:hidden">
                    <Show when={s().added > 0}>
                      <span class="rounded-md bg-emerald-500/12 px-1.5 py-0.5 text-emerald-700 dark:text-emerald-400">
                        +{s().added}
                      </span>
                    </Show>
                    <Show when={s().removed > 0}>
                      <span class="rounded-md bg-rose-500/12 px-1.5 py-0.5 text-rose-700 dark:text-rose-400">
                        -{s().removed}
                      </span>
                    </Show>
                  </span>
                )}
              </Show>
              <Show when={extraTelemetry()}>
                <span class="shrink-0 font-mono text-[0.6875rem] leading-[1.2] text-ui-muted opacity-72 max-[440px]:hidden @max-[440px]/pane:hidden">
                  {extraTelemetry()}
                </span>
              </Show>
              <Show when={isTruncated()}>
                <span class="shrink-0 rounded-full bg-ui-primary/10 px-[5px] py-px font-mono text-[0.6875rem] leading-[1.2] text-ui-primary max-[440px]:hidden @max-[440px]/pane:hidden">
                  {props.t().truncatedTag}
                </span>
              </Show>
              <Show when={statusTone() !== "ok"}>
                <span
                  class={`inline-flex h-[18px] w-[18px] shrink-0 items-center justify-center rounded-full ${toneBadgeCls()}`}
                  title={statusLabel()}
                  aria-label={statusLabel()}
                >
                  <Show
                    when={statusTone() === "err"}
                    fallback={
                      <span
                        class={`h-1.5 w-1.5 rounded-full bg-current${
                          statusTone() === "info" ? " ag-pulse" : ""
                        }`}
                      />
                    }
                  >
                    <XIcon size={11} />
                  </Show>
                </span>
              </Show>
              <span class="-ml-1 inline-flex w-0 shrink-0 items-center overflow-hidden text-ui-muted opacity-0 transition group-hover:ml-0 group-hover:w-3 group-hover:opacity-65 group-data-[expanded]:ml-0 group-data-[expanded]:w-3 group-data-[expanded]:opacity-65">
                {shouldShowBody() ? (
                  <ChevronDownIcon size={12} />
                ) : (
                  <ChevronRightIcon size={12} />
                )}
              </span>
            </NsCollapsibleTrigger>

            <Show when={canCancelDelegate()}>
              <button
                type="button"
                class="inline-flex h-5 shrink-0 cursor-pointer items-center gap-1 rounded-md border border-ui-error/30 bg-ui-error/9 px-[7px] font-[inherit] text-[0.6563rem] font-semibold text-ui-error hover:bg-ui-error/16"
                title={props.t().stopSubagent}
                onClick={() => {
                  const tid = delegateTaskId();
                  if (tid) props.onCancelTask?.(tid);
                }}
              >
                <XIcon size={10} />
                <span>{props.t().stopSubagent}</span>
              </button>
            </Show>

            <Show when={linkedThreadId() && props.onOpenThread}>
              <button
                type="button"
                class={OPEN_THREAD_BTN_CLS}
                data-testid="tool-open-thread-btn"
                onClick={() => {
                  const tid = linkedThreadId();
                  if (tid) props.onOpenThread?.(tid);
                }}
              >
                <ExternalLinkIcon size={10} />
                <span>{props.t().openThread}</span>
              </button>
            </Show>
          </div>

          <NsCollapsibleContent>
            <Show
              when={isPureEdgeDiff()}
              fallback={
                <div class="flex flex-col gap-2 border-t border-ag-rim px-2.5 py-[9px]">
                  <Show when={props.expiredRequest}>
                    <div
                      class="my-1 rounded-lg border border-amber-500/40 bg-amber-500/10 px-2.5 py-[7px] text-[0.7188rem] font-medium text-amber-700 dark:text-amber-400"
                      data-testid="approval-not-resumable-banner"
                    >
                      {props.t().requestNotResumableLabel}
                    </div>
                  </Show>
                  <Show when={props.toolCall.name === "delegate_task"}>
                    <Show
                      when={
                        typeof props.toolCall.arguments?.task === "string" &&
                        props.toolCall.arguments.task
                      }
                    >
                      <div class="flex flex-col gap-1">
                        <div class="mb-1 text-[0.6875rem] font-bold text-ui-muted">
                          {props.t().delegatedTaskLabel}
                        </div>
                        <pre class={preCls}>
                          <code>{String(props.toolCall.arguments.task)}</code>
                        </pre>
                      </div>
                    </Show>
                    <Show when={props.liveSubagent?.summary || props.liveSubagent?.error}>
                      <div>
                        <pre class={preCls}>
                          {props.liveSubagent?.error || props.liveSubagent?.summary}
                        </pre>
                      </div>
                    </Show>
                  </Show>

                  <Show
                    when={
                      props.toolCall.name === "bash" &&
                      typeof props.toolCall.arguments?.command === "string"
                    }
                  >
                    <div class="flex flex-col gap-1">
                      <div class="mb-1 text-[0.6875rem] font-bold text-ui-muted">
                        {props.t().commandLabel}
                      </div>
                      <pre class={preCls}>
                        <code>{String(props.toolCall.arguments.command)}</code>
                      </pre>
                    </div>
                  </Show>

                  <Show
                    when={
                      props.toolCall.name === "codemode" &&
                      typeof props.toolCall.arguments?.code === "string"
                    }
                  >
                    <div class="flex flex-col gap-1">
                      <div class="mb-1 text-[0.6875rem] font-bold text-ui-muted">
                        {props.t().scriptLabel}
                      </div>
                      <pre class={preCls}>
                        <code>{String(props.toolCall.arguments.code)}</code>
                      </pre>
                    </div>
                  </Show>

                  <Show when={nestedCalls().length > 0}>
                    <div class="flex flex-col gap-[3px] rounded-lg border border-ui-border/75 bg-ui-surface px-2 py-[5px]">
                      <For each={nestedCalls()}>
                        {(call) => (
                          <div class="flex min-w-0 items-center gap-[7px] font-mono text-[0.6875rem] leading-[1.45]">
                            <span
                              class={`h-1.5 w-1.5 shrink-0 rounded-full ${
                                call.status === "ok"
                                  ? "bg-ui-success"
                                  : call.status === "running"
                                    ? "bg-ui-primary"
                                    : "bg-ui-error"
                              }`}
                            />
                            <span class="shrink-0 font-bold text-ui-ink">
                              {call.name}
                            </span>
                            <span class="min-w-0 flex-1 truncate text-ui-muted">
                              {call.args}
                            </span>
                            <Show when={call.status !== "running" && typeof call.durationMs === "number"}>
                              <span class="shrink-0 text-[0.6563rem] text-ui-muted">
                                {call.status !== "running" ? `${call.durationMs}ms` : ""}
                              </span>
                            </Show>
                          </div>
                        )}
                      </For>
                    </div>
                  </Show>

                  <Show when={diffText()}>
                    <DiffView diff={diffText()} />
                  </Show>

                  <Show
                    when={
                      props.result &&
                      !(
                        props.toolCall.name === "delegate_task" &&
                        (props.liveSubagent?.summary || props.liveSubagent?.error)
                      )
                    }
                  >
                    <div>
                      <pre class={preCls}>
                        {resultText() || props.t().emptyReply}
                      </pre>
                    </div>
                  </Show>
                </div>
              }
            >
              <div class="border-t border-ag-rim">
                <DiffView diff={diffText()} edgeToEdge />
                <Show when={props.result}>
                  <Show
                    when={
                      !props.result!.isError &&
                      resultText().trim().length > 0 &&
                      !resultText().includes("\n") &&
                      resultText().length <= 140
                    }
                    fallback={
                      <Show when={resultText().trim().length > 0}>
                        <div class="border-t border-ag-rim p-2.5">
                          <pre class={preCls}>{resultText()}</pre>
                        </div>
                      </Show>
                    }
                  >
                    <div class="flex items-center gap-1.5 border-t border-ag-rim bg-ag-well/60 px-3 py-1.5 font-mono text-[0.6875rem] text-ui-muted dark:bg-white/[0.02]">
                      <span class="inline-flex shrink-0 text-emerald-600 dark:text-emerald-400">
                        <CheckIcon size={12} />
                      </span>
                      <span class="truncate">{resultText()}</span>
                    </div>
                  </Show>
                </Show>
              </div>
            </Show>
          </NsCollapsibleContent>
        </NsCollapsible>
      }
    >
      {(approval) => (
        <ApprovalCard
          request={approval()}
          onResolve={(res) => props.onResolveRequest?.(approval().requestId, res)}
          t={props.t}
        />
      )}
    </Show>
  );
}

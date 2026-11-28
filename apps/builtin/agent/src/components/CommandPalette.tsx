import {
  createEffect,
  createMemo,
  createSignal,
  For,
  onCleanup,
  Show,
  type Accessor,
} from "solid-js";
import {
  BrainIcon,
  Columns2Icon,
  CompressIcon,
  Dialog,
  ListIcon,
  MessageSquareIcon,
  PanelLeftCloseIcon,
  PinIcon,
  PlusIcon,
  SearchIcon,
  ShieldIcon,
  SlidersIcon,
  XIcon,
} from "@spacekernel/ui";
import type { AgentMessages } from "../locales";
import type {
  InteractionMode,
  RuntimeMode,
  SessionStorageMode,
  ThreadSearchMatch,
  ThreadShell,
} from "../domain/types";
import {
  buildPaletteSections,
  type PaletteActionId,
  type PaletteActionItem,
  type PaletteItem,
} from "../threads/paletteModel";
import { formatRelativeTime } from "../threads/threadUiHelpers";
import { renderHighlightedText } from "./MarkdownView";

export type { PaletteActionId };

export interface PaletteOpenThreadOptions {
  targetEntryUuid?: string;
  highlightQuery?: string;
}

const MOD_KEY =
  typeof navigator !== "undefined" &&
  /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent)
    ? "⌘"
    : "Ctrl+";

export function CommandPalette(props: {
  open: Accessor<boolean>;
  currentThreadId: Accessor<string>;
  threads: Accessor<ThreadShell[]>;
  runningThreadIds: Accessor<Set<string>>;
  canCompact: Accessor<boolean>;
  contextUsagePct: Accessor<number>;
  canCycleThinking: Accessor<boolean>;
  thinkingLabel: Accessor<string>;
  runtimeMode: Accessor<RuntimeMode>;
  interactionMode?: Accessor<InteractionMode>;
  nowMs: Accessor<number>;
  isZh: Accessor<boolean>;
  t: Accessor<AgentMessages>;
  onSearch: (input: {
    query: string;
    includeSubagents?: boolean;
    archived?: boolean;
    limit?: number;
  }) => Promise<ThreadSearchMatch[]>;
  onClose: () => void;
  onSelectThread: (
    threadId: string,
    storage?: SessionStorageMode,
    options?: PaletteOpenThreadOptions,
  ) => void;
  onRunAction: (id: PaletteActionId) => void;
}) {
  const [query, setQuery] = createSignal("");
  const [includeSubagents, setIncludeSubagents] = createSignal(false);
  const [includeArchived, setIncludeArchived] = createSignal(false);
  const [matches, setMatches] = createSignal<ThreadSearchMatch[]>([]);
  const [selectedIdx, setSelectedIdx] = createSignal(0);
  const [pointerMoved, setPointerMoved] = createSignal(false);

  let inputEl: HTMLInputElement | undefined;
  let searchTimer: ReturnType<typeof setTimeout> | null = null;
  let searchSeq = 0;

  createEffect(() => {
    if (props.open()) {
      setQuery("");
      setMatches([]);
      setSelectedIdx(0);
      setPointerMoved(false);
      requestAnimationFrame(() => inputEl?.focus());
    }
  });

  createEffect(() => {
    if (!props.open()) return;
    const raw = query().trim();
    const sub = includeSubagents();
    const arch = includeArchived();
    props.threads();
    const seq = ++searchSeq;
    if (searchTimer) {
      clearTimeout(searchTimer);
      searchTimer = null;
    }
    if (!raw || raw.startsWith(">")) {
      setMatches([]);
      return;
    }
    searchTimer = setTimeout(() => {
      void props
        .onSearch({
          query: raw,
          limit: 24,
          includeSubagents: sub,
          archived: arch,
        })
        .then((res) => {
          if (seq === searchSeq) setMatches(res);
        })
        .catch(() => {
          if (seq === searchSeq) setMatches([]);
        });
    }, 90);
    onCleanup(() => {
      if (searchTimer) {
        clearTimeout(searchTimer);
        searchTimer = null;
      }
    });
  });

  const actions = createMemo<PaletteActionItem[]>(() => {
    const t = props.t();
    const list: PaletteActionItem[] = [
      {
        id: "new_chat",
        label: t.newChat,
        shortcut: "Alt+N",
        keywords: ["new", "chat", "thread", "create", "新建", "对话"],
      },
      {
        id: "open_side_chat",
        label: t.paletteOpenSideChat,
        keywords: ["side", "chat", "split", "fork", "侧边", "分支"],
      },
      {
        id: "toggle_plan",
        label: t.paletteTogglePlan,
        badge: props.interactionMode?.() === "plan" ? t.planModeLabel : undefined,
        keywords: ["plan", "readonly", "mode", "规划", "计划"],
      },
      {
        id: "toggle_sidebar",
        label: t.toggleSidebar,
        shortcut: `${MOD_KEY}B`,
        keywords: ["sidebar", "threads", "panel", "边栏", "侧栏", "展开", "收起"],
      },
      {
        id: "compact_context",
        label: t.compactAction,
        badge: `${props.contextUsagePct()}%`,
        disabled: !props.canCompact(),
        keywords: ["compact", "context", "summarize", "压缩", "上下文"],
      },
      {
        id: "open_settings",
        label: t.settingsTooltip,
        subtitle: "AI Models & MCP",
        shortcut: `${MOD_KEY},`,
        keywords: ["settings", "models", "provider", "mcp", "设置", "模型"],
      },
    ];
    if (props.canCycleThinking()) {
      list.push({
        id: "cycle_thinking",
        label: `${t.thinking}: ${props.thinkingLabel()}`,
        keywords: ["thinking", "reasoning", "effort", "思考", "推理"],
      });
    }
    const mode = props.runtimeMode();
    list.push({
      id: "toggle_auto_approve",
      label: t.slashAutoDesc,
      badge:
        mode === "read-only"
          ? t.runtimeModeReadOnly
          : mode === "auto"
            ? t.runtimeModeAuto
            : t.runtimeModeApproval,
      keywords: ["auto", "approve", "permission", "read-only", "自动", "授权", "只读"],
    });
    return list;
  });

  const sections = createMemo(() =>
    buildPaletteSections({
      query: query(),
      currentThreadId: props.currentThreadId(),
      threads: props.threads(),
      runningThreadIds: props.runningThreadIds(),
      searchMatches: matches(),
      actions: actions(),
      includeSubagents: includeSubagents(),
      includeArchived: includeArchived(),
      labels: {
        recent: props.t().paletteSectionRecent,
        actions: props.t().paletteSectionActions,
        threads: props.t().paletteSectionThreads,
        messages: props.t().paletteSectionMessages,
      },
    }),
  );

  const flatItems = createMemo<PaletteItem[]>(() =>
    sections().flatMap((s) => s.items),
  );

  createEffect(() => {
    const len = flatItems().length;
    if (len === 0) setSelectedIdx(0);
    else if (selectedIdx() >= len) setSelectedIdx(len - 1);
  });

  const activateItem = (item: PaletteItem) => {
    if (item.kind === "action") {
      if (item.action.disabled) return;
      props.onClose();
      props.onRunAction(item.action.id);
      return;
    }
    if (item.kind === "thread") {
      props.onClose();
      props.onSelectThread(item.threadId);
      return;
    }
    props.onClose();
    props.onSelectThread(item.match.threadId, undefined, {
      targetEntryUuid: item.match.eventId,
      highlightQuery: query().trim(),
    });
  };

  const renderActionIcon = (id: PaletteActionId) => {
    switch (id) {
      case "new_chat":
        return <PlusIcon size={13} />;
      case "open_side_chat":
        return <Columns2Icon size={13} />;
      case "toggle_plan":
        return <ListIcon size={13} />;
      case "toggle_sidebar":
        return <PanelLeftCloseIcon size={13} />;
      case "compact_context":
        return <CompressIcon size={13} />;
      case "open_settings":
        return <SlidersIcon size={13} />;
      case "cycle_thinking":
        return <BrainIcon size={13} />;
      case "toggle_auto_approve":
        return <ShieldIcon size={13} />;
    }
  };

  const roleTagCls =
    "inline-flex shrink-0 items-center gap-[5px] rounded-[5px] bg-ui-ink/[0.07] px-[5px] py-px text-[0.625rem] font-semibold text-ui-muted";
  const kbdCls =
    "inline-flex items-center justify-center rounded-[5px] border border-ag-rim-strong bg-ag-card/88 px-[5px] py-0.5 font-mono text-[0.625rem] leading-[1.1] text-ui-muted";

  return (
    <Dialog.Root
      open={props.open()}
      onOpenChange={(open) => {
        if (!open) props.onClose();
      }}
    >
      <Dialog.Portal>
        <Dialog.Overlay class="ns-anim-scrim fixed inset-0 z-80 bg-[rgba(10,12,18,0.42)] backdrop-blur-xs" />
        <div
          class="fixed inset-0 z-81 flex items-start justify-center px-4 pt-16 pb-6"
          data-testid="agent-command-palette-backdrop"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) props.onClose();
          }}
        >
          <Dialog.Content
            class="ns-anim-dialog flex max-h-[min(480px,80dvh)] w-full max-w-[560px] flex-col overflow-hidden rounded-[14px] border border-ag-rim-strong bg-ag-floating shadow-[var(--ag-shadow-lg)] outline-none"
            data-testid="agent-command-palette"
            onOpenAutoFocus={(e) => {
              e.preventDefault();
              requestAnimationFrame(() => inputEl?.focus());
            }}
            onMouseMove={() => setPointerMoved(true)}
          >
            <Dialog.Title class="sr-only">
              {props.t().commandPalettePlaceholder}
            </Dialog.Title>

            <div class="flex items-center gap-2 border-b border-ag-rim px-3 py-2.5 text-ui-muted">
              <SearchIcon size={14} />
              <input
                ref={inputEl}
                type="text"
                class="min-w-0 flex-1 border-none bg-transparent font-[inherit] text-[0.8438rem] text-ui-ink outline-none"
                role="combobox"
                aria-expanded="true"
                aria-activedescendant={flatItems()[selectedIdx()]?.itemId}
                data-testid="command-palette-input"
                placeholder={props.t().commandPalettePlaceholder}
                value={query()}
                onInput={(e) => {
                  setQuery(e.currentTarget.value);
                  setSelectedIdx(0);
                }}
                onKeyDown={(e) => {
                  if (e.isComposing || e.keyCode === 229) return;
                  const list = flatItems();
                  if (e.key === "Escape") {
                    e.preventDefault();
                    e.stopPropagation();
                    props.onClose();
                  } else if (
                    e.key === "ArrowDown" ||
                    (e.ctrlKey && e.key.toLowerCase() === "n")
                  ) {
                    e.preventDefault();
                    if (list.length > 0) {
                      setPointerMoved(false);
                      setSelectedIdx((i) => (i + 1) % list.length);
                    }
                  } else if (
                    e.key === "ArrowUp" ||
                    (e.ctrlKey && e.key.toLowerCase() === "p")
                  ) {
                    e.preventDefault();
                    if (list.length > 0) {
                      setPointerMoved(false);
                      setSelectedIdx((i) => (i - 1 + list.length) % list.length);
                    }
                  } else if (e.key === "Enter") {
                    e.preventDefault();
                    const chosen = list[selectedIdx()];
                    if (chosen) activateItem(chosen);
                  }
                }}
              />
              <Show when={query().length > 0}>
                <button
                  type="button"
                  class="inline-flex h-[22px] w-[22px] cursor-pointer items-center justify-center rounded-md border-none bg-transparent text-ui-muted opacity-72 transition hover:bg-ui-ink/[0.08] hover:text-ui-ink hover:opacity-100"
                  aria-label={props.t().clearSearch}
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => {
                    setQuery("");
                    setSelectedIdx(0);
                  }}
                >
                  <XIcon size={12} />
                </button>
              </Show>
            </div>

            <div class="flex items-center gap-1.5 border-b border-ag-rim/70 px-3 py-1.5">
              <button
                type="button"
                class={`h-[22px] cursor-pointer rounded-full border px-2 font-[inherit] text-[0.6875rem] transition ${
                  includeSubagents()
                    ? "border-ui-primary/38 bg-ui-primary/14 font-semibold text-ui-primary"
                    : "border-ag-rim bg-transparent font-medium text-ui-muted hover:bg-ui-ink/5 hover:text-ui-ink"
                }`}
                data-testid="cp-filter-subagents"
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => setIncludeSubagents((v) => !v)}
              >
                {props.t().threadFilterSubagents}
              </button>
              <button
                type="button"
                class={`h-[22px] cursor-pointer rounded-full border px-2 font-[inherit] text-[0.6875rem] transition ${
                  includeArchived()
                    ? "border-ui-primary/38 bg-ui-primary/14 font-semibold text-ui-primary"
                    : "border-ag-rim bg-transparent font-medium text-ui-muted hover:bg-ui-ink/5 hover:text-ui-ink"
                }`}
                data-testid="cp-filter-archived"
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => setIncludeArchived((v) => !v)}
              >
                {props.t().threadFilterArchived}
              </button>
            </div>

            <div class="min-h-0 flex-1 overflow-y-auto p-1.5" role="listbox">
              <Show
                when={sections().length > 0}
                fallback={
                  <div class="px-3 py-[18px] text-center text-[0.75rem] text-ui-muted">
                    {props.t().noMatchingThreads}
                  </div>
                }
              >
                <For each={sections()}>
                  {(sec) => (
                    <div class="mb-1.5 flex flex-col gap-px">
                      <div class="px-2 py-1 text-[0.625rem] font-bold tracking-[0.04em] text-ui-muted uppercase">
                        {sec.label}
                      </div>
                      <For each={sec.items}>
                        {(item) => {
                          const globalIndex = () =>
                            flatItems().findIndex(
                              (x) => x.itemId === item.itemId,
                            );
                          const isSelected = () => globalIndex() === selectedIdx();
                          const isDisabled = () =>
                            item.kind === "action" && item.action.disabled;
                          return (
                            <button
                              type="button"
                              id={item.itemId}
                              role="option"
                              aria-selected={isSelected()}
                              class={`flex w-full cursor-pointer items-center gap-[9px] rounded-lg border-none px-[9px] py-[7px] text-left font-[inherit] text-ui-ink ${
                                isSelected() ? "bg-ui-primary/14" : "bg-transparent"
                              }${isDisabled() ? " cursor-not-allowed opacity-45" : ""}`}
                              data-testid={`cp-item-${item.itemId}`}
                              ref={(el) => {
                                createEffect(() => {
                                  if (isSelected() && !pointerMoved()) {
                                    el.scrollIntoView({ block: "nearest" });
                                  }
                                });
                              }}
                              onMouseMove={() => {
                                if (pointerMoved()) {
                                  const idx = globalIndex();
                                  if (idx >= 0) setSelectedIdx(idx);
                                }
                              }}
                              onClick={() => activateItem(item)}
                            >
                              {item.kind === "action" ? (
                                <>
                                  <span class="inline-flex w-[18px] shrink-0 items-center justify-center text-ui-muted">
                                    {renderActionIcon(item.action.id)}
                                  </span>
                                  <span class="flex min-w-0 flex-1 flex-col gap-0.5">
                                    <span class="flex min-w-0 items-center gap-1.5 text-[0.7813rem] font-medium">
                                      <span class="truncate">
                                        {item.action.label}
                                      </span>
                                    </span>
                                    <Show when={item.action.subtitle}>
                                      <span class="truncate text-[0.6875rem] text-ui-muted">
                                        {item.action.subtitle}
                                      </span>
                                    </Show>
                                  </span>
                                  <Show when={item.action.badge}>
                                    <span class={roleTagCls}>
                                      {item.action.badge}
                                    </span>
                                  </Show>
                                  <Show when={item.action.shortcut}>
                                    <kbd class={kbdCls}>
                                      {item.action.shortcut}
                                    </kbd>
                                  </Show>
                                </>
                              ) : item.kind === "thread" ? (
                                <>
                                  <span class="inline-flex w-[18px] shrink-0 items-center justify-center text-ui-muted">
                                    <Show
                                      when={item.isRunning}
                                      fallback={<MessageSquareIcon size={13} />}
                                    >
                                      <span class="ag-pulse h-1.5 w-1.5 shrink-0 rounded-full bg-ui-primary" />
                                    </Show>
                                  </span>
                                  <span class="flex min-w-0 flex-1 flex-col gap-0.5">
                                    <span class="flex min-w-0 items-center gap-1.5 text-[0.7813rem] font-medium">
                                      <Show when={item.thread.pinned}>
                                        <PinIcon size={11} />
                                      </Show>
                                      <span class="truncate">
                                        {renderHighlightedText(
                                          item.thread.title ||
                                            props.t().untitledSession,
                                          query(),
                                        )}
                                      </span>
                                      <Show
                                        when={
                                          item.thread.origin.kind === "subagent"
                                        }
                                      >
                                        <span class={roleTagCls}>
                                          {item.thread.policy.runtimeMode ===
                                          "read-only"
                                            ? props.t().runtimeModeReadOnly
                                            : props.t().subagentBadge}
                                        </span>
                                      </Show>
                                      <Show
                                        when={
                                          item.thread.origin.kind === "side_chat"
                                        }
                                      >
                                        <span class="inline-flex shrink-0 items-center gap-1 rounded-[5px] border border-ui-primary/35 bg-ui-primary/10 px-[5px] py-px text-[0.625rem] font-semibold text-ui-primary">
                                          {props.t().openSideChatAction}
                                        </span>
                                      </Show>
                                      <Show when={item.isCurrent}>
                                        <span class={roleTagCls}>
                                          {props.t().currentThreadTag}
                                        </span>
                                      </Show>
                                    </span>
                                  </span>
                                  <Show when={item.thread.updatedAt > 0}>
                                    <span class="shrink-0 text-[0.6875rem] text-ui-muted">
                                      {formatRelativeTime(
                                        item.thread.updatedAt,
                                        props.isZh(),
                                        props.nowMs(),
                                      )}
                                    </span>
                                  </Show>
                                </>
                              ) : (
                                <>
                                  <span class="inline-flex w-[18px] shrink-0 items-center justify-center text-ui-muted">
                                    <MessageSquareIcon size={13} />
                                  </span>
                                  <span class="flex min-w-0 flex-1 flex-col gap-0.5">
                                    <span class="flex min-w-0 items-center gap-1.5 text-[0.7813rem] font-medium">
                                      <span class="truncate">
                                        {item.match.title ||
                                          props.t().untitledSession}
                                      </span>
                                      <span class={roleTagCls}>
                                        {item.match.messageRole === "user"
                                          ? props.t().youLabel
                                          : props.t().assistantLabel}
                                      </span>
                                    </span>
                                    <Show when={item.match.snippet}>
                                      {(snip) => (
                                        <span class="truncate text-[0.6875rem] text-ui-muted">
                                          {renderHighlightedText(
                                            snip(),
                                            query(),
                                          )}
                                        </span>
                                      )}
                                    </Show>
                                  </span>
                                  <Show when={item.match.messageTs}>
                                    {(ts) => (
                                      <span class="shrink-0 text-[0.6875rem] text-ui-muted">
                                        {formatRelativeTime(
                                          ts(),
                                          props.isZh(),
                                          props.nowMs(),
                                        )}
                                      </span>
                                    )}
                                  </Show>
                                </>
                              )}
                            </button>
                          );
                        }}
                      </For>
                    </div>
                  )}
                </For>
              </Show>
            </div>

            <div class="flex items-center gap-3.5 border-t border-ag-rim bg-ag-canvas px-3 py-[7px] text-[0.6875rem] text-ui-muted">
              <span>
                <kbd class={kbdCls}>↑↓</kbd> {props.t().paletteHintNavigate}
              </span>
              <span>
                <kbd class={kbdCls}>↵</kbd> {props.t().paletteHintOpen}
              </span>
              <span>
                <kbd class={kbdCls}>Esc</kbd> {props.t().paletteHintClose}
              </span>
              <span>
                <kbd class={kbdCls}>&gt;</kbd> {props.t().paletteHintActions}
              </span>
            </div>
          </Dialog.Content>
        </div>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

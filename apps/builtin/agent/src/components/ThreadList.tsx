import { createMemo, createSignal, Show } from "solid-js";
import {
  PanelLeftCloseIcon,
  PlusIcon,
  SearchIcon,
  UndoIcon,
  XIcon,
} from "@spacekernel/ui";
import type { AgentMessages } from "../locales";
import type { ThreadShell } from "../domain/types";
import { buildThreadTree } from "../threads/threadUiHelpers";
import { ThreadTree, type ThreadRowItem } from "./ThreadTree";

export type { ThreadRowItem };

export interface ThreadUndoNoticeState {
  id: number;
  label: string;
}

export function ThreadList(props: {
  mode: "sidebar" | "popover";
  threads: ThreadRowItem[];
  currentThreadId: string;
  sideThreadId: string | null;
  runningThreadIds: Set<string>;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  filterSubagents: boolean;
  onToggleSubagents: () => void;
  filterArchived: boolean;
  onToggleArchived: () => void;
  nowMs: number;
  isZh: boolean;
  t: () => AgentMessages;
  onNewChat: () => void;
  onSelectThread: (item: ThreadRowItem) => void;
  onPin: (summary: ThreadShell, ev: MouseEvent) => void;
  onArchive: (summary: ThreadShell, ev: MouseEvent) => void;
  onDelete: (summary: ThreadShell, ev: MouseEvent) => void;
  onRename: (threadId: string, title: string) => void;
  onCollapseSidebar?: () => void;
  undoNotice?: ThreadUndoNoticeState | null;
  onUndo?: () => void;
}) {
  const [collapsedParents, setCollapsedParents] = createSignal<Set<string>>(
    new Set(),
  );
  const [editingId, setEditingId] = createSignal<string | null>(null);
  const [draftTitle, setDraftTitle] = createSignal("");

  const isSearchMode = () => props.searchQuery.trim().length > 0;

  const tree = createMemo(() =>
    buildThreadTree(props.threads, {
      showSubagents: props.filterSubagents,
      archived: props.filterArchived,
      hasActiveQuery: isSearchMode(),
      runningThreadIds: props.runningThreadIds,
    }),
  );

  const hasAnyRows = () =>
    tree().pinned.length > 0 || tree().roots.length > 0;

  const toggleParentExpanded = (id: string, ev?: Event) => {
    ev?.stopPropagation();
    setCollapsedParents((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const setParentExpanded = (id: string, expanded: boolean) => {
    setCollapsedParents((prev) => {
      const next = new Set(prev);
      if (expanded) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const startRename = (summary: ThreadShell, ev: MouseEvent) => {
    ev.stopPropagation();
    setEditingId(summary.id);
    setDraftTitle(summary.title || props.t().untitledSession);
  };

  const commitRename = (threadId: string, originalTitle: string) => {
    const trimmed = draftTitle().trim();
    setEditingId(null);
    if (trimmed && trimmed !== originalTitle) {
      props.onRename(threadId, trimmed);
    }
  };

  const iconBtnCls =
    "inline-flex h-[22px] w-[22px] cursor-pointer items-center justify-center rounded-md border-none bg-transparent text-ui-muted opacity-72 transition hover:bg-ui-ink/[0.08] hover:text-ui-ink hover:opacity-100";

  return (
    <div class="flex min-h-0 flex-1 flex-col">
      <div class="flex items-center justify-between gap-1.5 border-b border-ag-rim bg-transparent px-2.5 py-2 text-[0.7188rem] font-bold text-ui-muted">
        <span>{props.t().sessions}</span>
        <div class="inline-flex items-center gap-1">
          <button
            type="button"
            class="inline-flex h-6 cursor-pointer items-center justify-center gap-1 rounded-md border-none bg-ui-primary-container px-2 text-[0.6875rem] leading-none font-semibold text-ui-on-primary-container transition hover:brightness-95"
            data-testid="agent-new-chat-btn"
            onClick={props.onNewChat}
          >
            <PlusIcon size={11} />
            <span class="ag-cap-center">{props.t().newChat}</span>
          </button>
          <Show when={props.mode === "sidebar" && props.onCollapseSidebar}>
            <button
              type="button"
              class={iconBtnCls}
              data-testid="agent-sidebar-collapse-btn"
              title={props.t().toggleSidebar}
              aria-label={props.t().toggleSidebar}
              onClick={() => props.onCollapseSidebar?.()}
            >
              <PanelLeftCloseIcon size={13} />
            </button>
          </Show>
        </div>
      </div>

      <div class="flex items-center gap-1.5 border-b border-ag-rim px-2 py-1.5 text-ui-muted">
        <SearchIcon size={13} />
        <input
          type="search"
          class="min-w-0 flex-1 border-none bg-transparent font-[inherit] text-[0.75rem] text-ui-ink outline-none placeholder:text-ui-muted placeholder:opacity-70 [&::-webkit-search-cancel-button]:hidden [&::-webkit-search-cancel-button]:appearance-none"
          data-testid="agent-thread-search-input"
          placeholder={props.t().searchThreadsPlaceholder}
          value={props.searchQuery}
          onInput={(e) => props.onSearchChange(e.currentTarget.value)}
        />
        <Show when={props.searchQuery.length > 0}>
          <button
            type="button"
            class={iconBtnCls}
            aria-label={props.t().clearSearch}
            title={props.t().clearSearch}
            onClick={() => props.onSearchChange("")}
          >
            <XIcon size={11} />
          </button>
        </Show>
      </div>

      <div class="flex items-center gap-[5px] border-b border-ag-rim/70 px-2 py-[5px]">
        <button
          type="button"
          class={`inline-flex h-[22px] cursor-pointer items-center justify-center rounded-full border px-2.5 font-[inherit] text-[0.6875rem] leading-none transition ${
            props.filterSubagents
              ? "border-ui-primary/38 bg-ui-primary/14 font-semibold text-ui-primary"
              : "border-ag-rim bg-transparent font-medium text-ui-muted hover:bg-ui-ink/5 hover:text-ui-ink"
          }`}
          data-testid="agent-thread-filter-subagents"
          onClick={props.onToggleSubagents}
        >
          <span class="ag-cap-center">{props.t().threadFilterSubagents}</span>
        </button>
        <button
          type="button"
          class={`inline-flex h-[22px] cursor-pointer items-center justify-center rounded-full border px-2.5 font-[inherit] text-[0.6875rem] leading-none transition ${
            props.filterArchived
              ? "border-ui-primary/38 bg-ui-primary/14 font-semibold text-ui-primary"
              : "border-ag-rim bg-transparent font-medium text-ui-muted hover:bg-ui-ink/5 hover:text-ui-ink"
          }`}
          data-testid="agent-thread-filter-archived"
          onClick={props.onToggleArchived}
        >
          <span class="ag-cap-center">{props.t().threadFilterArchived}</span>
        </button>
      </div>

      <div class="min-h-0 flex-1 overflow-y-auto py-1">
        <Show
          when={hasAnyRows()}
          fallback={
            <div class="px-3 py-[18px] text-center text-[0.75rem] text-ui-muted">
              {isSearchMode() ? props.t().noMatchingThreads : props.t().noSessions}
            </div>
          }
        >
          <Show when={tree().pinned.length > 0}>
            <div class="px-3 pt-1.5 pb-[3px] text-[0.625rem] leading-none font-bold tracking-[0.04em] text-ui-muted uppercase opacity-78">
              {props.t().pinnedSection}
            </div>
            <ThreadTree
              nodes={tree().pinned}
              ariaLabel={props.t().pinnedSection}
              currentThreadId={props.currentThreadId}
              sideThreadId={props.sideThreadId}
              runningThreadIds={props.runningThreadIds}
              editingId={editingId()}
              draftTitle={draftTitle()}
              onDraftTitleChange={setDraftTitle}
              searchQuery={props.searchQuery}
              isSearchMode={isSearchMode()}
              nowMs={props.nowMs}
              isZh={props.isZh}
              t={props.t}
              collapsedParents={collapsedParents()}
              onToggleExpanded={toggleParentExpanded}
              onSetExpanded={setParentExpanded}
              onSelectThread={props.onSelectThread}
              onStartRename={startRename}
              onCommitRename={commitRename}
              onCancelRename={() => setEditingId(null)}
              onPin={props.onPin}
              onArchive={props.onArchive}
              onDelete={props.onDelete}
            />
          </Show>
          <Show when={tree().roots.length > 0}>
            <Show when={tree().pinned.length > 0 && !isSearchMode()}>
              <div class="px-3 pt-2 pb-[3px] text-[0.625rem] leading-none font-bold tracking-[0.04em] text-ui-muted uppercase opacity-78">
                {props.t().recentSection}
              </div>
            </Show>
            <ThreadTree
              nodes={tree().roots}
              ariaLabel={props.t().recentSection}
              currentThreadId={props.currentThreadId}
              sideThreadId={props.sideThreadId}
              runningThreadIds={props.runningThreadIds}
              editingId={editingId()}
              draftTitle={draftTitle()}
              onDraftTitleChange={setDraftTitle}
              searchQuery={props.searchQuery}
              isSearchMode={isSearchMode()}
              nowMs={props.nowMs}
              isZh={props.isZh}
              t={props.t}
              collapsedParents={collapsedParents()}
              onToggleExpanded={toggleParentExpanded}
              onSetExpanded={setParentExpanded}
              onSelectThread={props.onSelectThread}
              onStartRename={startRename}
              onCommitRename={commitRename}
              onCancelRename={() => setEditingId(null)}
              onPin={props.onPin}
              onArchive={props.onArchive}
              onDelete={props.onDelete}
            />
          </Show>
        </Show>
      </div>

      <Show when={props.mode === "sidebar" && props.onUndo ? props.undoNotice : null}>
        {(notice) => (
          <div
            class="flex shrink-0 items-center justify-between gap-2 border-t border-ag-rim bg-ag-card px-2.5 py-[7px] text-[0.7188rem]"
            data-testid="sidebar-undo-notice"
          >
            <span class="truncate text-ui-ink">{notice().label}</span>
            <button
              type="button"
              class="inline-flex h-[22px] shrink-0 cursor-pointer items-center justify-center gap-1 rounded-md border border-ui-primary/35 bg-ui-primary/12 px-2 font-[inherit] text-[0.6875rem] leading-none font-semibold text-ui-primary transition hover:bg-ui-primary/18"
              data-testid="thread-undo-btn"
              onClick={() => props.onUndo?.()}
            >
              <UndoIcon size={11} />
              <span class="ag-cap-center">{props.t().undoAction}</span>
            </button>
          </div>
        )}
      </Show>
    </div>
  );
}

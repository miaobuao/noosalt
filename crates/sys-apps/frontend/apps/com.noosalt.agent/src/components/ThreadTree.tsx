import { For, Show } from "solid-js";
import {
  ArchiveIcon,
  BranchIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  Columns2Icon,
  EditIcon,
  LayersIcon,
  PinIcon,
  TrashIcon,
} from "@noosalt/ui";
import type { ThreadShell } from "../domain/types";
import type { AgentMessages } from "../locales";
import {
  formatRelativeTime,
  type ThreadTreeNode,
} from "../threads/threadUiHelpers";
import { renderHighlightedText } from "./MarkdownView";

export interface ThreadRowItem extends ThreadShell {
  searchSnippet?: string;
  searchSource?: "title" | "message";
  searchMessageRole?: "user" | "assistant";
  searchEventId?: string;
  searchMessageTs?: number;
}

export interface ThreadTreeProps {
  nodes: ThreadTreeNode<ThreadRowItem>[];
  currentThreadId: string;
  sideThreadId: string | null;
  runningThreadIds: Set<string>;
  editingId: string | null;
  draftTitle: string;
  onDraftTitleChange: (next: string) => void;
  searchQuery: string;
  isSearchMode: boolean;
  nowMs: number;
  isZh: boolean;
  t: () => AgentMessages;
  collapsedParents: Set<string>;
  onToggleExpanded: (id: string, ev?: Event) => void;
  onSetExpanded: (id: string, expanded: boolean) => void;
  onSelectThread: (item: ThreadRowItem) => void;
  onStartRename: (summary: ThreadShell, ev: MouseEvent) => void;
  onCommitRename: (threadId: string, originalTitle: string) => void;
  onCancelRename: () => void;
  onPin: (summary: ThreadShell, ev: MouseEvent) => void;
  onArchive: (summary: ThreadShell, ev: MouseEvent) => void;
  onDelete: (summary: ThreadShell, ev: MouseEvent) => void;
  ariaLabel?: string;
}

function countDescendants<T extends ThreadShell>(node: ThreadTreeNode<T>): number {
  let total = node.children.length;
  for (const child of node.children) {
    total += countDescendants(child);
  }
  return total;
}

/**
 * Pure SolidJS + pure CSS curved `├─` / `╰─` WAI-ARIA session tree
 * with crisp typography hierarchy and vertically centered badges.
 */
export function ThreadTree(props: ThreadTreeProps) {
  const hasSelectedDescendant = (node: ThreadTreeNode<ThreadRowItem>): boolean =>
    node.children.some(
      (c) =>
        c.session.id === props.currentThreadId ||
        c.session.id === props.sideThreadId ||
        hasSelectedDescendant(c),
    );

  const isNodeExpanded = (node: ThreadTreeNode<ThreadRowItem>): boolean => {
    if (node.children.length === 0) return false;
    if (node.hasRunningDescendant) return true;
    if (hasSelectedDescendant(node)) return true;
    return !props.collapsedParents.has(node.session.id);
  };

  const renderStatusDot = (session: ThreadRowItem, isChild: boolean) => {
    const isRunning =
      props.runningThreadIds.has(session.id) || session.status === "running";
    if (isRunning) {
      return (
        <span
          class="ag-pulse h-1.5 w-1.5 shrink-0 rounded-full bg-ns-primary"
          title={props.t().threadRunning}
        />
      );
    }
    if (session.status === "waiting" || session.hasPendingRequest) {
      return (
        <span
          class="h-1.5 w-1.5 shrink-0 rounded-full bg-amber-500 shadow-[0_0_0_2px_rgba(245,158,11,0.24)]"
          title={props.t().waitingBadge}
        />
      );
    }
    if (session.status === "failed") {
      return <span class="h-1.5 w-1.5 shrink-0 rounded-full bg-ns-error" />;
    }
    if (!isChild && (session.settled || session.status === "completed")) {
      return (
        <span class="h-1.5 w-1.5 shrink-0 rounded-full bg-ns-success/85" />
      );
    }
    return null;
  };

  const renderChildGlyph = (session: ThreadRowItem) => {
    switch (session.origin.kind) {
      case "fork":
        return <BranchIcon size={12} class="shrink-0 text-ns-muted/85" />;
      case "side_chat":
        return <Columns2Icon size={12} class="shrink-0 text-ns-primary/85" />;
      case "subagent":
        return <LayersIcon size={12} class="shrink-0 text-ns-muted/85" />;
      default:
        return null;
    }
  };

  const iconBtnCls =
    "thread-row-action-btn inline-flex h-[22px] w-[22px] cursor-pointer items-center justify-center rounded-md border-none bg-transparent text-ns-muted opacity-72 transition hover:bg-ns-ink/[0.08] hover:text-ns-ink hover:opacity-100";

  const handleTreeKeyDown = (
    ev: KeyboardEvent & { currentTarget: HTMLDivElement },
    node: ThreadTreeNode<ThreadRowItem>,
  ) => {
    if (props.editingId !== null) return;
    if (
      ev.target !== ev.currentTarget &&
      ev.target instanceof HTMLElement &&
      ev.target.closest("button, input, textarea")
    ) {
      return;
    }

    const rowEl = ev.currentTarget;
    const treeRoot = rowEl.closest('[role="tree"]');
    const hasChildren = node.children.length > 0;
    const expanded = isNodeExpanded(node);

    const getVisibleItems = () =>
      treeRoot
        ? (Array.from(
            treeRoot.querySelectorAll('[role="treeitem"]'),
          ) as HTMLElement[])
        : [];

    switch (ev.key) {
      case "ArrowDown": {
        ev.preventDefault();
        const items = getVisibleItems();
        const idx = items.indexOf(rowEl);
        if (idx >= 0 && idx + 1 < items.length) {
          items[idx + 1]?.focus();
        }
        break;
      }
      case "ArrowUp": {
        ev.preventDefault();
        const items = getVisibleItems();
        const idx = items.indexOf(rowEl);
        if (idx > 0) {
          items[idx - 1]?.focus();
        }
        break;
      }
      case "Home": {
        ev.preventDefault();
        getVisibleItems()[0]?.focus();
        break;
      }
      case "End": {
        ev.preventDefault();
        const items = getVisibleItems();
        items[items.length - 1]?.focus();
        break;
      }
      case "ArrowLeft": {
        ev.preventDefault();
        if (hasChildren && expanded) {
          props.onSetExpanded(node.session.id, false);
        } else {
          const parentGroup = rowEl.closest('[role="group"]');
          const parentBranch = parentGroup?.parentElement;
          const parentItem = parentBranch?.querySelector(
            ':scope > div > [role="treeitem"]',
          ) as HTMLElement | null;
          parentItem?.focus();
        }
        break;
      }
      case "ArrowRight": {
        ev.preventDefault();
        if (hasChildren && !expanded) {
          props.onSetExpanded(node.session.id, true);
        } else if (hasChildren && expanded) {
          const branchLi = rowEl.parentElement?.parentElement;
          const firstChildItem = branchLi?.querySelector(
            ':scope > [role="group"] [role="treeitem"]',
          ) as HTMLElement | null;
          firstChildItem?.focus();
        }
        break;
      }
      case "Enter":
      case " ": {
        ev.preventDefault();
        props.onSelectThread(node.session);
        break;
      }
      default:
        break;
    }
  };

  const renderRowBody = (
    node: ThreadTreeNode<ThreadRowItem>,
    totalDescendants: number,
    isExpandedBranch: () => boolean,
  ) => {
    const session = node.session;
    const isChild = node.depth > 0;
    const isActive = () => session.id === props.currentThreadId;
    const isEditing = () => props.editingId === session.id;
    const hasChildren = node.children.length > 0;
    const relTime = () =>
      formatRelativeTime(
        session.searchMessageTs ?? session.updatedAt,
        props.isZh,
        props.nowMs,
      );

    return (
      <div class="flex min-w-0 flex-1 flex-col gap-0.5">
        <div class="flex min-w-0 items-center gap-1.5">
          {renderStatusDot(session, isChild)}
          <Show when={isChild}>{renderChildGlyph(session)}</Show>
          <Show
            when={isEditing()}
            fallback={
              <span
                class={`min-w-0 flex-1 truncate leading-none ${
                  isChild
                    ? `text-[12px] ${
                        isActive()
                          ? "font-semibold text-ns-ink"
                          : "font-normal text-ns-ink/82 group-hover/row:text-ns-ink"
                      }`
                    : `text-[12.5px] text-ns-ink ${
                        isActive() ? "font-semibold" : "font-medium"
                      }`
                }`}
                onDblClick={(ev) => props.onStartRename(session, ev)}
              >
                {props.isSearchMode && !session.searchSnippet
                  ? renderHighlightedText(
                      session.title || props.t().untitledSession,
                      props.searchQuery,
                    )
                  : session.title || props.t().untitledSession}
              </span>
            }
          >
            <input
              type="text"
              class="thread-rename-input h-[22px] min-w-0 flex-1 rounded-[5px] border border-ns-primary bg-ag-card px-1.5 font-[inherit] text-[12px] text-ns-ink outline-none"
              value={props.draftTitle}
              ref={(el) =>
                queueMicrotask(() => {
                  el.focus();
                  el.select();
                })
              }
              onClick={(ev) => ev.stopPropagation()}
              onInput={(ev) => props.onDraftTitleChange(ev.currentTarget.value)}
              onBlur={() => props.onCommitRename(session.id, session.title)}
              onKeyDown={(ev) => {
                ev.stopPropagation();
                if (ev.key === "Enter") {
                  ev.preventDefault();
                  props.onCommitRename(session.id, session.title);
                } else if (ev.key === "Escape") {
                  ev.preventDefault();
                  props.onCancelRename();
                }
              }}
            />
          </Show>

          <Show when={hasChildren && !isExpandedBranch()}>
            <span
              class="inline-flex h-[17px] min-w-[17px] shrink-0 items-center justify-center rounded-full bg-ns-ink/[0.08] px-1 font-mono text-[10px] leading-none font-semibold text-ns-muted"
              title={`${totalDescendants}`}
            >
              <span class="ag-cap-center">{totalDescendants}</span>
            </span>
          </Show>

          <Show when={session.origin.kind === "subagent"}>
            <span class="inline-flex h-[18px] shrink-0 items-center justify-center rounded-[4px] bg-ns-ink/[0.07] px-1.5 text-[10px] leading-none font-medium text-ns-muted">
              <span class="ag-cap-center">
                {session.policy.runtimeMode === "read-only"
                  ? props.t().runtimeModeReadOnly
                  : props.t().subagentBadge}
              </span>
            </span>
          </Show>

          <Show when={session.origin.kind === "side_chat"}>
            <span
              class="inline-flex h-[18px] shrink-0 items-center justify-center rounded-[4px] bg-ns-primary/12 px-1.5 text-[10px] leading-none font-medium text-ns-primary"
              data-testid={`agent-thread-badge-side-chat-${session.id}`}
            >
              <span class="ag-cap-center">{props.t().openSideChatAction}</span>
            </span>
          </Show>

          <div class="relative ml-auto inline-flex shrink-0 items-center">
            <Show when={relTime()}>
              <span
                class="text-[10.5px] leading-none whitespace-nowrap text-ns-muted/75 tabular-nums group-focus-within/row:hidden group-hover/row:hidden"
                title={new Date(
                  session.searchMessageTs ?? session.updatedAt,
                ).toLocaleString()}
              >
                {relTime()}
              </span>
            </Show>
            <div class="hidden shrink-0 items-center gap-0.5 group-focus-within/row:inline-flex group-hover/row:inline-flex">
              <button
                type="button"
                class={`${iconBtnCls}${session.pinned ? " !text-ns-primary !opacity-100" : ""}`}
                data-testid={`agent-thread-pin-${session.id}`}
                title={
                  session.pinned ? props.t().unpinThread : props.t().pinThread
                }
                aria-label={
                  session.pinned ? props.t().unpinThread : props.t().pinThread
                }
                onClick={(ev) => {
                  ev.stopPropagation();
                  props.onPin(session, ev);
                }}
              >
                <PinIcon size={12} />
              </button>
              <button
                type="button"
                class={iconBtnCls}
                title={props.t().renameThread}
                aria-label={props.t().renameThread}
                onClick={(ev) => {
                  ev.stopPropagation();
                  props.onStartRename(session, ev);
                }}
              >
                <EditIcon size={11} />
              </button>
              <button
                type="button"
                class={iconBtnCls}
                data-testid={`agent-thread-archive-${session.id}`}
                title={
                  session.archived
                    ? props.t().unarchiveThread
                    : props.t().archiveThread
                }
                aria-label={
                  session.archived
                    ? props.t().unarchiveThread
                    : props.t().archiveThread
                }
                onClick={(ev) => {
                  ev.stopPropagation();
                  props.onArchive(session, ev);
                }}
              >
                <ArchiveIcon size={12} />
              </button>
              <button
                type="button"
                class="thread-row-action-btn inline-flex h-[22px] w-[22px] shrink-0 cursor-pointer items-center justify-center rounded-md border-none bg-transparent p-0 text-ns-muted hover:bg-ns-error-container hover:text-ns-on-error-container"
                title={props.t().deleteSession}
                aria-label={props.t().deleteSession}
                onClick={(ev) => {
                  ev.stopPropagation();
                  props.onDelete(session, ev);
                }}
              >
                <TrashIcon size={12} />
              </button>
            </div>
          </div>
        </div>

        <Show when={session.searchSnippet}>
          {(snippet) => (
            <div
              class="truncate text-[11px] leading-snug text-ns-muted"
              data-testid="agent-thread-search-snippet"
            >
              <Show
                when={session.searchSource && session.searchSource !== "title"}
              >
                <span class="font-semibold text-ns-ink opacity-72">
                  {props.t().bodyMatchTag} ·{" "}
                </span>
              </Show>
              {renderHighlightedText(snippet(), props.searchQuery)}
            </div>
          )}
        </Show>
      </div>
    );
  };

  const renderTreeNode = (
    node: ThreadTreeNode<ThreadRowItem>,
    index: () => number,
    isLast: () => boolean,
  ) => {
    const session = node.session;
    const isChild = node.depth > 0;
    const hasChildren = node.children.length > 0;
    const isExpanded = () => isNodeExpanded(node);
    const isActive = () => session.id === props.currentThreadId;
    const isSideOpen = () => session.id === props.sideThreadId;
    const isEditing = () => props.editingId === session.id;
    const totalDesc = hasChildren ? countDescendants(node) : 0;

    const rowBgCls = () =>
      isActive()
        ? "bg-ns-primary/12 text-ns-ink"
        : isSideOpen()
          ? "bg-ns-ink/[0.07] text-ns-ink"
          : "hover:bg-ns-ink/[0.05]";

    return (
      <li
        role="none"
        class={`relative m-0 list-none p-0 ${isChild ? "pl-[24px]" : ""} ${
          hasChildren ? "group/branch" : ""
        }`}
      >
        <Show when={isChild}>
          <span
            aria-hidden="true"
            class="pointer-events-none absolute top-0 left-[13.5px] h-[15px] w-[9.5px] rounded-bl-[6px] border-b border-l border-[var(--ag-tree-line)] transition-colors group-hover/branch:border-[var(--ag-tree-line-hover)]"
          />
          <Show when={!isLast()}>
            <span
              aria-hidden="true"
              class="pointer-events-none absolute top-[9px] bottom-0 left-[13.5px] w-px bg-[var(--ag-tree-line)] transition-colors group-hover/branch:bg-[var(--ag-tree-line-hover)]"
            />
          </Show>
        </Show>

        <div class="py-[1px]">
          <div
            role="treeitem"
            aria-level={node.depth + 1}
            aria-expanded={hasChildren ? isExpanded() : undefined}
            aria-selected={isActive()}
            tabIndex={
              isActive() || (node.depth === 0 && index() === 0) ? 0 : -1
            }
            data-testid={`agent-thread-row-${session.id}`}
            class={`group/row flex min-w-0 cursor-pointer items-center gap-1 rounded-lg outline-none transition focus-visible:ring-1 focus-visible:ring-ns-primary/60 ${
              isChild ? "min-h-[27px]" : "min-h-[30px]"
            } ${hasChildren ? "pr-2 pl-1.5" : "px-2"} ${rowBgCls()}`}
            onClick={() => {
              if (!isEditing()) props.onSelectThread(session);
            }}
            onKeyDown={(ev) => handleTreeKeyDown(ev, node)}
          >
            <Show when={hasChildren}>
              <button
                type="button"
                tabIndex={-1}
                class="relative z-10 inline-flex h-4 w-4 shrink-0 cursor-pointer items-center justify-center rounded-[4px] border-none bg-transparent p-0 text-ns-muted transition hover:bg-ns-ink/10 hover:text-ns-ink"
                aria-label="Toggle child threads"
                aria-expanded={isExpanded()}
                onClick={(ev) => {
                  ev.stopPropagation();
                  props.onToggleExpanded(session.id, ev);
                }}
              >
                {isExpanded() ? (
                  <ChevronDownIcon size={11} />
                ) : (
                  <ChevronRightIcon size={11} />
                )}
              </button>
            </Show>
            {renderRowBody(node, totalDesc, isExpanded)}
          </div>
        </div>

        <Show when={hasChildren && isExpanded()}>
          <ul role="group" class="m-0 flex list-none flex-col p-0">
            <For each={node.children}>
              {(child, idx) =>
                renderTreeNode(child, idx, () => idx() === node.children.length - 1)
              }
            </For>
          </ul>
        </Show>
      </li>
    );
  };

  return (
    <ul
      role="tree"
      aria-label={props.ariaLabel ?? props.t().sessions}
      class="m-0 flex list-none flex-col p-0 px-1.5 outline-none"
    >
      <For each={props.nodes}>
        {(node, idx) =>
          renderTreeNode(node, idx, () => idx() === props.nodes.length - 1)
        }
      </For>
    </ul>
  );
}

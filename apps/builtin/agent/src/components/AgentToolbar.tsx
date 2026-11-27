import { createSignal, Show } from "solid-js";
import {
  ChevronDownIcon,
  Columns2Icon,
  CornerUpLeftIcon,
  EllipsisIcon,
  HardDriveIcon,
  LockIcon,
  NsDropdownMenu,
  NsDropdownMenuContent,
  NsDropdownMenuItem,
  NsDropdownMenuSeparator,
  NsDropdownMenuTrigger,
  NsPopover,
  NsPopoverTrigger,
  NsTooltip,
  PanelLeftOpenIcon,
  PlusIcon,
  Popover,
  SearchIcon,
  ShieldIcon,
  SlidersIcon,
} from "@spacekernel/ui";
import type { AgentStateContext } from "../state/useAgentState";
import { ThreadList } from "./ThreadList";

export function AgentToolbar(props: { state: AgentStateContext }) {
  const [editingTitle, setEditingTitle] = createSignal(false);
  const [draftTitle, setDraftTitle] = createSignal("");

  const s = () => props.state;
  const thread = () => s().currentThread();
  const t = () => s().t();
  const isSubagent = () => thread().origin.kind === "subagent";

  const runtimeLabel = () => {
    const m = s().currentRuntimeMode();
    if (m === "read-only") return t().runtimeModeReadOnly;
    if (m === "auto") return t().runtimeModeAuto;
    return t().runtimeModeApproval;
  };

  const iconBtnCls =
    "inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-ui-control border border-transparent bg-transparent text-ui-muted transition hover:bg-ui-surface-low hover:text-ui-ink";

  return (
    <>
      <header
        class={`relative z-30 flex h-[var(--ui-bar-height)] shrink-0 items-center justify-between gap-2 border-b border-ag-rim/55 bg-ag-chat/92 px-4 backdrop-blur-md${
          isSubagent()
            ? ""
            : " after:pointer-events-none after:absolute after:inset-x-0 after:top-full after:h-3.5 after:bg-gradient-to-b after:from-ag-chat after:to-transparent"
        }`}
      >
        <div class="flex min-w-0 flex-1 items-center gap-1.5">
          <Show when={s().layoutTier() !== "drawer" && !s().effectiveSidebarOpen()}>
            <NsTooltip label={t().toggleSidebar}>
              <button
                type="button"
                class={iconBtnCls}
                data-testid="agent-sidebar-expand-btn"
                title={t().toggleSidebar}
                aria-label={t().toggleSidebar}
                onClick={s().toggleSidebar}
              >
                <PanelLeftOpenIcon size={14} />
              </button>
            </NsTooltip>
          </Show>

          <Show
            when={s().layoutTier() === "drawer"}
            fallback={
              <div class="flex min-w-0 flex-[0_1_auto] items-center">
                <Show
                  when={editingTitle()}
                  fallback={
                    <span
                      class="inline-block min-w-0 truncate py-[3px] text-[0.75rem] leading-[1.2] font-medium text-ui-muted"
                      data-testid="agent-toolbar-title"
                      title={thread().title || t().untitledSession}
                      onDblClick={() => {
                        setDraftTitle(thread().title || t().untitledSession);
                        setEditingTitle(true);
                      }}
                    >
                      {thread().title || t().untitledSession}
                    </span>
                  }
                >
                  <input
                    type="text"
                    class="thread-rename-input h-[22px] max-w-[240px] min-w-0 flex-1 rounded-[5px] border border-ui-primary bg-ag-card px-1.5 font-[inherit] text-[0.75rem] text-ui-ink outline-none"
                    value={draftTitle()}
                    ref={(el) =>
                      queueMicrotask(() => {
                        el.focus();
                        el.select();
                      })
                    }
                    onInput={(ev) => setDraftTitle(ev.currentTarget.value)}
                    onBlur={() => {
                      const clean = draftTitle().trim();
                      setEditingTitle(false);
                      if (clean && clean !== (thread().title || t().untitledSession)) {
                        void s().renameThread(thread().id, clean);
                      }
                    }}
                    onKeyDown={(ev) => {
                      ev.stopPropagation();
                      if (ev.key === "Enter") {
                        ev.preventDefault();
                        ev.currentTarget.blur();
                      } else if (ev.key === "Escape") {
                        ev.preventDefault();
                        setEditingTitle(false);
                      }
                    }}
                  />
                </Show>
              </div>
            }
          >
            <div class="relative min-w-0 max-w-full flex-[0_1_auto]">
              <NsPopover
                open={s().sessionsMenuOpen()}
                onOpenChange={(open) => {
                  s().setSessionsMenuOpen(open);
                  if (open) {
                    void s().refreshThreads();
                  }
                }}
                placement="bottom-start"
                gutter={6}
              >
                <NsPopoverTrigger
                  type="button"
                  class="inline-flex h-8 max-w-full min-w-0 cursor-pointer items-center gap-1.5 rounded-ui-control border border-transparent bg-transparent px-2 font-[inherit] text-[0.8125rem] font-medium text-ui-muted transition hover:bg-ui-ink/5 hover:text-ui-ink"
                  data-testid="agent-sessions-btn"
                >
                  <span class="inline-block min-w-0 truncate py-[3px] leading-[1.2]">
                    {thread().title || t().untitledSession}
                  </span>
                  <span class="inline-flex shrink-0 items-center text-ui-muted">
                    <ChevronDownIcon size={12} />
                  </span>
                </NsPopoverTrigger>

                <Popover.Portal>
                  <Popover.Content
                    class="ag-fade-up z-40 flex max-h-[min(396px,72dvh)] w-[min(316px,calc(100vw-24px))] flex-col overflow-hidden rounded-[13px] border border-[var(--ag-composer-glass-border)] bg-[var(--ag-popover-glass-bg)] shadow-[var(--ag-composer-glass-highlight),var(--ag-shadow-lg)] backdrop-blur-[14px] backdrop-saturate-130 outline-none"
                    data-testid="agent-sessions-popover"
                  >
                    <ThreadList
                      mode="popover"
                      threads={s().visibleThreads()}
                      currentThreadId={thread().id}
                      sideThreadId={s().sideThreadId()}
                      runningThreadIds={s().runningThreadIds()}
                      searchQuery={s().threadSearchQuery()}
                      onSearchChange={s().setThreadSearchQuery}
                      filterSubagents={s().threadFilterSubagents()}
                      onToggleSubagents={() =>
                        s().setThreadFilterSubagents((v) => !v)
                      }
                      filterArchived={s().threadFilterArchived()}
                      onToggleArchived={() => s().setThreadFilterArchived((v) => !v)}
                      nowMs={s().nowTickMs()}
                      isZh={s().isZhLocale()}
                      t={t}
                      onNewChat={s().startNewChat}
                      onSelectThread={(item) =>
                        void s().openThreadById(
                          item.id,
                          item.storage,
                          item.searchMatch?.source === "message"
                            ? {
                                targetEntryUuid: item.searchMatch.eventId,
                                highlightQuery: s().threadSearchQuery().trim(),
                              }
                            : undefined,
                        )
                      }
                      onPin={(item, ev) => void s().togglePinThread(item, ev)}
                      onArchive={(item, ev) => void s().toggleArchiveThread(item, ev)}
                      onDelete={(item, ev) => void s().removeThread(item, ev)}
                      onRename={(tid, nextTitle) =>
                        void s().renameThread(tid, nextTitle)
                      }
                    />
                  </Popover.Content>
                </Popover.Portal>
              </NsPopover>
            </div>
          </Show>

          <Show when={s().layoutTier() === "drawer" || !s().effectiveSidebarOpen()}>
            <NsTooltip label={t().newChat}>
              <button
                type="button"
                class={iconBtnCls}
                title={t().newChat}
                aria-label={t().newChat}
                data-testid="agent-new-chat-icon-btn"
                onClick={s().startNewChat}
              >
                <PlusIcon size={13} />
              </button>
            </NsTooltip>
          </Show>

          <Show when={thread().status === "waiting"}>
            <span
              class="inline-flex h-[22px] items-center justify-center rounded-full border border-amber-500/45 bg-amber-500/14 px-2 text-[0.6875rem] leading-none font-semibold tracking-[0.01em] text-amber-700 dark:text-amber-400"
              data-testid="agent-waiting-badge"
            >
              <span class="ag-cap-center">{t().waitingBadge}</span>
            </span>
          </Show>

          <Show when={s().currentRuntimeMode() !== "approval-required"}>
            <button
              type="button"
              class={`inline-flex h-[21px] cursor-pointer items-center justify-center gap-1 rounded-full border px-2 font-[inherit] text-[0.6563rem] leading-none font-semibold transition ${
                s().currentRuntimeMode() === "auto"
                  ? "border-ui-primary/35 bg-ui-primary/12 text-ui-primary hover:bg-ui-primary/18"
                  : "border-ag-rim-strong bg-ui-ink/[0.06] text-ui-muted hover:bg-ui-ink/10 hover:text-ui-ink"
              }`}
              data-testid="agent-runtime-mode-pill"
              title={`${runtimeLabel()} — ${t().runtimeModeTooltip}`}
              onClick={s().cycleActiveRuntimeMode}
            >
              <Show
                when={s().currentRuntimeMode() === "read-only"}
                fallback={<ShieldIcon size={10} />}
              >
                <LockIcon size={10} />
              </Show>
              <span class="ag-cap-center">{runtimeLabel()}</span>
            </button>
          </Show>
        </div>

        <div class="flex min-w-0 shrink-0 items-center gap-1">
          <NsTooltip label={t().searchAction}>
            <button
              type="button"
              class="inline-flex h-7 cursor-pointer items-center gap-1.5 rounded-ui-control border border-ag-rim bg-ag-card/85 px-2.5 font-[inherit] text-[0.75rem] leading-none text-ui-muted transition hover:border-ag-rim-strong hover:bg-ag-floating hover:text-ui-ink"
              data-testid="agent-cmd-palette-btn"
              title={t().searchAction}
              aria-label={t().searchAction}
              onClick={() => {
                s().closeAllPopovers();
                s().setPaletteOpen(true);
              }}
            >
              <SearchIcon size={12} />
              <kbd class="font-mono text-[0.625rem] leading-none text-ui-muted">⌘K</kbd>
            </button>
          </NsTooltip>

          <NsDropdownMenu>
            <NsDropdownMenuTrigger
              type="button"
              class={iconBtnCls}
              data-testid="agent-more-menu-btn"
              title={s().isZhLocale() ? "会话操作与权限" : "Thread actions & mode"}
              aria-label={s().isZhLocale() ? "会话操作与权限" : "Thread actions & mode"}
            >
              <EllipsisIcon size={14} />
            </NsDropdownMenuTrigger>
            <NsDropdownMenuContent class="w-[min(232px,calc(100vw-16px))] border-ag-rim-strong bg-[var(--ag-popover-glass-bg)] shadow-[var(--ag-composer-glass-highlight),var(--ag-shadow-lg)] backdrop-blur-md">
              <NsDropdownMenuItem
                class="justify-between gap-2 text-[0.75rem]"
                data-testid="agent-side-chat-btn"
                onSelect={() => void s().openSideChat()}
              >
                <span class="inline-flex items-center gap-2">
                  <Columns2Icon size={13} />
                  <span>{t().openSideChatAction}</span>
                </span>
              </NsDropdownMenuItem>
              <NsDropdownMenuSeparator />
              <NsDropdownMenuItem
                class="justify-between gap-2 text-[0.75rem]"
                data-testid="agent-storage-toggle"
                title={
                  s().storageMode() === "home"
                    ? t().storageHomeTitle
                    : t().storageLocalTitle
                }
                onSelect={() => void s().toggleStorageMode()}
              >
                <span class="inline-flex items-center gap-2">
                  {s().storageMode() === "home" ? (
                    <LockIcon size={13} class="text-ui-success" />
                  ) : (
                    <HardDriveIcon size={13} class="text-ui-muted" />
                  )}
                  <span>{s().isZhLocale() ? "会话存储" : "Storage"}</span>
                </span>
                <span
                  class={`inline-flex h-[18px] items-center justify-center rounded-full px-1.5 font-mono text-[0.6563rem] leading-none font-semibold ${
                    s().storageMode() === "home"
                      ? "bg-ui-success/14 text-ui-success"
                      : "bg-ui-ink/[0.08] text-ui-muted"
                  }`}
                >
                  <span class="ag-cap-center">
                    {s().storageMode() === "home" ? t().storageHome : t().storageLocal}
                  </span>
                </span>
              </NsDropdownMenuItem>
              <NsDropdownMenuItem
                class="justify-between gap-2 text-[0.75rem]"
                data-testid="agent-auto-approve-toggle"
                title={`${runtimeLabel()} — ${t().runtimeModeTooltip}`}
                onSelect={s().cycleActiveRuntimeMode}
              >
                <span class="inline-flex items-center gap-2">
                  <Show
                    when={s().currentRuntimeMode() === "read-only"}
                    fallback={<ShieldIcon size={13} />}
                  >
                    <LockIcon size={13} />
                  </Show>
                  <span>{s().isZhLocale() ? "执行权限" : "Permissions"}</span>
                </span>
                <span
                  class={`inline-flex h-[18px] items-center justify-center rounded-full px-1.5 font-mono text-[0.6563rem] leading-none font-semibold ${
                    s().currentRuntimeMode() === "auto"
                      ? "bg-ui-primary/14 text-ui-primary"
                      : "bg-ui-ink/[0.08] text-ui-muted"
                  }`}
                >
                  <span class="ag-cap-center">{runtimeLabel()}</span>
                </span>
              </NsDropdownMenuItem>
            </NsDropdownMenuContent>
          </NsDropdownMenu>

          <NsTooltip label={t().settingsTooltip}>
            <button
              type="button"
              class={iconBtnCls}
              data-testid="agent-settings-btn"
              title={t().settingsTooltip}
              aria-label={t().settingsTooltip}
              onClick={() => {
                s().closeAllPopovers();
                s().setSettingsOpen(true);
              }}
            >
              <SlidersIcon size={13} />
            </button>
          </NsTooltip>
        </div>
      </header>

      <Show
        when={(() => {
          const origin = thread().origin;
          return origin.kind === "subagent" ? origin.parentThreadId : null;
        })()}
      >
        {(parentId) => (
          <div
            class="z-12 flex min-h-8 shrink-0 items-center justify-between gap-2 border-b border-ag-rim/70 bg-ag-card/86 px-3.5 py-1 text-[0.7188rem]"
            data-testid="agent-thread-lineage-bar"
          >
            <div class="flex min-w-0 items-center gap-2">
              <button
                type="button"
                class="inline-flex h-6 cursor-pointer items-center gap-[5px] rounded-[7px] border border-ag-rim bg-ag-card px-2 font-[inherit] text-[0.7188rem] font-medium text-ui-ink transition hover:border-ag-rim-strong hover:bg-ag-floating"
                data-testid="agent-back-to-parent-btn"
                onClick={() => void s().openThreadById(parentId())}
              >
                <CornerUpLeftIcon size={12} />
                <span>{t().backToParent}</span>
              </button>
              <Show when={s().currentParentSummary()?.title}>
                {(ptitle) => (
                  <span
                    class="max-w-[min(220px,45vw)] truncate text-[0.7188rem] text-ui-muted"
                    title={ptitle()}
                  >
                    {ptitle()}
                  </span>
                )}
              </Show>
              <span class="inline-flex h-[18px] shrink-0 items-center justify-center gap-[5px] rounded-[5px] bg-ui-ink/[0.07] px-1.5 text-[0.625rem] leading-none font-semibold text-ui-muted">
                <span class="ag-cap-center">
                  {s().currentRuntimeMode() === "read-only"
                    ? `${t().subagentBadge} · ${t().runtimeModeReadOnly}`
                    : t().subagentBadge}
                </span>
              </span>
            </div>
            <Show when={s().runningThreadIds().has(thread().id)}>
              <span class="inline-flex h-[18px] shrink-0 items-center justify-center gap-[5px] rounded-[5px] bg-ui-ink/[0.07] px-1.5 text-[0.625rem] leading-none font-semibold text-ui-muted">
                <span class="ag-pulse h-1.5 w-1.5 shrink-0 rounded-full bg-ui-primary" />{" "}
                <span class="ag-cap-center">{t().threadRunning}</span>
              </span>
            </Show>
          </div>
        )}
      </Show>
    </>
  );
}

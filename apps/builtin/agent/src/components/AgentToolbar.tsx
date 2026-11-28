import { createSignal, For, Show } from "solid-js";
import {
  ChevronDownIcon,
  Columns2Icon,
  CornerUpLeftIcon,
  EditIcon,
  EllipsisIcon,
  FolderIcon,
  FolderInputIcon,
  FolderPlusIcon,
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
  RefreshCwIcon,
  SearchIcon,
  ShieldIcon,
  SlidersIcon,
} from "@spacekernel/ui";
import { SCRATCH_WORKSPACE_ID, type WorkspaceFolderRef } from "../domain/types";
import type { AgentStateContext } from "../state/useAgentState";
import { ThreadList } from "./ThreadList";

const MOD_KEY =
  typeof navigator !== "undefined" &&
  /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent)
    ? "⌘"
    : "Ctrl+";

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
            <div class="relative min-w-[76px] max-w-full flex-[0_1_auto]">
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
                      workspaces={s().workspaces()}
                      activeWorkspaceId={thread().workspaceId}
                      liveMounts={s().meta().mounts ?? []}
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
                      onNewChatInWorkspace={(wsId) =>
                        s().startNewChatInWorkspace(wsId)
                      }
                      onCreateWorkspace={s().openCreateWorkspaceModal}
                      onEditWorkspace={s().openEditWorkspaceModal}
                      onDeleteWorkspace={(wsId) =>
                        void s().deleteWorkspaceById(wsId)
                      }
                      onRemountWorkspace={(wsId) =>
                        void s().remountMissingWorkspaceFolders(wsId)
                      }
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

          {/* Active Workspace Pill & Inspector Popover */}
          <NsPopover
            open={s().workspacePopoverOpen()}
            onOpenChange={(open) => s().setWorkspacePopoverOpen(open)}
            placement="bottom-start"
            gutter={6}
          >
            <NsPopoverTrigger
              type="button"
              class={`inline-flex h-[24px] min-w-0 cursor-pointer items-center gap-1 rounded-full border px-2 font-[inherit] text-[0.6875rem] leading-none font-medium transition ${
                s().layoutTier() === "drawer"
                  ? "max-w-[116px] shrink"
                  : "max-w-[180px] shrink-0"
              } ${
                s().activeWorkspace().missingSpaceFolders.length > 0
                  ? "border-amber-500/40 bg-amber-500/12 text-amber-700 hover:bg-amber-500/18 dark:text-amber-300"
                  : s().activeWorkspace().isScratch
                    ? "border-ag-rim bg-ag-card/75 text-ui-muted hover:border-ag-rim-strong hover:text-ui-ink"
                    : "border-ui-primary/30 bg-ui-primary/10 text-ui-primary hover:bg-ui-primary/16"
              }`}
              data-testid="agent-workspace-pill"
              title={
                s().activeWorkspace().isScratch
                  ? t().scratchWorkspaceHint
                  : s().activeWorkspace().name
              }
            >
              <FolderIcon size={11} class="shrink-0" />
              <span class="truncate">
                {s().activeWorkspace().isScratch
                  ? t().scratchWorkspaceName
                  : s().activeWorkspace().name}
              </span>
              <Show when={s().activeWorkspace().missingSpaceFolders.length > 0}>
                <span class="h-1.5 w-1.5 shrink-0 rounded-full bg-amber-500" />
              </Show>
              <ChevronDownIcon size={10} class="shrink-0 opacity-65" />
            </NsPopoverTrigger>
            <Popover.Portal>
              <Popover.Content
                class="ag-fade-up z-40 flex w-[min(320px,calc(100vw-20px))] flex-col overflow-hidden rounded-[13px] border border-[var(--ag-composer-glass-border)] bg-[var(--ag-popover-glass-bg)] text-ui-ink shadow-[var(--ag-composer-glass-highlight),var(--ag-shadow-lg)] backdrop-blur-[14px] backdrop-saturate-130 outline-none"
                data-testid="agent-workspace-popover"
              >
                <div class="flex items-center justify-between gap-2 border-b border-ag-rim px-3 py-2">
                  <div class="flex min-w-0 items-center gap-1.5">
                    <FolderIcon size={13} class="shrink-0 text-ui-primary" />
                    <span class="truncate text-[0.7813rem] font-semibold">
                      {s().activeWorkspace().isScratch
                        ? t().scratchWorkspaceName
                        : s().activeWorkspace().name}
                    </span>
                  </div>
                  <Show
                    when={!s().activeWorkspace().isScratch}
                    fallback={
                      <button
                        type="button"
                        class="inline-flex h-6 shrink-0 cursor-pointer items-center gap-1 rounded-md border border-ui-primary/35 bg-ui-primary/12 px-2 font-[inherit] text-[0.6875rem] font-semibold text-ui-primary outline-none transition hover:bg-ui-primary/18 focus-visible:ring-2 focus-visible:ring-ui-primary/40"
                        data-testid="workspace-promote-btn"
                        onClick={() => s().openPromoteThreadModal()}
                      >
                        <FolderPlusIcon size={11} />
                        <span>{t().turnIntoWorkspaceAction}</span>
                      </button>
                    }
                  >
                    <button
                      type="button"
                      class="inline-flex h-6 shrink-0 cursor-pointer items-center gap-1 rounded-md border border-ag-rim bg-ag-card px-2 font-[inherit] text-[0.6875rem] font-medium text-ui-ink transition hover:border-ag-rim-strong"
                      data-testid="workspace-popover-edit-btn"
                      onClick={() => {
                        const ws = s()
                          .workspaces()
                          .find((w) => w.id === s().activeWorkspace().workspaceId);
                        if (ws) s().openEditWorkspaceModal(ws);
                      }}
                    >
                      <EditIcon size={11} />
                      <span>{t().editWorkspaceAction}</span>
                    </button>
                  </Show>
                </div>

                <div class="flex max-h-[240px] flex-col gap-1.5 overflow-y-auto px-3 py-2.5">
                  <Show
                    when={s().activeWorkspace().folders.length > 0}
                    fallback={
                      <div class="text-[0.7188rem] text-ui-muted">
                        {s().activeWorkspace().isScratch
                          ? t().scratchWorkspaceHint
                          : t().workspaceFoldersEmpty}
                      </div>
                    }
                  >
                    <For each={s().activeWorkspace().folders}>
                      {(folder) => (
                        <div class="flex items-center justify-between gap-2 rounded-lg border border-ag-rim/80 bg-ag-card/85 px-2.5 py-1.5">
                          <div class="min-w-0 flex-1">
                            <div class="flex items-center gap-1.5">
                              <span class="truncate text-[0.75rem] font-medium text-ui-ink">
                                {folder.label}
                              </span>
                              <Show when={folder.primary}>
                                <span class="rounded bg-ui-primary/14 px-1 py-px text-[0.5938rem] font-semibold text-ui-primary">
                                  {t().workspacePrimaryBadge}
                                </span>
                              </Show>
                              <span
                                class={`rounded px-1 py-px font-mono text-[0.5938rem] font-semibold ${
                                  folder.writable
                                    ? "bg-ui-success/14 text-ui-success"
                                    : "bg-ui-ink/[0.08] text-ui-muted"
                                }`}
                              >
                                {folder.writable ? t().readWriteTag : t().readOnlyTag}
                              </span>
                            </div>
                            <div class="truncate font-mono text-[0.6563rem] text-ui-muted">
                              {folder.path}
                            </div>
                          </div>
                          <Show when={!folder.mounted && folder.kind === "space"}>
                            <button
                              type="button"
                              class="inline-flex h-6 shrink-0 cursor-pointer items-center gap-1 rounded-md border border-amber-500/35 bg-amber-500/12 px-2 font-[inherit] text-[0.6563rem] font-semibold text-amber-700 transition hover:bg-amber-500/20 dark:text-amber-300"
                              onClick={() => {
                                const ws = s()
                                  .workspaces()
                                  .find(
                                    (w) => w.id === s().activeWorkspace().workspaceId,
                                  );
                                const ref = ws?.folders.find(
                                  (f): f is Extract<WorkspaceFolderRef, { kind: "space" }> =>
                                    f.kind === "space" && f.id === folder.id,
                                );
                                if (ref) void s().remountWorkspaceFolder(ref);
                              }}
                            >
                              <RefreshCwIcon size={10} />
                              <span>{t().workspaceRemountAction}</span>
                            </button>
                          </Show>
                        </div>
                      )}
                    </For>
                  </Show>

                  <Show when={s().activeWorkspace().otherNamespaceMounts.length > 0}>
                    <div class="mt-1 pt-1.5 border-t border-ag-rim/65">
                      <div class="mb-1 text-[0.625rem] font-semibold tracking-[0.03em] text-ui-muted uppercase">
                        {t().workspaceOtherMountsLabel}
                      </div>
                      <div class="flex flex-col gap-1">
                        <For each={s().activeWorkspace().otherNamespaceMounts}>
                          {(m) => (
                            <div class="flex items-center justify-between gap-2 px-1 py-0.5 text-[0.6875rem] text-ui-muted">
                              <span class="truncate font-mono">{m.mountPoint}</span>
                              <span class="shrink-0 font-mono text-[0.625rem]">
                                {m.writable ? t().readWriteTag : t().readOnlyTag}
                              </span>
                            </div>
                          )}
                        </For>
                      </div>
                    </div>
                  </Show>
                </div>

                <div class="flex flex-col gap-1 border-t border-ag-rim px-2 py-1.5">
                  <Show when={s().workspaces().length > 0}>
                    <div class="px-1.5 pt-0.5 text-[0.625rem] font-semibold tracking-[0.03em] text-ui-muted uppercase">
                      {t().moveToWorkspaceAction}
                    </div>
                    <div class="flex max-h-[116px] flex-col gap-0.5 overflow-y-auto">
                      <For each={s().workspaces()}>
                        {(ws) => (
                          <Show when={ws.id !== thread().workspaceId}>
                            <button
                              type="button"
                              class="flex h-7 w-full cursor-pointer items-center gap-2 rounded-md border-none bg-transparent px-2 text-left font-[inherit] text-[0.75rem] text-ui-ink transition hover:bg-ui-ink/[0.06]"
                              onClick={() => {
                                s().setWorkspacePopoverOpen(false);
                                void s().moveThreadToWorkspace(thread().id, ws.id);
                              }}
                            >
                              <FolderInputIcon size={12} class="shrink-0 text-ui-muted" />
                              <span class="truncate">{ws.name}</span>
                            </button>
                          </Show>
                        )}
                      </For>
                      <Show when={!s().activeWorkspace().isScratch}>
                        <button
                          type="button"
                          class="flex h-7 w-full cursor-pointer items-center gap-2 rounded-md border-none bg-transparent px-2 text-left font-[inherit] text-[0.75rem] text-ui-muted transition hover:bg-ui-ink/[0.06] hover:text-ui-ink"
                          onClick={() => {
                            s().setWorkspacePopoverOpen(false);
                            void s().moveThreadToWorkspace(
                              thread().id,
                              SCRATCH_WORKSPACE_ID,
                            );
                          }}
                        >
                          <FolderInputIcon size={12} class="shrink-0" />
                          <span class="truncate">{t().scratchWorkspaceName}</span>
                        </button>
                      </Show>
                    </div>
                  </Show>
                  <button
                    type="button"
                    class="flex h-7 w-full cursor-pointer items-center gap-2 rounded-md border-none bg-transparent px-2 text-left font-[inherit] text-[0.75rem] font-medium text-ui-primary transition hover:bg-ui-primary/10"
                    data-testid="workspace-popover-new-btn"
                    onClick={s().openCreateWorkspaceModal}
                  >
                    <FolderPlusIcon size={12} class="shrink-0" />
                    <span>{t().newWorkspaceAction}</span>
                  </button>
                </div>
              </Popover.Content>
            </Popover.Portal>
          </NsPopover>

          <Show when={s().layoutTier() === "drawer" || !s().effectiveSidebarOpen()}>
            <NsTooltip label={t().newChat}>
              <button
                type="button"
                class={iconBtnCls}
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
              class="inline-flex h-[22px] items-center justify-center gap-1.5 rounded-md border border-amber-500/30 bg-amber-500/12 px-2 text-[0.6875rem] leading-none font-medium tracking-[0.01em] text-amber-700 select-none dark:text-amber-300"
              data-testid="agent-waiting-badge"
            >
              <span
                class="ag-pulse h-1.5 w-1.5 shrink-0 rounded-full bg-amber-500"
                aria-hidden="true"
              />
              <span class="ag-cap-center">{t().waitingBadge}</span>
            </span>
          </Show>

          <Show when={s().currentRuntimeMode() !== "approval-required"}>
            <button
              type="button"
              class={`inline-flex h-[22px] cursor-pointer items-center justify-center gap-1 rounded-full border px-2 font-[inherit] text-[0.6563rem] leading-none font-semibold shadow-2xs transition ${
                s().currentRuntimeMode() === "auto"
                  ? "border-ui-primary/40 bg-ui-primary/12 text-ui-primary hover:bg-ui-primary/20"
                  : "border-ag-rim-strong bg-ag-card text-ui-ink hover:bg-ag-floating"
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
              <ChevronDownIcon size={10} class="opacity-65" />
            </button>
          </Show>
        </div>

        <div class="flex min-w-0 shrink-0 items-center gap-1">
          <NsTooltip label={t().searchAction}>
            <button
              type="button"
              class="inline-flex h-7 cursor-pointer items-center gap-1.5 rounded-ui-control border border-ag-rim bg-ag-card/85 px-2 font-[inherit] text-[0.75rem] leading-none text-ui-muted transition hover:border-ag-rim-strong hover:bg-ag-floating hover:text-ui-ink @[460px]:px-2.5"
              data-testid="agent-cmd-palette-btn"
              aria-label={t().searchAction}
              onClick={() => {
                s().closeAllPopovers();
                s().setPaletteOpen(true);
              }}
            >
              <SearchIcon size={12} />
              <kbd class="hidden font-mono text-[0.625rem] leading-none text-ui-muted @[460px]:inline">
                {`${MOD_KEY}K`}
              </kbd>
            </button>
          </NsTooltip>

          <NsDropdownMenu>
            <NsDropdownMenuTrigger
              type="button"
              class={iconBtnCls}
              data-testid="agent-more-menu-btn"
              title={t().threadActionsTooltip}
              aria-label={t().threadActionsTooltip}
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
                  <span>{t().storageMenuLabel}</span>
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
                  <span>{t().permissionsMenuLabel}</span>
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

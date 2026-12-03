import { Show } from "solid-js";
import { Dialog, NsButton, NsDialog, UndoIcon } from "@spacekernel/ui";
import type { ApprovalRequestRecord } from "./domain/types";
import { AgentSettingsView } from "./components/AgentSettingsView";
import { AgentToolbar } from "./components/AgentToolbar";
import { ChatFeed } from "./components/ChatFeed";
import { CommandPalette } from "./components/CommandPalette";
import { ComposerPanel } from "./components/ComposerPanel";
import { SideThreadPane } from "./components/SideThreadPane";
import { ThreadList } from "./components/ThreadList";
import { WorkspaceModal } from "./components/WorkspaceModal";
import { useAgentState } from "./state/useAgentState";

export function App() {
  const s = useAgentState();
  const t = () => s.t();

  return (
    <div
      class="relative flex h-full flex-col bg-ag-chat text-ui-ink"
      data-testid="agent-root"
      data-layout-tier={s.layoutTier()}
      ref={s.setShellEl}
    >
      <Show
        when={!s.settingsOpen()}
        fallback={
          <div class="ns-anim-view flex min-h-0 flex-1 flex-col">
            <AgentSettingsView
              api={s.api}
              t={t}
              isZh={s.isZhLocale}
              initialTab={s.settingsInitialTab}
              providers={s.providers}
              mcpServers={s.mcpServers}
              modelsCatalog={s.modelsCatalog}
              providerLogos={s.providerLogos}
              isRefreshingCatalog={s.isRefreshingCatalog}
              onRefreshCatalog={() => void s.refreshModelsCatalog(true)}
              onSaveProvider={s.handleSaveProviderProfile}
              onDeleteProvider={s.handleDeleteProviderProfile}
              onSaveMcpServer={s.handleSaveMcpProfile}
              onDeleteMcpServer={s.handleDeleteMcpProfile}
              onTestMcpServer={s.handleTestMcpServer}
              onClose={() => s.setSettingsOpen(false)}
            />
          </div>
        }
      >
        <div class="relative flex min-h-0 flex-1 overflow-hidden">
          <Show when={s.effectiveSidebarOpen()}>
            <aside
              class="ns-anim-slide-left z-[25] flex min-h-0 w-[clamp(12.5rem,19vw,18rem)] max-w-[calc(100vw-40px)] shrink-0 flex-col border-r border-ag-rim bg-ag-canvas"
              data-testid="agent-thread-sidebar"
            >
              <ThreadList
                mode="sidebar"
                threads={s.visibleThreads()}
                workspaces={s.workspaces()}
                activeWorkspaceId={s.currentThread().workspaceId}
                liveMounts={s.meta().mounts ?? []}
                currentThreadId={s.currentThread().id}
                sideThreadId={s.sideThreadId()}
                runningThreadIds={s.runningThreadIds()}
                searchQuery={s.threadSearchQuery()}
                onSearchChange={s.setThreadSearchQuery}
                filterSubagents={s.threadFilterSubagents()}
                onToggleSubagents={() => s.setThreadFilterSubagents((v) => !v)}
                filterArchived={s.threadFilterArchived()}
                onToggleArchived={() => s.setThreadFilterArchived((v) => !v)}
                nowMs={s.nowTickMs()}
                isZh={s.isZhLocale()}
                t={t}
                onNewChat={s.startNewChat}
                onNewChatInWorkspace={(wsId) => s.startNewChatInWorkspace(wsId)}
                onCreateWorkspace={s.openCreateWorkspaceModal}
                onEditWorkspace={s.openEditWorkspaceModal}
                onDeleteWorkspace={(wsId) => s.requestDeleteWorkspace(wsId)}
                onRemountWorkspace={(wsId) =>
                  void s.remountMissingWorkspaceFolders(wsId)
                }
                onSelectThread={(item) =>
                  void s.openThreadById(
                    item.id,
                    item.storage,
                    item.searchMatch?.source === "message"
                      ? {
                          targetEntryUuid: item.searchMatch.eventId,
                          highlightQuery: s.threadSearchQuery().trim(),
                        }
                      : undefined,
                  )
                }
                onPin={(item, ev) => void s.togglePinThread(item, ev)}
                onArchive={(item, ev) => void s.toggleArchiveThread(item, ev)}
                onDelete={(item, ev) => void s.removeThread(item, ev)}
                onRename={(tid, nextTitle) => void s.renameThread(tid, nextTitle)}
                onCollapseSidebar={s.toggleSidebar}
                undoNotice={s.undoNoticeForSidebar()}
                onUndo={() => void s.triggerUndo()}
              />
            </aside>
          </Show>

          <div class="@container relative flex min-h-0 min-w-0 flex-1 flex-col">
            <AgentToolbar state={s} />
            <ChatFeed state={s} />
            <ComposerPanel state={s} />
          </div>

          <Show when={s.sideThread()}>
            {(st) => (
              <SideThreadPane
                thread={st()}
                isRunning={s.runningThreadIds().has(st().id)}
                runningThreadIds={s.runningThreadIds()}
                streamingMessage={s.sideStreamingMsg()}
                pendingToolIds={s.sidePendingTools()}
                approvals={s
                  .pendingRequests()
                  .filter(
                    (r): r is ApprovalRequestRecord =>
                      r.threadId === st().id && r.kind === "approval",
                  )}
                onResolveRequest={(reqId, res) =>
                  void s.resolveRuntimeRequest(reqId, res)
                }
                providerLogos={s.providerLogos()}
                modelsCatalog={s.modelsCatalog()}
                isDark={Boolean(s.meta().env?.isDark)}
                nowMs={s.nowTickMs()}
                t={t}
                onSend={s.sendToSideThread}
                onStop={s.stopSideThread}
                onExpandToMain={() => void s.openThreadById(st().id)}
                onClose={s.closeSideThread}
                onOpenThread={(tid) => void s.openSideThread(tid)}
              />
            )}
          </Show>
        </div>
      </Show>

      <CommandPalette
        open={s.paletteOpen}
        currentThreadId={() => s.currentThread().id}
        threads={() =>
          s.threads().filter((th) => !s.pendingDeleteIds().has(th.id))
        }
        runningThreadIds={s.runningThreadIds}
        canCompact={() =>
          s.currentThread().messageCount > 0 &&
          s.contextUsage().tokens > 0 &&
          !s.isCurrentThreadLive() &&
          !s.isCompacting()
        }
        contextUsagePct={() => s.contextUsage().pct}
        canCycleThinking={() => Boolean(s.activePiModel()?.reasoning)}
        thinkingLabel={() => s.thinkingLevelLabel(s.thinkingLevel())}
        runtimeMode={s.currentRuntimeMode}
        interactionMode={s.currentInteractionMode}
        nowMs={s.nowTickMs}
        isZh={s.isZhLocale}
        t={t}
        onSearch={s.searchThreads}
        onClose={() => s.setPaletteOpen(false)}
        onSelectThread={(tid, storage, opts) =>
          void s.openThreadById(tid, storage, opts)
        }
        onRunAction={s.handlePaletteAction}
      />

      <WorkspaceModal
        state={s.workspaceModalState()}
        liveMounts={s.meta().mounts ?? []}
        hasScratchMount={s.hasScratchMount()}
        t={t}
        onClose={s.closeWorkspaceModal}
        onPickSpaceFolder={s.pickSpaceFolderForWorkspace}
        onRemountSpaceFolder={s.remountWorkspaceFolder}
        onSubmit={s.submitWorkspaceModal}
        onDelete={s.requestDeleteWorkspace}
      />

      <NsDialog
        open={s.pendingDeleteWorkspace() !== null}
        onOpenChange={(open) => {
          if (!open) s.cancelDeleteWorkspace();
        }}
        title={t().confirmDeleteWorkspaceTitle}
        size="sm"
        closeLabel={t().dismissLabel}
        footer={
          <>
            <NsButton
              variant="outlined"
              size="sm"
              onClick={() => s.cancelDeleteWorkspace()}
            >
              {t().cancelAction}
            </NsButton>
            <NsButton
              variant="danger"
              size="sm"
              data-testid="confirm-delete-workspace-btn"
              onClick={() => void s.confirmDeleteWorkspace()}
            >
              {t().deleteLabel}
            </NsButton>
          </>
        }
      >
        <p class="m-0 text-[0.8438rem] leading-relaxed text-ui-muted">
          {s.pendingDeleteWorkspace()
            ? t().confirmDeleteWorkspaceBody(s.pendingDeleteWorkspace()!.name)
            : ""}
        </p>
      </NsDialog>

      <Show when={!s.effectiveSidebarOpen() ? s.undoToast() : null}>
        {(toast) => (
          <div class="fixed bottom-[22px] left-1/2 z-[65] max-w-[calc(100vw-24px)] -translate-x-1/2">
            <div
              class="ns-anim-slide-up inline-flex items-center gap-2.5 rounded-full border border-ag-rim-strong bg-ag-floating py-[7px] pr-2.5 pl-3.5 text-[0.75rem] text-ui-ink shadow-[var(--ag-shadow-lg)]"
              data-testid="thread-undo-toast"
            >
              <span>
                {toast().action === "delete"
                  ? t().threadDeletedToast
                  : t().threadArchivedToast}
              </span>
              <button
                type="button"
                class="inline-flex h-[22px] shrink-0 cursor-pointer items-center gap-1 rounded-md border border-ui-primary/35 bg-ui-primary/12 px-2 font-[inherit] text-[0.6875rem] font-semibold text-ui-primary transition hover:bg-ui-primary/18"
                data-testid="thread-undo-btn"
                onClick={() => void s.triggerUndo()}
              >
                <UndoIcon size={11} />
                <span>{t().undoAction}</span>
              </button>
            </div>
          </div>
        )}
      </Show>

      <Dialog.Root
        open={Boolean(s.lightboxImage())}
        onOpenChange={(open) => {
          if (!open) s.setLightboxImage(null);
        }}
      >
        <Show when={s.lightboxImage()}>
          {(img) => (
            <Dialog.Portal>
              <Dialog.Overlay class="ns-anim-scrim fixed inset-0 z-[90] bg-[rgba(10,12,18,0.78)]" />
              <div
                class="fixed inset-0 z-[91] flex cursor-zoom-out items-center justify-center p-6"
                data-testid="agent-image-lightbox"
                onClick={() => s.setLightboxImage(null)}
              >
                <Dialog.Content class="ns-anim-dialog outline-none">
                  <Dialog.Title class="sr-only">{img().alt || "Image preview"}</Dialog.Title>
                  <img
                    class="max-h-[88vh] max-w-[92vw] rounded-xl bg-ag-card shadow-[0_18px_48px_rgba(0,0,0,0.45)]"
                    src={img().src}
                    alt={img().alt}
                  />
                </Dialog.Content>
              </div>
            </Dialog.Portal>
          )}
        </Show>
      </Dialog.Root>
    </div>
  );
}

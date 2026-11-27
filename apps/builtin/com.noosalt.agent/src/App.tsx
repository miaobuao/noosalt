import { Show } from "solid-js";
import { Dialog, UndoIcon } from "@noosalt/ui";
import type { ApprovalRequestRecord } from "./domain/types";
import { AgentSettingsView } from "./components/AgentSettingsView";
import { AgentToolbar } from "./components/AgentToolbar";
import { ChatFeed } from "./components/ChatFeed";
import { CommandPalette } from "./components/CommandPalette";
import { ComposerPanel } from "./components/ComposerPanel";
import { SideThreadPane } from "./components/SideThreadPane";
import { ThreadList } from "./components/ThreadList";
import { useAgentState } from "./state/useAgentState";

export function App() {
  const s = useAgentState();
  const t = () => s.t();

  return (
    <div
      class="relative flex h-full flex-col bg-ag-chat text-ns-ink"
      data-testid="agent-root"
      data-layout-tier={s.layoutTier()}
      ref={s.setShellEl}
    >
      <Show
        when={!s.settingsOpen()}
        fallback={
          <AgentSettingsView
            api={s.api}
            t={t}
            isZh={s.isZhLocale}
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
        }
      >
        <div class="relative flex min-h-0 flex-1 overflow-hidden">
          <Show when={s.effectiveSidebarOpen()}>
            <aside
              class="z-[25] flex min-h-0 w-[clamp(184px,26vw,248px)] max-w-[calc(100vw-40px)] shrink-0 flex-col border-r border-ag-rim bg-ag-canvas"
              data-testid="agent-thread-sidebar"
            >
              <ThreadList
                mode="sidebar"
                threads={s.visibleThreads()}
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

          <div class="relative flex min-h-0 min-w-0 flex-1 flex-col">
            <AgentToolbar state={s} />

            <Show when={s.infoNotice()}>
              <div
                class="flex shrink-0 items-center justify-between gap-2 border-b border-ns-success/25 bg-ns-success/14 px-3.5 py-[7px] text-[12px] font-medium text-ns-success"
                data-testid="agent-info-notice"
              >
                <span>{s.infoNotice()}</span>
                <button
                  type="button"
                  class="cursor-pointer border-none bg-transparent px-1 text-[16px] text-inherit"
                  onClick={() => s.setInfoNotice(null)}
                >
                  ×
                </button>
              </div>
            </Show>

            <Show when={s.errorBanner()}>
              <div
                class="flex shrink-0 items-center justify-between gap-2 bg-ns-error-container px-3.5 py-[7px] text-[12px] font-medium text-ns-on-error-container"
                data-testid="agent-error-banner"
              >
                <span>{s.errorBanner()}</span>
                <button
                  type="button"
                  class="cursor-pointer border-none bg-transparent px-1 text-[16px] text-inherit"
                  onClick={() => s.setErrorBanner(null)}
                >
                  ×
                </button>
              </div>
            </Show>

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

      <Show when={!s.effectiveSidebarOpen() ? s.undoToast() : null}>
        {(toast) => (
          <div
            class="fixed bottom-[22px] left-1/2 z-[65] inline-flex max-w-[calc(100vw-24px)] -translate-x-1/2 items-center gap-2.5 rounded-full border border-ag-rim-strong bg-ag-floating py-[7px] pr-2.5 pl-3.5 text-[12px] text-ns-ink shadow-[var(--ag-shadow-lg)]"
            data-testid="thread-undo-toast"
          >
            <span>
              {toast().action === "delete"
                ? t().threadDeletedToast
                : t().threadArchivedToast}
            </span>
            <button
              type="button"
              class="inline-flex h-[22px] shrink-0 cursor-pointer items-center gap-1 rounded-md border border-ns-primary/35 bg-ns-primary/12 px-2 font-[inherit] text-[11px] font-semibold text-ns-primary transition hover:bg-ns-primary/18"
              data-testid="thread-undo-btn"
              onClick={() => void s.triggerUndo()}
            >
              <UndoIcon size={11} />
              <span>{t().undoAction}</span>
            </button>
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
              <Dialog.Overlay class="fixed inset-0 z-[90] bg-[rgba(10,12,18,0.78)]" />
              <div
                class="fixed inset-0 z-[91] flex cursor-zoom-out items-center justify-center p-6"
                data-testid="agent-image-lightbox"
                onClick={() => s.setLightboxImage(null)}
              >
                <Dialog.Content class="outline-none">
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

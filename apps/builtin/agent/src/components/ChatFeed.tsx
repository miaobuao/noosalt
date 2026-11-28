import { For, Show } from "solid-js";
import {
  ArrowRightIcon,
  FolderIcon,
  FolderPlusIcon,
  NsButton,
  SlidersIcon,
  SparklesIcon,
} from "@spacekernel/ui";
import type { AgentStateContext } from "../state/useAgentState";
import { ConversationFeed } from "./ConversationFeed";

const MOD_KEY =
  typeof navigator !== "undefined" &&
  /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent)
    ? "⌘"
    : "Ctrl+";

export function ChatFeed(props: { state: AgentStateContext }) {
  const s = () => props.state;
  const t = () => s().t();

  return (
    <ConversationFeed
      variant="main"
      timeline={s().currentTimeline}
      streamingMessage={s().streamingMsg}
      isRunning={s().isCurrentThreadLive}
      showStreamingPill={() =>
        s().isCurrentThreadLive() &&
        !s().isCompacting() &&
        !s().retryStatus() &&
        s().streamingMsg() === null &&
        s().pendingApproval() === null
      }
      pendingToolIds={s().pendingToolIds}
      toolLiveDetails={s().toolLiveDetails}
      requests={() => s().currentThread().requests}
      activePlan={() => s().currentThread().activePlan}
      delegations={() => s().currentThread().delegations}
      runningThreadIds={s().runningThreadIds}
      isDark={() => Boolean(s().meta().env?.isDark)}
      providerLogos={s().providerLogos}
      modelsCatalog={s().modelsCatalog}
      fallbackProviderId={() => s().activeProvider()?.id}
      fallbackModelId={s().activeModelId}
      t={t}
      showTurnHeader
      showTurnFooter
      showUserActions
      includeCompactions
      copiedMsgKey={s().copiedMsgKey}
      onCopyMessage={(key, text) => void s().handleCopyMessage(key, text)}
      canFork={() => !s().isCurrentThreadLive()}
      onForkFromEntry={(uuid) => void s().forkFromEntry(uuid)}
      onRetryTurn={(uuid) => void s().retryLastErroredTurn(uuid)}
      getTurnSpeedMetrics={s().getTurnSpeedMetrics}
      liveSpeedBadge={s().liveSpeedBadge}
      vfsPreviewUrlCache={s().vfsPreviewUrlCache}
      ensureVfsImagePreviewUrl={(path) => void s().ensureVfsImagePreviewUrl(path)}
      onPreviewImage={(img) => s().setLightboxImage(img)}
      onResolveRequest={(reqId, res) => void s().resolveRuntimeRequest(reqId, res)}
      onOpenThread={(tid) => void s().openThreadInContext(tid)}
      onCancelTask={(taskId) => s().cancelSubagent(taskId)}
      onCompactedMatchNotice={() => s().setInfoNotice(t().compactedMatchNotice)}
      composerInsetPx={s().composerInsetPx}
      isAtBottom={s().isAtBottom}
      onAtBottomChange={s().setIsAtBottom}
      onFeedClick={s().closeAllPopovers}
      onRegisterFeedApi={s().registerFeedApi}
      emptyFallback={
        <div
          class="mx-auto mt-6 flex max-w-[460px] flex-col items-center gap-2.5 px-1.5 py-3 text-center"
          data-testid="agent-welcome"
        >
          <div class="flex h-[46px] w-[46px] items-center justify-center rounded-[14px] bg-ui-primary-container text-ui-on-primary-container">
            <SparklesIcon size={22} />
          </div>
          <h2 class="mt-0.5 mb-0 text-[1.0625rem] font-bold tracking-[-0.02em] text-ui-ink">
            {t().welcomeTitle}
          </h2>
          <p class="m-0 max-w-[340px] text-[0.7813rem] leading-[1.5] text-ui-muted">
            {t().welcomeSubtitle}
          </p>

          <Show when={s().enabledProviders().length === 0}>
            <NsButton
              size="sm"
              class="mt-1 rounded-lg px-3"
              data-testid="welcome-configure-models-btn"
              onClick={() => s().setSettingsOpen(true)}
            >
              <SlidersIcon size={14} />
              <span>{t().openAiSettingsAction}</span>
            </NsButton>
          </Show>

          <Show when={!s().activeWorkspace().isScratch && s().activeWorkspace().folders.length > 0}>
            <div class="mt-0.5 flex flex-wrap justify-center gap-1.5">
              <For each={s().activeWorkspace().folders}>
                {(f) => (
                  <span class="inline-flex items-center gap-1 rounded-full border border-ag-rim bg-ag-card px-2.5 py-0.5 text-[0.6875rem] text-ui-ink">
                    <FolderIcon size={11} class="text-ui-primary" />
                    <span>{f.label}</span>
                    <span class="font-mono text-[0.625rem] text-ui-muted">
                      {f.writable ? t().readWriteTag : t().readOnlyTag}
                    </span>
                  </span>
                )}
              </For>
            </div>
          </Show>

          <div class="mt-0.5 flex flex-wrap items-center justify-center gap-1.5">
            <Show when={s().ctxMounts().length === 0 && s().activeSpaceToAttach()}>
              {(activeSpace) => (
                <button
                  type="button"
                  class="inline-flex cursor-pointer items-center gap-[5px] rounded-ui-pill border border-ui-primary/35 bg-ui-primary/10 px-3 py-[5px] font-[inherit] text-[0.75rem] font-semibold text-ui-primary transition hover:bg-ui-primary/16"
                  data-testid="welcome-attach-space-btn"
                  onClick={() => void s().handleAttachActiveSpace()}
                >
                  <span>{t().attachActiveSpaceCta(activeSpace().name)}</span>
                  <ArrowRightIcon size={12} />
                </button>
              )}
            </Show>
            <Show when={s().activeWorkspace().isScratch}>
              <button
                type="button"
                class="inline-flex cursor-pointer items-center gap-[5px] rounded-ui-pill border border-ag-rim-strong bg-ag-card px-3 py-[5px] font-[inherit] text-[0.75rem] font-medium text-ui-ink transition hover:border-ui-primary/40 hover:bg-ag-floating"
                data-testid="welcome-new-workspace-btn"
                onClick={s().openCreateWorkspaceModal}
              >
                <FolderPlusIcon size={12} class="text-ui-primary" />
                <span>{t().newWorkspaceAction}</span>
              </button>
            </Show>
          </div>

          <div class="mt-2 flex flex-wrap justify-center gap-1.5 text-[0.6875rem] text-ui-muted">
            <button
              type="button"
              class="inline-flex cursor-pointer items-center gap-[5px] rounded-md border border-transparent bg-transparent px-1.5 py-0.5 font-[inherit] text-inherit transition hover:border-ag-rim hover:bg-ag-card hover:text-ui-ink"
              onClick={() => {
                s().closeAllPopovers();
                s().setPaletteOpen(true);
              }}
            >
              <kbd class="rounded border border-ag-rim-strong bg-ag-card px-1 py-px font-mono text-[0.625rem]">
                {`${MOD_KEY}K`}
              </kbd>{" "}
              {t().shortcutsSearch}
            </button>
            <button
              type="button"
              class="inline-flex cursor-pointer items-center gap-[5px] rounded-md border border-transparent bg-transparent px-1.5 py-0.5 font-[inherit] text-inherit transition hover:border-ag-rim hover:bg-ag-card hover:text-ui-ink"
              onClick={s().toggleSidebar}
            >
              <kbd class="rounded border border-ag-rim-strong bg-ag-card px-1 py-px font-mono text-[0.625rem]">
                {`${MOD_KEY}B`}
              </kbd>{" "}
              {t().shortcutsThreads}
            </button>
            <button
              type="button"
              class="inline-flex cursor-pointer items-center gap-[5px] rounded-md border border-transparent bg-transparent px-1.5 py-0.5 font-[inherit] text-inherit transition hover:border-ag-rim hover:bg-ag-card hover:text-ui-ink"
              onClick={() => s().prefillComposer("@")}
            >
              <kbd class="rounded border border-ag-rim-strong bg-ag-card px-1 py-px font-mono text-[0.625rem]">
                @
              </kbd>{" "}
              {t().shortcutsFiles}
            </button>
            <button
              type="button"
              class="inline-flex cursor-pointer items-center gap-[5px] rounded-md border border-transparent bg-transparent px-1.5 py-0.5 font-[inherit] text-inherit transition hover:border-ag-rim hover:bg-ag-card hover:text-ui-ink"
              onClick={() => s().prefillComposer("/")}
            >
              <kbd class="rounded border border-ag-rim-strong bg-ag-card px-1 py-px font-mono text-[0.625rem]">
                /
              </kbd>{" "}
              {t().shortcutsCommands}
            </button>
          </div>
        </div>
      }
    />
  );
}

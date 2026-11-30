import { createEffect, For, Match, onCleanup, onMount, Show, Switch } from "solid-js";
import {
  ArrowDownIcon,
  ArrowUpIcon,
  BrainIcon,
  CheckIcon,
  ChevronDownIcon,
  CompressIcon,
  CpuIcon,
  FileTextIcon,
  NsPopover,
  NsPopoverTrigger,
  PaperclipIcon,
  Popover,
  SlidersIcon,
  StopIcon,
} from "@spacekernel/ui";
import { resolveModelDisplayName } from "../llm/modelCatalog";
import { resolveProviderLogoId } from "../query/queryClient";
import type { AgentStateContext } from "../state/useAgentState";
import { ComposerBannerStack } from "./ComposerBannerStack";
import { ProviderLogoMask } from "./ProviderLogoMask";
import { RichComposer } from "./RichComposer";

function formatTokenCount(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1000) return `${(n / 1000).toFixed(1)}k`;
  return String(n);
}

export function ComposerPanel(props: { state: AgentStateContext }) {
  const s = () => props.state;
  const t = () => s().t();

  let wrapEl: HTMLElement | undefined;

  onMount(() => {
    if (!wrapEl) return;
    const applyHeight = (h: number) => {
      if (h > 0) s().setComposerInsetPx(Math.ceil(h) + 16);
    };
    applyHeight(wrapEl.offsetHeight || 108);
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver((entries) => {
      const entry = entries[0];
      const boxH = entry?.borderBoxSize?.[0]?.blockSize;
      const h =
        typeof boxH === "number" && boxH > 0
          ? boxH
          : (entry?.contentRect.height ?? wrapEl?.offsetHeight ?? 108);
      applyHeight(h);
    });
    ro.observe(wrapEl);
    onCleanup(() => ro.disconnect());
  });

  return (
    <footer
      class="pointer-events-none absolute inset-x-0 bottom-0 z-20 bg-transparent px-4 pt-6 pb-3.5 sm:px-7 sm:pt-7 sm:pb-4"
      ref={wrapEl}
    >
      <div class="pointer-events-none relative mx-auto w-full max-w-[clamp(42.5rem,64cqi,54rem)]">
        <Show
          when={
            !s().isAtBottom() &&
            (s().currentTimeline().length > 0 || s().streamingMsg() !== null) &&
            !s().modelMenuOpen() &&
            s().slashPopup().mode === "closed" &&
            !(s().atQuery() !== null && s().filteredAtFiles().length > 0)
          }
        >
          <button
            type="button"
            class="ag-fade-up pointer-events-auto absolute bottom-[calc(100%+10px)] left-1/2 z-[25] inline-flex h-8 w-8 -translate-x-1/2 cursor-pointer items-center justify-center rounded-full border border-ag-rim-strong bg-ag-floating/95 text-ui-ink shadow-[var(--ag-shadow-md)] backdrop-blur-md transition hover:border-ui-primary/45 hover:bg-ag-floating hover:text-ui-primary active:scale-94"
            data-testid="agent-jump-to-latest"
            title={t().jumpToLatest}
            aria-label={t().jumpToLatest}
            onClick={() => s().feedApi()?.scrollToBottom(true, { smooth: true })}
          >
            <ArrowDownIcon size={15} strokeWidth={2.2} />
          </button>
        </Show>

        <ComposerBannerStack
          extensionStatuses={s().extraExtensionStatuses()}
          runningSubagents={s().runningSubagents()}
          pendingChildApprovals={s().pendingChildApprovals()}
          pendingUserInputRequest={s().pendingUserInputRequest()}
          pendingPlanApprovalRequest={s().pendingPlanApprovalRequest()}
          retryStatus={s().retryStatus()}
          isCompacting={s().isCompacting()}
          isDark={Boolean(s().meta().env?.isDark)}
          hasHiddenMainApproval={s().hasHiddenMainApproval()}
          mainPendingApproval={s().pendingApproval()}
          queuedPrompts={s().queuedPrompts()}
          queueHeld={s().queueHeld()}
          commandCard={s().commandCard()}
          composerNotice={s().composerNotice()}
          errorBanner={s().errorBanner()}
          t={t}
          onDismissCommandCard={() => s().setCommandCard(null)}
          onSelectSkillFromCard={(skillName) =>
            s().prefillComposer(`/skill:${skillName} `)
          }
          onOpenMcpSettings={() => s().openSettings("mcp")}
          onDismissNotice={s().dismissComposerNotice}
          onPauseNotice={s().pauseComposerNotice}
          onResumeNotice={s().resumeComposerNotice}
          onDismissError={() => s().setErrorBanner(null)}
          onOpenSubagentThread={(tid) => void s().openThreadInContext(tid)}
          onCancelSubagent={s().cancelSubagent}
          onCancelAllSubagents={s().cancelAllSubagents}
          onCancelRetry={s().cancelRetryOnly}
          onCancelCompacting={s().cancelCompactingOnly}
          onScrollToMainApproval={() => s().feedApi()?.scrollToMainApproval()}
          onResolveRequest={(id, res) => void s().resolveRuntimeRequest(id, res)}
          onToggleQueueKind={s().toggleQueueKind}
          onEditQueued={(id) => void s().editQueuedPrompt(id)}
          onMoveQueued={s().moveQueuedPrompt}
          onPromoteQueuedToSteer={s().promoteQueuedToSteer}
          onResumeHeldQueue={s().resumeHeldQueue}
          onClearQueue={s().clearQueue}
          onRemoveQueued={s().removeQueuedPrompt}
        />

        <div class="pointer-events-auto relative w-full">
          <Show when={s().slashPopup().mode !== "closed"}>
            <div
              class="ag-fade-up pointer-events-auto absolute inset-x-0 bottom-[calc(100%+8px)] z-30 max-h-[260px] overflow-y-auto rounded-[13px] border border-[var(--ag-composer-glass-border)] bg-[var(--ag-popover-glass-bg)] p-[5px] shadow-[var(--ag-composer-glass-highlight),var(--ag-shadow-lg)] backdrop-blur-[14px] backdrop-saturate-130"
              data-testid="agent-slash-popup"
            >
              <Switch>
                <Match
                  when={(() => {
                    const p = s().slashPopup();
                    return p.mode === "commands" ? p : null;
                  })()}
                >
                  {(popup) => (
                    <For each={popup().items}>
                      {(cmd, idx) => {
                        const isSelected = () => idx() === s().slashSelectedIdx();
                        return (
                          <button
                            type="button"
                            class={`flex w-full cursor-pointer items-center justify-between gap-2.5 rounded-[8px] border-none px-[9px] py-[6px] text-left transition ${
                              isSelected()
                                ? "bg-ui-secondary-container text-ui-on-secondary-container"
                                : "bg-transparent text-ui-ink hover:bg-ui-ink/[0.06]"
                            }`}
                            ref={(el) => {
                              createEffect(() => {
                                if (isSelected()) {
                                  el.scrollIntoView({ block: "nearest" });
                                }
                              });
                            }}
                            onMouseDown={(ev) => {
                              ev.preventDefault();
                              s().applySlashSuggestion(cmd);
                            }}
                          >
                            <span class="inline-flex min-w-0 shrink-0 items-center gap-1.5">
                              <span class="font-mono text-[0.75rem] font-semibold whitespace-nowrap">
                                {cmd.name}
                              </span>
                              <Show when={cmd.badge}>
                                {(badge) => (
                                  <span
                                    class={`inline-flex h-[17px] items-center rounded-full px-1.5 text-[0.625rem] leading-none font-semibold ${
                                      cmd.badgeActive
                                        ? "bg-ui-primary/16 text-ui-primary"
                                        : "bg-ui-ink/[0.07] text-ui-muted"
                                    }`}
                                  >
                                    {badge()}
                                  </span>
                                )}
                              </Show>
                            </span>
                            <span class="min-w-0 truncate text-[0.7188rem] text-ui-muted">
                              {cmd.desc}
                            </span>
                          </button>
                        );
                      }}
                    </For>
                  )}
                </Match>

                <Match
                  when={(() => {
                    const p = s().slashPopup();
                    return p.mode === "args" ? p : null;
                  })()}
                >
                  {(popup) => (
                    <div class="flex flex-col gap-0.5">
                      <div class="px-2 py-1 font-mono text-[0.6563rem] font-semibold tracking-[0.02em] text-ui-muted">
                        {popup().command}
                      </div>
                      <For each={popup().items}>
                        {(opt, idx) => {
                          const isSelected = () => idx() === s().slashSelectedIdx();
                          return (
                            <button
                              type="button"
                              class={`flex w-full cursor-pointer items-center justify-between gap-2.5 rounded-[8px] border-none px-[9px] py-[6px] text-left transition ${
                                isSelected()
                                  ? "bg-ui-secondary-container text-ui-on-secondary-container"
                                  : "bg-transparent text-ui-ink hover:bg-ui-ink/[0.06]"
                              }`}
                              data-testid={`agent-slash-arg-${opt.value}`}
                              ref={(el) => {
                                createEffect(() => {
                                  if (isSelected()) {
                                    el.scrollIntoView({ block: "nearest" });
                                  }
                                });
                              }}
                              onMouseDown={(ev) => {
                                ev.preventDefault();
                                s().applySlashArgOption(opt);
                              }}
                            >
                              <span class="inline-flex shrink-0 items-center gap-2">
                                <span class="font-mono text-[0.75rem] font-semibold">
                                  {opt.value}
                                </span>
                                <Show
                                  when={
                                    opt.label.toLowerCase() !==
                                    opt.value.toLowerCase()
                                  }
                                >
                                  <span class="text-[0.7188rem] font-medium text-ui-muted">
                                    {opt.label}
                                  </span>
                                </Show>
                              </span>
                              <span class="inline-flex min-w-0 items-center gap-1.5">
                                <span class="truncate text-[0.7188rem] text-ui-muted">
                                  {opt.desc}
                                </span>
                                <Show when={opt.active}>
                                  <CheckIcon
                                    size={12}
                                    class="shrink-0 text-ui-primary"
                                  />
                                </Show>
                              </span>
                            </button>
                          );
                        }}
                      </For>
                    </div>
                  )}
                </Match>

                <Match
                  when={(() => {
                    const p = s().slashPopup();
                    return p.mode === "hint" ? p : null;
                  })()}
                >
                  {(popup) => (
                    <div class="flex items-center gap-2 px-2.5 py-1.5 text-[0.7188rem] text-ui-muted">
                      <span class="shrink-0 rounded-md bg-ui-primary/12 px-1.5 py-0.5 font-mono text-[0.6875rem] font-semibold text-ui-primary">
                        {popup().command}
                      </span>
                      <span class="truncate">{popup().hint}</span>
                    </div>
                  )}
                </Match>
              </Switch>
            </div>
          </Show>

          <Show
            when={s().atQuery() !== null && s().slashPopup().mode === "closed"}
          >
            <div
              class="ag-fade-up pointer-events-auto absolute inset-x-0 bottom-[calc(100%+8px)] z-30 max-h-[190px] overflow-y-auto rounded-[13px] border border-[var(--ag-composer-glass-border)] bg-[var(--ag-popover-glass-bg)] p-[5px] shadow-[var(--ag-composer-glass-highlight),var(--ag-shadow-lg)] backdrop-blur-[14px] backdrop-saturate-130"
              data-testid="agent-at-popup"
            >
              <Show
                when={s().filteredAtFiles().length > 0}
                fallback={
                  <div class="p-2.5 text-center text-[0.75rem] text-ui-muted">
                    {t().filesRefEmpty}
                  </div>
                }
              >
                <For each={s().filteredAtFiles()}>
                  {(filePath, idx) => {
                    const isSelected = () => idx() === s().atSelectedIdx();
                    return (
                      <button
                        type="button"
                        class={`w-full cursor-pointer rounded-[7px] border-none px-2 py-1.5 text-left font-mono text-[0.75rem] transition ${
                          isSelected()
                            ? "bg-ui-secondary-container text-ui-on-secondary-container"
                            : "bg-transparent text-ui-ink hover:bg-ui-secondary-container hover:text-ui-on-secondary-container"
                        }`}
                        ref={(el) => {
                          createEffect(() => {
                            if (isSelected()) {
                              el.scrollIntoView({ block: "nearest" });
                            }
                          });
                        }}
                        onMouseDown={(ev) => {
                          ev.preventDefault();
                          s().insertAtCompletion(filePath);
                        }}
                      >
                        {filePath}
                      </button>
                    );
                  }}
                </For>
              </Show>
            </div>
          </Show>

          <div
            class={`composer-box pointer-events-auto relative flex flex-col gap-2 rounded-[18px] border px-3.5 pt-3 pb-2.5 transition-[background-color,border-color,box-shadow]${
              s().currentInteractionMode() === "plan" ? " is-plan" : ""
            }${
              s().isComposerDragOver()
                ? " is-dragover border-dashed !border-ui-primary !bg-ui-primary/10"
                : ""
            }`}
            data-drop-hint={t().dropFilesHint}
          >
            <RichComposer
              placeholder={
                s().isCurrentThreadLive()
                  ? t().composerSteerPlaceholder
                  : t().composerPlaceholder
              }
              disabled={false}
              removeLabel={t().removeAttachmentTooltip}
              onRefReady={s().setComposerHandle}
              onChangeText={s().handleComposerInput}
              onPreKeyDown={s().handleComposerPreKeyDown}
              onSubmit={(mode) => void s().submitPrompt(undefined, mode)}
              onFilesPastedOrDropped={(files, insertion, origin) =>
                void s().handleBrowserFiles(files, insertion, origin)
              }
              onRemoveAttachment={s().removeStagedAttachment}
              onPreviewImage={(img) => s().setLightboxImage(img)}
              onDragStateChange={s().setIsComposerDragOver}
            />
            <div class="flex items-center justify-between gap-2">
              <div class="flex min-w-0 flex-1 items-center gap-1">
                <Show
                  when={s().enabledProviders().length > 0}
                  fallback={
                    <button
                      type="button"
                      class={
                        s().currentThread().messageCount === 0 &&
                        s().currentTimeline().length === 0
                          ? "inline-flex h-7 cursor-pointer items-center gap-[5px] rounded-lg border border-ag-rim-strong bg-transparent px-2.5 font-[inherit] text-[0.7188rem] font-medium text-ui-muted transition hover:border-ui-primary/50 hover:bg-ui-ink/5 hover:text-ui-ink"
                          : "inline-flex h-7 cursor-pointer items-center gap-[5px] rounded-lg border border-dashed border-ui-primary bg-ui-primary/8 px-2.5 font-[inherit] text-[0.7188rem] font-semibold text-ui-primary transition hover:bg-ui-primary/14"
                      }
                      data-testid="agent-configure-models-btn"
                      onClick={() => s().setSettingsOpen(true)}
                    >
                      <SlidersIcon size={12} />
                      <span>{t().noProviders}</span>
                    </button>
                  }
                >
                  <div class="relative min-w-0">
                    <NsPopover
                      open={s().modelMenuOpen()}
                      onOpenChange={(open) => {
                        s().setModelMenuOpen(open);
                      }}
                      placement="top-start"
                      gutter={8}
                    >
                      <NsPopoverTrigger
                        type="button"
                        class="-ml-1.5 inline-flex h-7 max-w-[210px] cursor-pointer items-center gap-[5px] rounded-lg border border-transparent bg-transparent px-1.5 font-sans text-[0.75rem] leading-[1.25] font-medium text-ui-muted transition hover:bg-ui-ink/6 hover:text-ui-ink"
                        data-testid="agent-model-select"
                        title={`${s().activeProvider()?.name ?? ""} · ${s().activeModelId()}`}
                      >
                        <Show
                          when={
                            s().providerLogos()[
                              resolveProviderLogoId(
                                s().activeProvider()?.id,
                                s().activeModelId(),
                                s().modelsCatalog(),
                              ) ?? ""
                            ]
                          }
                          fallback={<CpuIcon size={12} />}
                        >
                          {(logoUrl) => (
                            <ProviderLogoMask dataUrl={logoUrl()} size={13} />
                          )}
                        </Show>
                        <span class="inline-block truncate py-[3px] leading-[1.2]">
                          {resolveModelDisplayName(
                            s().activeModelId(),
                            s().activeProvider()?.id,
                            s().modelsCatalog(),
                          )}
                        </span>
                        <ChevronDownIcon size={11} />
                      </NsPopoverTrigger>

                      <Popover.Portal>
                        <Popover.Content
                          class="ag-fade-up z-40 flex max-h-[min(290px,65dvh)] w-[min(248px,calc(100vw-24px))] flex-col overflow-hidden rounded-[13px] border border-[var(--ag-composer-glass-border)] bg-[var(--ag-popover-glass-bg)] shadow-[var(--ag-composer-glass-highlight),var(--ag-shadow-lg)] backdrop-blur-[14px] backdrop-saturate-130 outline-none"
                          data-testid="agent-model-popover"
                        >
                          <div class="flex-1 overflow-y-auto p-[5px]">
                            <For each={s().enabledProviders()}>
                              {(prov, pIdx) => (
                                <div
                                  class={
                                    pIdx() > 0
                                      ? "mt-[3px] border-t border-ui-border/60 pt-[5px] pb-[3px]"
                                      : "py-[3px]"
                                  }
                                >
                                  <div class="px-2 py-[3px] text-[0.6563rem] font-bold tracking-[0.04em] text-ui-muted uppercase">
                                    {prov.name}
                                  </div>
                                  <For
                                    each={
                                      prov.models.length > 0
                                        ? prov.models
                                        : [prov.defaultModel]
                                    }
                                  >
                                    {(m) => {
                                      const isActive = () =>
                                        s().activeProvider()?.id === prov.id &&
                                        s().activeModelId() === m;
                                      return (
                                        <button
                                          type="button"
                                          class={`flex w-full cursor-pointer items-center justify-between gap-2 rounded-lg border-none px-2 py-1.5 text-left font-sans text-[0.7813rem] leading-[1.25] transition hover:bg-ui-ink/7 ${
                                            isActive()
                                              ? "bg-ui-primary/15 font-semibold text-ui-ink [&_svg]:text-ui-primary"
                                              : "bg-transparent text-ui-ink"
                                          }`}
                                          onClick={() => {
                                            s().selectModelAndRecord(prov.id, m);
                                            s().setModelMenuOpen(false);
                                          }}
                                        >
                                          <span class="truncate">
                                            {resolveModelDisplayName(
                                              m,
                                              prov.id,
                                              s().modelsCatalog(),
                                            )}
                                          </span>
                                          <Show when={isActive()}>
                                            <CheckIcon size={12} />
                                          </Show>
                                        </button>
                                      );
                                    }}
                                  </For>
                                </div>
                              )}
                            </For>
                          </div>
                          <div class="border-t border-ag-rim bg-transparent p-[5px]">
                            <button
                              type="button"
                              class="inline-flex w-full cursor-pointer items-center gap-[7px] rounded-lg border-none bg-transparent px-2 py-1.5 font-[inherit] text-[0.75rem] leading-[1.25] font-medium text-ui-muted transition hover:bg-ui-ink/7 hover:text-ui-ink"
                              onClick={() => {
                                s().setModelMenuOpen(false);
                                s().setSettingsOpen(true);
                              }}
                            >
                              <SlidersIcon size={12} />
                              <span>{t().manageModels}</span>
                            </button>
                          </div>
                        </Popover.Content>
                      </Popover.Portal>
                    </NsPopover>
                  </div>
                </Show>

                <button
                  type="button"
                  class={`inline-flex h-7 shrink-0 cursor-pointer items-center gap-1.5 rounded-lg border px-2 font-mono text-[0.7188rem] transition ${
                    s().currentInteractionMode() === "plan"
                      ? "border-ui-primary/55 bg-ui-primary/15 font-semibold text-ui-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.12)] hover:bg-ui-primary/20"
                      : "border-transparent bg-transparent font-medium text-ui-muted hover:bg-ui-ink/6 hover:text-ui-ink"
                  }`}
                  data-testid="agent-plan-toggle"
                  aria-pressed={s().currentInteractionMode() === "plan"}
                  title={
                    s().currentInteractionMode() === "plan"
                      ? t().planToggleActiveTooltip
                      : t().planToggleInactiveTooltip
                  }
                  onMouseDown={(ev) => ev.preventDefault()}
                  onClick={s().togglePlanMode}
                >
                  <FileTextIcon size={12} />
                  <span class="leading-[1.2]">
                    {s().stagedInteractionMode() === "plan"
                      ? t().planModeStaged
                      : s().stagedInteractionMode() === "default" &&
                          s().currentThread().policy.interactionMode === "plan"
                        ? t().planModeExitStaged
                        : t().planModeLabel}
                  </span>
                  <Show when={s().currentInteractionMode() === "plan"}>
                    <span
                      class="h-1.5 w-1.5 shrink-0 rounded-full bg-ui-primary"
                      aria-hidden="true"
                    />
                  </Show>
                </button>

                <Show when={s().activePiModel()?.reasoning}>
                  <button
                    type="button"
                    class={`inline-flex h-7 shrink-0 cursor-pointer items-center gap-1 rounded-lg border px-2 font-mono text-[0.7188rem] font-medium transition hover:opacity-100 ${
                      s().thinkingLevel() !== "off"
                        ? "border-ui-primary/38 bg-ui-primary/10 text-ui-primary opacity-100"
                        : "border-transparent bg-transparent text-ui-muted opacity-88 hover:bg-ui-ink/6 hover:text-ui-ink"
                    }`}
                    data-testid="agent-thinking-btn"
                    title={t().thinkingLevelTooltip}
                    onMouseDown={(ev) => ev.preventDefault()}
                    onClick={s().cycleThinkingLevel}
                  >
                    <BrainIcon size={12} />
                    <span class="leading-[1.2]">
                      {s().thinkingLevelLabel(s().thinkingLevel())}
                    </span>
                  </button>
                </Show>

                <Show
                  when={
                    s().currentThread().messageCount > 0 &&
                    s().contextUsage().tokens > 0
                  }
                >
                  <button
                    type="button"
                    class={`inline-flex h-7 shrink-0 items-center gap-1 rounded-lg border px-2 font-mono text-[0.7188rem] font-medium transition disabled:cursor-default disabled:opacity-50 ${
                      s().contextUsage().pct >= 75
                        ? "cursor-pointer border-ui-error/50 bg-ui-error/12 text-ui-error opacity-100 hover:bg-ui-error/18"
                        : "cursor-pointer border-ag-rim bg-ag-card/75 text-ui-muted hover:border-ag-rim-strong hover:bg-ag-floating hover:text-ui-ink"
                    }`}
                    data-testid="agent-ctx-meter"
                    disabled={s().isCurrentThreadLive() || s().isCompacting()}
                    title={t().contextUsageTooltip(
                      formatTokenCount(s().contextUsage().tokens),
                      formatTokenCount(s().contextUsage().limit),
                      s().contextUsage().pct,
                    )}
                    onClick={() => void s().runManualCompaction()}
                  >
                    <CompressIcon size={11} class="opacity-70" />
                    <span class="leading-[1.2]">
                      {s().contextUsage().pct === 0
                        ? "<1%"
                        : `${s().contextUsage().pct}%`}
                    </span>
                  </button>
                </Show>

                <input
                  ref={s().setFileInputEl}
                  type="file"
                  multiple
                  class="sr-only"
                  data-testid="agent-file-input"
                  onChange={(ev) => {
                    const list = ev.currentTarget.files;
                    if (list && list.length > 0) {
                      const files = Array.from(list);
                      ev.currentTarget.value = "";
                      void s().handleBrowserFiles(files, undefined, "attachment");
                    }
                  }}
                />
                <button
                  type="button"
                  class={`inline-flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-lg border border-transparent bg-transparent text-ui-muted transition hover:bg-ui-ink/6 hover:text-ui-ink disabled:cursor-not-allowed disabled:opacity-50${
                    s().isAttachingFiles() ? " opacity-60" : ""
                  }`}
                  title={t().attachFilesTooltip}
                  aria-label={t().attachFilesTooltip}
                  data-testid="agent-attach-btn"
                  disabled={s().isAttachingFiles()}
                  onClick={() => void s().handlePickAttachments()}
                >
                  <PaperclipIcon size={14} />
                </button>
              </div>

              <div class="flex shrink-0 items-center gap-1.5">
                <Show
                  when={
                    s().isCurrentThreadLive() ||
                    s().isCompacting() ||
                    s().retryStatus()
                  }
                >
                  <button
                    type="button"
                    class="inline-flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-full border border-ui-error/28 bg-ui-error-container text-ui-on-error-container transition hover:brightness-96 active:scale-94"
                    data-testid="agent-stop-btn"
                    title={t().stop}
                    aria-label={t().stop}
                    onClick={s().abortActiveWork}
                  >
                    <StopIcon size={10} />
                  </button>
                </Show>
                <Show
                  when={
                    s().isCurrentThreadLive() &&
                    s().composerText().trim().length > 0
                  }
                >
                  <button
                    type="button"
                    class="h-7 cursor-pointer rounded-full border border-ui-border/90 bg-ui-surface px-[9px] font-[inherit] text-[0.7188rem] font-semibold whitespace-nowrap text-ui-ink transition hover:bg-ui-surface-high disabled:cursor-not-allowed disabled:opacity-40"
                    data-testid="agent-followup-btn"
                    onClick={() => void s().submitPrompt(undefined, "followUp")}
                  >
                    {t().queueFollowUp}
                  </button>
                </Show>
                <button
                  type="button"
                  class={
                    s().isCurrentThreadLive()
                      ? "inline-flex h-7 cursor-pointer items-center justify-center gap-[5px] rounded-full border-none bg-ui-primary px-[11px] font-[inherit] text-[0.75rem] font-semibold whitespace-nowrap text-ui-on-primary transition active:not-disabled:scale-97 disabled:cursor-not-allowed disabled:opacity-38"
                      : "inline-flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-full border-none bg-ui-primary text-ui-on-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.25),0_2px_6px_color-mix(in_srgb,var(--ui-primary)_30%,transparent)] transition hover:brightness-107 active:not-disabled:scale-94 disabled:cursor-not-allowed disabled:opacity-34 disabled:shadow-none"
                  }
                  data-testid="agent-send-btn"
                  title={s().isCurrentThreadLive() ? t().steer : t().send}
                  aria-label={s().isCurrentThreadLive() ? t().steer : t().send}
                  disabled={
                    !s().composerText().trim() ||
                    (s().enabledProviders().length === 0 &&
                      !s().composerText().trim().startsWith("/")) ||
                    s().isCompacting()
                  }
                  onClick={() => void s().submitPrompt(undefined, "steer")}
                >
                  <Show when={s().isCurrentThreadLive()}>
                    <span>{t().steer}</span>
                  </Show>
                  <ArrowUpIcon size={14} />
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </footer>
  );
}

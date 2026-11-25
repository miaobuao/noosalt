import { For, Show, createMemo } from "solid-js";
import {
  PKG_APP_STORE,
  type AppEnv,
  type PackageSummary,
} from "@noosalt/sdk";
import {
  AppIcon,
  ChevronRightIcon,
  FileIcon,
  SearchIcon,
  XIcon,
} from "@noosalt/ui";
import type { DesktopDict } from "../locales";
import type { WorkspacePaneModel } from "../workspaceModel";
import {
  displayAppName,
  formatShortPaneLabel,
  splitWorkspacePackages,
} from "./appHelpers";

export interface MobileSpaceHomeProps {
  env: AppEnv;
  installed: PackageSummary[];
  recommendedApps: PackageSummary[];
  panes: WorkspacePaneModel[];
  dict: DesktopDict;
  onLaunchApp: (app: PackageSummary) => void;
  onFocusPane: (pid: number) => void;
  onClosePane: (pid: number) => void;
  onOpenQuickSwitcher: () => void;
  onOpenAppStore: () => void;
}

const sectionHeaderClass =
  "flex items-center justify-between px-0.5 pb-1.5 text-[11px] font-semibold tracking-[0.06em] text-ns-muted uppercase";

export function MobileSpaceHome(props: MobileSpaceHomeProps) {
  const groups = createMemo(() =>
    splitWorkspacePackages(props.installed, props.dict),
  );

  const runningAppIds = createMemo(
    () => new Set(props.panes.map((p) => p.appId)),
  );

  function renderCompactRow(app: PackageSummary, showDivider: boolean) {
    const label = () => displayAppName(app, props.dict);
    const isStore = app.appId === PKG_APP_STORE;
    const storeBadgeCount = () =>
      isStore ? props.recommendedApps.length : 0;
    const isRunning = () => runningAppIds().has(app.appId);
    const subtitle = () =>
      !app.builtIn && app.description ? app.description : null;

    return (
      <div class="relative">
        <Show when={showDivider}>
          <div
            class="pointer-events-none absolute top-0 right-0 left-[54px] h-px bg-ns-border/75"
            aria-hidden="true"
          />
        </Show>
        <button
          type="button"
          class="flex min-h-[48px] w-full cursor-pointer items-center gap-3 border-0 bg-transparent px-3.5 py-2 text-left font-[inherit] text-ns-ink transition-colors duration-120 active:bg-ns-surface-low"
          data-app-launch={app.appId}
          data-app-source-space={app.sourceSpaceHex || undefined}
          onClick={() => props.onLaunchApp(app)}
        >
          <AppIcon
            appId={app.appId}
            iconDataUrl={app.iconDataUrl}
            accent={app.accent}
            size={28}
            radius={8}
          />

          <span class="flex min-w-0 flex-1 flex-col gap-px">
            <span class="ns-truncate text-[14px] leading-[1.25] font-medium text-ns-ink">
              {label()}
            </span>
            <Show when={subtitle()}>
              {(desc) => (
                <span class="ns-truncate text-[11.5px] leading-[1.25] text-ns-muted">
                  {desc()}
                </span>
              )}
            </Show>
          </span>

          <div class="flex shrink-0 items-center gap-2">
            <Show when={storeBadgeCount() > 0}>
              <span class="inline-flex h-[18px] min-w-[18px] items-center justify-center rounded-ns-pill bg-ns-primary px-1.5 text-[10.5px] font-semibold text-ns-on-primary">
                {storeBadgeCount()}
              </span>
            </Show>
            <Show when={isRunning() && storeBadgeCount() === 0}>
              <span
                class="h-1.5 w-1.5 rounded-full bg-ns-primary"
                title={props.dict.runningStatus}
                aria-label={props.dict.runningStatus}
              />
            </Show>
            <ChevronRightIcon
              size={15}
              strokeWidth={1.9}
              class="text-ns-muted/55"
              aria-hidden="true"
            />
          </div>
        </button>
      </div>
    );
  }

  return (
    <div
      id="mobileSpaceHome"
      data-testid="mobile-space-home"
      class="flex min-h-0 flex-1 flex-col overflow-y-auto bg-ns-surface-low/65 px-4 pt-3.5 pb-[calc(24px+env(safe-area-inset-bottom,0px))]"
    >
      <div class="mx-auto flex w-full max-w-[540px] flex-col gap-5">
        {/* Slim Search / Quick Switcher trigger */}
        <button
          type="button"
          id="mobileQuickSearchBtn"
          class="flex h-9 w-full cursor-pointer items-center gap-2 rounded-[10px] border border-ns-border bg-ns-surface px-3 font-[inherit] text-[13px] font-normal text-ns-muted transition-colors duration-120 active:bg-ns-surface-high"
          onClick={() => props.onOpenQuickSwitcher()}
        >
          <SearchIcon size={14} strokeWidth={2} class="shrink-0 opacity-75" />
          <span class="ns-truncate flex-1 text-left">
            {props.dict.searchPlaceholder}
          </span>
        </button>

        {/* Compact Horizontal Resume Strip when background activities exist */}
        <Show when={props.panes.length > 0}>
          <section aria-label={props.dict.openSection}>
            <div class={sectionHeaderClass}>
              <span>{props.dict.openSection}</span>
              <span class="text-[11px] font-medium text-ns-muted tabular-nums">
                {props.panes.length}
              </span>
            </div>
            <div class="-mx-4 flex gap-2 overflow-x-auto px-4 pb-0.5 [scrollbar-width:none]">
              <For each={props.panes}>
                {(pane) => {
                  const title = () => formatShortPaneLabel(pane, props.dict);
                  const isDoc = () => pane.target() !== null;
                  return (
                    <div
                      class="inline-flex h-9 max-w-[200px] shrink-0 items-center gap-1 rounded-[10px] border border-ns-border bg-ns-surface pr-1 pl-2.5 shadow-[0_1px_2px_rgba(15,23,42,0.03)]"
                      data-mobile-open-pid={pane.pid}
                      data-mobile-open-app={pane.appId}
                    >
                      <button
                        type="button"
                        class="flex min-w-0 flex-1 cursor-pointer items-center gap-2 border-0 bg-transparent p-0 text-left font-[inherit] text-ns-ink"
                        onClick={() => props.onFocusPane(pane.pid)}
                      >
                        <Show
                          when={isDoc()}
                          fallback={
                            <AppIcon
                              appId={pane.appId}
                              iconDataUrl={pane.launch().iconDataUrl}
                              accent={pane.launch().accent}
                              size={18}
                              radius={5}
                            />
                          }
                        >
                          <FileIcon
                            size={14}
                            strokeWidth={2}
                            class="shrink-0 text-ns-primary"
                          />
                        </Show>
                        <span class="ns-truncate text-[13px] font-medium text-ns-ink">
                          {title()}
                        </span>
                      </button>
                      <button
                        type="button"
                        class="inline-flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded-md border-0 bg-transparent text-ns-muted transition-colors hover:bg-ns-surface-high hover:text-ns-ink"
                        data-pane-close={pane.pid}
                        title={props.dict.closePane}
                        aria-label={`${props.dict.closePane}: ${title()}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          props.onClosePane(pane.pid);
                        }}
                      >
                        <XIcon size={13} strokeWidth={2} />
                      </button>
                    </div>
                  );
                }}
              </For>
            </div>
          </section>
        </Show>

        {/* Unified Workspace Built-in Apps */}
        <Show when={groups().workspaceBuiltins.length > 0}>
          <section aria-label={props.dict.workspaceSection}>
            <div class={sectionHeaderClass}>
              <span>{props.dict.workspaceSection}</span>
            </div>
            <div class="overflow-hidden rounded-[14px] border border-ns-border bg-ns-surface shadow-[0_1px_2px_rgba(15,23,42,0.03)]">
              <For each={groups().workspaceBuiltins}>
                {(app, idx) => renderCompactRow(app, idx() > 0)}
              </For>
            </div>
          </section>
        </Show>

        {/* Installed Space & Utility Apps */}
        <Show when={groups().spaceApps.length > 0}>
          <section aria-label={props.dict.spaceAppsSection}>
            <div class={sectionHeaderClass}>
              <span>{props.dict.spaceAppsSection}</span>
            </div>
            <div class="overflow-hidden rounded-[14px] border border-ns-border bg-ns-surface shadow-[0_1px_2px_rgba(15,23,42,0.03)]">
              <For each={groups().spaceApps}>
                {(app, idx) => renderCompactRow(app, idx() > 0)}
              </For>
            </div>
          </section>
        </Show>

        {/* Available Recommended Space Apps Banner */}
        <Show when={props.recommendedApps.length > 0}>
          <button
            type="button"
            class="flex min-h-[48px] w-full cursor-pointer items-center justify-between gap-3 rounded-[14px] border border-ns-border bg-ns-surface px-3.5 py-2.5 text-left font-[inherit] transition-colors duration-120 active:bg-ns-surface-high"
            onClick={() => props.onOpenAppStore()}
          >
            <span class="min-w-0 flex-1 text-[13.5px] font-medium text-ns-ink">
              {props.dict.availableSection}
            </span>
            <span class="inline-flex shrink-0 items-center gap-1 rounded-ns-pill bg-ns-primary-container px-2.5 py-0.5 text-[11.5px] font-semibold text-ns-on-primary-container">
              <span>{props.recommendedApps.length}</span>
              <span>{props.dict.recommendedAction}</span>
            </span>
          </button>
        </Show>
      </div>
    </div>
  );
}

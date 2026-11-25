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
  "flex items-center justify-between px-1 pb-1.5 text-[11px] font-bold tracking-[0.06em] text-ns-muted uppercase";

const groupCardClass =
  "overflow-hidden rounded-[18px] border border-ns-border/70 bg-ns-surface-low divide-y divide-ns-border/55";

export function MobileSpaceHome(props: MobileSpaceHomeProps) {
  const groups = createMemo(() =>
    splitWorkspacePackages(props.installed, props.dict),
  );

  const runningAppIds = createMemo(
    () => new Set(props.panes.map((p) => p.appId)),
  );

  function renderAppRow(app: PackageSummary) {
    const label = () => displayAppName(app, props.dict);
    const isStore = app.appId === PKG_APP_STORE;
    const storeBadgeCount = () =>
      isStore ? props.recommendedApps.length : 0;
    const isRunning = () => runningAppIds().has(app.appId);
    const subtitle = () => (!app.builtIn && app.description ? app.description : null);

    return (
      <button
        type="button"
        class="flex min-h-[56px] w-full cursor-pointer items-center gap-3.5 border-0 bg-transparent px-3.5 py-2.5 text-left font-[inherit] text-ns-ink transition-colors duration-120 active:bg-ns-surface-high"
        data-app-launch={app.appId}
        data-app-source-space={app.sourceSpaceHex || undefined}
        onClick={() => props.onLaunchApp(app)}
      >
        <span class="inline-flex h-9 w-9 shrink-0 items-center justify-center">
          <AppIcon
            appId={app.appId}
            iconDataUrl={app.iconDataUrl}
            accent={app.accent}
            size={34}
            radius={10}
          />
        </span>

        <span class="flex min-w-0 flex-1 flex-col gap-0.5">
          <span class="ns-truncate text-[15px] leading-[1.25] font-semibold text-ns-ink">
            {label()}
          </span>
          <Show when={subtitle()}>
            {(desc) => (
              <span class="ns-truncate text-[12px] leading-[1.25] text-ns-muted">
                {desc()}
              </span>
            )}
          </Show>
        </span>

        <div class="flex shrink-0 items-center gap-2">
          <Show when={storeBadgeCount() > 0}>
            <span class="inline-flex h-5 min-w-5 items-center justify-center rounded-ns-pill bg-ns-primary px-1.5 text-[11px] font-bold text-ns-on-primary">
              {storeBadgeCount()}
            </span>
          </Show>
          <Show when={isRunning() && storeBadgeCount() === 0}>
            <span
              class="h-2 w-2 rounded-full bg-ns-primary/75"
              title={props.dict.runningStatus}
              aria-label={props.dict.runningStatus}
            />
          </Show>
          <ChevronRightIcon
            size={17}
            strokeWidth={2}
            class="text-ns-muted/65"
            aria-hidden="true"
          />
        </div>
      </button>
    );
  }

  return (
    <div
      id="mobileSpaceHome"
      data-testid="mobile-space-home"
      class="flex min-h-0 flex-1 flex-col overflow-y-auto bg-ns-surface px-4 pt-3.5 pb-[calc(24px+env(safe-area-inset-bottom,0px))]"
    >
      <div class="mx-auto flex w-full max-w-[540px] flex-col gap-5">
        {/* Quick Search / Jump trigger */}
        <button
          type="button"
          id="mobileQuickSearchBtn"
          class="flex h-[42px] w-full cursor-pointer items-center gap-2.5 rounded-[14px] border border-ns-border/75 bg-ns-surface-low px-3.5 font-[inherit] text-[14px] font-medium text-ns-muted transition-colors duration-120 active:bg-ns-surface-high"
          onClick={() => props.onOpenQuickSwitcher()}
        >
          <SearchIcon size={16} strokeWidth={2} class="shrink-0" />
          <span class="ns-truncate flex-1 text-left">
            {props.dict.searchPlaceholder}
          </span>
        </button>

        {/* Active / Background Running Activities */}
        <Show when={props.panes.length > 0}>
          <section aria-label={props.dict.openSection}>
            <div class={sectionHeaderClass}>
              <span>{props.dict.openSection}</span>
              <span class="rounded-ns-pill bg-ns-surface-container px-2 py-px text-[10.5px] font-bold text-ns-muted">
                {props.panes.length}
              </span>
            </div>
            <div class={groupCardClass}>
              <For each={props.panes}>
                {(pane) => {
                  const title = () => formatShortPaneLabel(pane, props.dict);
                  const appName = () => displayAppName(pane.launch(), props.dict);
                  const isDoc = () => pane.target() !== null;
                  return (
                    <div
                      class="flex min-h-[54px] items-center gap-2 pr-2 pl-3.5 transition-colors duration-120 active:bg-ns-surface-high"
                      data-mobile-open-pid={pane.pid}
                      data-mobile-open-app={pane.appId}
                    >
                      <button
                        type="button"
                        class="flex min-w-0 flex-1 cursor-pointer items-center gap-3 border-0 bg-transparent py-2.5 text-left font-[inherit] text-ns-ink"
                        onClick={() => props.onFocusPane(pane.pid)}
                      >
                        <Show
                          when={isDoc()}
                          fallback={
                            <AppIcon
                              appId={pane.appId}
                              iconDataUrl={pane.launch().iconDataUrl}
                              accent={pane.launch().accent}
                              size={30}
                              radius={9}
                            />
                          }
                        >
                          <span class="inline-flex h-[30px] w-[30px] shrink-0 items-center justify-center rounded-[9px] bg-ns-primary-container text-ns-on-primary-container">
                            <FileIcon size={15} strokeWidth={2} />
                          </span>
                        </Show>
                        <span class="flex min-w-0 flex-1 flex-col gap-0.5">
                          <span class="ns-truncate text-[14.5px] leading-[1.2] font-semibold text-ns-ink">
                            {title()}
                          </span>
                          <span class="ns-truncate text-[12px] leading-[1.2] text-ns-muted">
                            {isDoc() ? appName() : props.dict.runningStatus}
                          </span>
                        </span>
                      </button>
                      <button
                        type="button"
                        class="inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-full border-0 bg-transparent text-ns-muted transition-colors hover:bg-ns-surface-high hover:text-ns-ink active:bg-ns-error/12 active:text-ns-error"
                        data-pane-close={pane.pid}
                        title={props.dict.closePane}
                        aria-label={`${props.dict.closePane}: ${title()}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          props.onClosePane(pane.pid);
                        }}
                      >
                        <XIcon size={15} strokeWidth={2.1} />
                      </button>
                    </div>
                  );
                }}
              </For>
            </div>
          </section>
        </Show>

        {/* Core Workspace Apps */}
        <Show when={groups().workspaceBuiltins.length > 0}>
          <section aria-label={props.dict.workspaceSection}>
            <div class={sectionHeaderClass}>
              <span>{props.dict.workspaceSection}</span>
            </div>
            <div class={groupCardClass}>
              <For each={groups().workspaceBuiltins}>
                {(app) => renderAppRow(app)}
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
            <div class={groupCardClass}>
              <For each={groups().spaceApps}>
                {(app) => renderAppRow(app)}
              </For>
            </div>
          </section>
        </Show>

        {/* Available Recommended Space Apps Banner */}
        <Show when={props.recommendedApps.length > 0}>
          <section aria-label={props.dict.availableSection}>
            <div class={sectionHeaderClass}>
              <span>{props.dict.availableSection}</span>
            </div>
            <button
              type="button"
              class="flex min-h-[54px] w-full cursor-pointer items-center justify-between gap-3 rounded-[18px] border border-ns-border/70 bg-ns-surface-low px-4 py-3 text-left font-[inherit] transition-colors duration-120 active:bg-ns-surface-high"
              onClick={() => props.onOpenAppStore()}
            >
              <span class="min-w-0 flex-1 text-[14px] font-semibold text-ns-ink">
                {props.dict.availableSection}
              </span>
              <span class="inline-flex shrink-0 items-center gap-1.5 rounded-ns-pill bg-ns-primary-container px-2.5 py-1 text-[12px] font-semibold text-ns-on-primary-container">
                <span>{props.recommendedApps.length}</span>
                <span>{props.dict.recommendedAction}</span>
              </span>
            </button>
          </section>
        </Show>
      </div>
    </div>
  );
}

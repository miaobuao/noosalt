import { For, Show } from "solid-js";
import type {
  HostSecurityAction,
  InstanceRecord,
  PackageSummary,
  SpaceStatusSummary,
} from "@noosalt/sdk";
import {
  AppIcon,
  PlusIcon,
  SearchIcon,
  ShieldPlusIcon,
  SlidersIcon,
  SparklesIcon,
  UserIcon,
  XIcon,
  cn,
} from "@noosalt/ui";
import type { WorkbenchDict } from "../locales";

export interface MobileSpaceHomeProps {
  dict: WorkbenchDict;
  spaces: SpaceStatusSummary[];
  activeSpace: SpaceStatusSummary | null;
  installedApps: PackageSummary[];
  runningInstances: InstanceRecord[];
  hasCompanion: boolean;
  onSelectSpace: (spaceHex: string) => void;
  onLaunchApp: (appId: string) => void;
  onFocusInstance: (instance: InstanceRecord) => void;
  onCloseInstance: (instanceId: string) => void;
  onOpenQuickSwitcher: () => void;
  onToggleCompanion: () => void;
  onHostAction: (action: HostSecurityAction) => void;
}

function spaceMonogram(name: string): string {
  const trimmed = name.trim();
  return trimmed.length > 0 ? trimmed.slice(0, 1).toUpperCase() : "S";
}

function syncDotClass(syncState?: SpaceStatusSummary["syncState"]): string {
  switch (syncState) {
    case "synced":
      return "bg-[var(--ns-success,#10b981)]/80";
    case "syncing":
      return "bg-amber-500/80 animate-pulse";
    default:
      return "bg-[var(--ns-muted)]/45";
  }
}

/**
 * Modern Android / Material 3 Expressive App Drawer for compact viewports:
 * - Compact Space selector header + single-row utility icons
 * - Rounded search pill triggering Quick Switcher
 * - Single-row horizontal running-task chips (high density, zero vertical bloat)
 * - Borderless 4-column squircle icon grid (Pixel Launcher / Android drawer style)
 */
export function MobileSpaceHome(props: MobileSpaceHomeProps) {
  const runningAppIds = () => new Set(props.runningInstances.map((i) => i.appId));

  return (
    <div
      data-testid="mobile-space-home"
      class="flex h-full w-full flex-col overflow-hidden bg-[var(--ns-surface)]"
    >
      <header class="flex h-12 shrink-0 items-center justify-between gap-2 px-3 pt-1">
        <div class="flex min-w-0 items-center gap-2">
          <span class="relative flex h-7 w-7 shrink-0 items-center justify-center rounded-[10px] bg-[var(--ns-primary-container)] text-xs font-semibold text-[var(--ns-on-primary-container)]">
            {spaceMonogram(props.activeSpace?.name ?? "S")}
            <span
              class={cn(
                "absolute -right-0.5 -bottom-0.5 h-2 w-2 rounded-full ring-2 ring-[var(--ns-surface)]",
                syncDotClass(props.activeSpace?.syncState),
              )}
            />
          </span>
          <select
            aria-label={props.dict.spaces}
            class="max-w-[165px] truncate rounded-lg bg-transparent py-1 text-[15px] font-semibold tracking-[-0.01em] text-[var(--ns-ink)] outline-none"
            value={props.activeSpace?.spaceHex ?? ""}
            onChange={(e) => props.onSelectSpace(e.currentTarget.value)}
          >
            <For each={props.spaces}>
              {(space) => <option value={space.spaceHex}>{space.name}</option>}
            </For>
          </select>
        </div>

        <div class="flex shrink-0 items-center gap-0.5">
          <Show when={props.hasCompanion}>
            <button
              type="button"
              class="flex h-8 w-8 items-center justify-center rounded-full text-[var(--ns-muted)] transition-colors hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
              title={props.dict.companion}
              aria-label={props.dict.companion}
              onClick={props.onToggleCompanion}
            >
              <SparklesIcon size={17} />
            </button>
          </Show>
          <button
            type="button"
            class="flex h-8 w-8 items-center justify-center rounded-full text-[var(--ns-muted)] transition-colors hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
            title={props.dict.newSpace}
            aria-label={props.dict.newSpace}
            onClick={() => props.onHostAction("create_space")}
          >
            <PlusIcon size={17} />
          </button>
          <button
            type="button"
            class="flex h-8 w-8 items-center justify-center rounded-full text-[var(--ns-muted)] transition-colors hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
            title={props.dict.joinSpace}
            aria-label={props.dict.joinSpace}
            onClick={() => props.onHostAction("join_space")}
          >
            <ShieldPlusIcon size={16} />
          </button>
          <button
            type="button"
            class="flex h-8 w-8 items-center justify-center rounded-full text-[var(--ns-muted)] transition-colors hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
            title={props.dict.accounts}
            aria-label={props.dict.accounts}
            onClick={() => props.onHostAction("accounts")}
          >
            <UserIcon size={16} />
          </button>
          <button
            type="button"
            class="flex h-8 w-8 items-center justify-center rounded-full text-[var(--ns-muted)] transition-colors hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
            title={props.dict.settings}
            aria-label={props.dict.settings}
            onClick={() => props.onHostAction("settings")}
          >
            <SlidersIcon size={16} />
          </button>
        </div>
      </header>

      {/* Android App Drawer Search Pill */}
      <div class="shrink-0 px-3.5 pt-1.5 pb-2.5">
        <button
          type="button"
          data-testid="mobile-search-pill"
          class="flex h-10 w-full items-center gap-2.5 rounded-full bg-[var(--ns-surface-low)] px-4 text-left text-[13.5px] text-[var(--ns-muted)] transition-colors active:bg-[var(--ns-surface-high)]"
          onClick={props.onOpenQuickSwitcher}
        >
          <SearchIcon size={16} class="shrink-0 opacity-75" />
          <span class="min-w-0 flex-1 truncate">{props.dict.searchPlaceholder}</span>
        </button>
      </div>

      <div class="flex-1 overflow-y-auto px-3.5 pb-6">
        {/* Compact single-row running chips */}
        <Show when={props.runningInstances.length > 0}>
          <section class="mb-4">
            <div class="mb-2 px-0.5 text-[10.5px] font-semibold tracking-[0.06em] text-[var(--ns-muted)] uppercase">
              {props.dict.runningTasks}
            </div>
            <div class="flex items-center gap-2 overflow-x-auto pb-1">
              <For each={props.runningInstances}>
                {(inst) => (
                  <div class="flex h-9 shrink-0 items-center gap-1 rounded-full bg-[var(--ns-secondary-container)]/70 pr-1.5 pl-2.5 text-[var(--ns-on-secondary-container)]">
                    <button
                      type="button"
                      class="flex items-center gap-1.5 text-left"
                      onClick={() => props.onFocusInstance(inst)}
                    >
                      <AppIcon appId={inst.appId} iconDataUrl={inst.iconDataUrl} size={16} />
                      <span class="max-w-[120px] truncate text-xs font-medium">
                        {inst.activeTarget?.name ?? inst.name}
                      </span>
                    </button>
                    <button
                      type="button"
                      class="flex h-5 w-5 items-center justify-center rounded-full text-[var(--ns-on-secondary-container)]/70 hover:bg-black/10 hover:text-[var(--ns-on-secondary-container)]"
                      title={props.dict.close}
                      aria-label={props.dict.close}
                      onClick={() => props.onCloseInstance(inst.instanceId)}
                    >
                      <XIcon size={12} />
                    </button>
                  </div>
                )}
              </For>
            </div>
          </section>
        </Show>

        {/* Borderless 4-column Android App Drawer icon grid */}
        <section>
          <div class="grid grid-cols-4 gap-x-2 gap-y-4 pt-1">
            <For each={props.installedApps}>
              {(app) => {
                const isRunning = () => runningAppIds().has(app.appId);
                return (
                  <button
                    type="button"
                    data-testid={`mobile-app-${app.appId}`}
                    class="group flex flex-col items-center gap-1.5 rounded-2xl py-1 text-center transition-transform duration-100 active:scale-95"
                    onClick={() => props.onLaunchApp(app.appId)}
                  >
                    <span class="relative flex h-[52px] w-[52px] items-center justify-center rounded-[16px] bg-[var(--ns-surface-low)] transition-colors group-hover:bg-[var(--ns-surface-high)]">
                      <AppIcon appId={app.appId} iconDataUrl={app.iconDataUrl} size={32} />
                      <Show when={isRunning()}>
                        <span class="absolute -right-0.5 -bottom-0.5 h-2 w-2 rounded-full bg-[var(--ns-primary)] ring-2 ring-[var(--ns-surface)]" />
                      </Show>
                    </span>
                    <span class="w-full truncate px-0.5 text-[11.5px] leading-tight font-medium text-[var(--ns-ink)]">
                      {app.name}
                    </span>
                  </button>
                );
              }}
            </For>
          </div>
        </section>
      </div>
    </div>
  );
}

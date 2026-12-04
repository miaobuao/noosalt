import { For, Show, createEffect, createMemo, createSignal, onCleanup } from "solid-js";
import {
  allLocalizedTextValues,
  resolveLocalizedText,
  type HostSecurityAction,
  type InstanceRecord,
  type PackageSummary,
  type SpaceStatusSummary,
} from "@spacekernel/sdk";
import { useLocale } from "@spacekernel/sdk-solid";
import {
  AppIcon,
  ChevronRightIcon,
  LockIcon,
  PinIcon,
  PinOffIcon,
  SearchIcon,
  UserIcon,
  UsersIcon,
  XIcon,
  cn,
  matchFuzzyFields,
} from "@spacekernel/ui";
import type { Rect } from "../layout/types";
import type { WorkbenchDict } from "../locales";
import { dockPinKey, type DockPinSpec } from "../storage/workbenchPrefs";
import { resolveInstanceTitle } from "../layout/instanceTitle";

function rectFromEl(el: Element | null | undefined): Rect | undefined {
  if (!el) return undefined;
  const r = el.getBoundingClientRect();
  if (r.width <= 0 || r.height <= 0) return undefined;
  return {
    x: Math.round(r.left),
    y: Math.round(r.top),
    width: Math.round(r.width),
    height: Math.round(r.height),
  };
}

export interface AppDrawerProps {
  mode: "overlay" | "mobile";
  open: boolean;
  receded?: boolean;
  dict: WorkbenchDict;
  spaces: SpaceStatusSummary[];
  globalApps: PackageSummary[];
  spaceAppsByDomain: Record<string, PackageSummary[]>;
  dockPins: DockPinSpec[];
  aliasedSpaceHexes: ReadonlySet<string>;
  runningInstances?: InstanceRecord[];
  onLaunchApp: (
    appId: string,
    spaceHex: string | null,
    opts?: {
      split?: boolean;
      pin?: boolean;
      originRect?: Rect;
      sourceSpaceHex?: string | null;
    },
  ) => void;
  onToggleDockPin: (pin: DockPinSpec) => void;
  onMoveSpace: (spaceHex: string, delta: -1 | 1) => void;
  onSetSpaceAlias: (spaceHex: string, alias: string | null) => void;
  onFocusInstance?: (inst: InstanceRecord, originRect?: Rect) => void;
  onCloseInstance?: (instanceId: string) => void;
  onHostAction?: (action: HostSecurityAction) => void;
  onClose?: () => void;
}

type ContextFilter = "all" | "global" | string;

function spaceMonogram(name: string): string {
  const trimmed = name.trim();
  return trimmed.length > 0 ? trimmed.slice(0, 1).toUpperCase() : "S";
}

function isCustomSpacePackage(pkg: PackageSummary, space: SpaceStatusSummary): boolean {
  return Boolean(
    pkg.sourceSpaceHex &&
      pkg.sourceSpaceHex.toLowerCase() === space.spaceHex.toLowerCase(),
  );
}

/**
 * Context-Grouped App Drawer shared by Desktop/Tablet (frosted overlay) and Mobile (App Home).
 * Groups apps strictly by execution context: System & Global first, then one section per joined Space.
 */
export function AppDrawer(props: AppDrawerProps) {
  const locale = useLocale();
  const [query, setQuery] = createSignal("");
  const [contextFilter, setContextFilter] = createSignal<ContextFilter>("all");
  const [collapsedSpaces, setCollapsedSpaces] = createSignal<Set<string>>(new Set());
  const [editingSpaceHex, setEditingSpaceHex] = createSignal<string | null>(null);
  const [aliasDraft, setAliasDraft] = createSignal("");
  const [overlayMounted, setOverlayMounted] = createSignal(false);
  const [overlayExiting, setOverlayExiting] = createSignal(false);
  let exitTimer: number | null = null;
  let searchInputRef: HTMLInputElement | undefined;

  createEffect(() => {
    if (props.mode !== "overlay") return;
    if (props.open) {
      if (exitTimer !== null) {
        window.clearTimeout(exitTimer);
        exitTimer = null;
      }
      setOverlayExiting(false);
      setOverlayMounted(true);
    } else if (overlayMounted()) {
      setOverlayExiting(true);
      exitTimer = window.setTimeout(() => {
        exitTimer = null;
        setOverlayMounted(false);
        setOverlayExiting(false);
      }, 150);
    }
  });

  onCleanup(() => {
    if (exitTimer !== null) {
      window.clearTimeout(exitTimer);
      exitTimer = null;
    }
  });

  createEffect(() => {
    if (props.mode === "overlay" && props.open) {
      setQuery("");
      setContextFilter("all");
      setEditingSpaceHex(null);
      queueMicrotask(() => searchInputRef?.focus());
      const onKey = (e: KeyboardEvent) => {
        if (e.key === "Escape") {
          e.preventDefault();
          props.onClose?.();
        }
      };
      window.addEventListener("keydown", onKey);
      onCleanup(() => window.removeEventListener("keydown", onKey));
    }
  });

  const pinnedKeys = createMemo(() => {
    const set = new Set<string>();
    for (const pin of props.dockPins) {
      set.add(dockPinKey(pin));
    }
    return set;
  });

  const spacesByHex = createMemo(() => {
    const map = new Map<string, SpaceStatusSummary>();
    for (const s of props.spaces) map.set(s.spaceHex.toLowerCase(), s);
    return map;
  });

  const filteredGlobalApps = createMemo(() => {
    const filter = contextFilter();
    if (filter !== "all" && filter !== "global") return [];
    const q = query().trim();
    if (!q) return props.globalApps;
    return props.globalApps.filter(
      (app) =>
        matchFuzzyFields(q, [
          ...allLocalizedTextValues(app.name).map((text) => ({ text, weight: 20 })),
          { text: app.appId, weight: 5 },
          { text: props.dict.systemGlobalGroup, weight: 0 },
        ]) !== null,
    );
  });

  const spacesWithScopedApps = createMemo(() => {
    const out: Array<{ space: SpaceStatusSummary; apps: PackageSummary[]; index: number }> = [];
    props.spaces.forEach((space, index) => {
      const seen = new Set<string>();
      const rawApps: PackageSummary[] = [];
      const domainApps =
        props.spaceAppsByDomain[space.spaceHex.toLowerCase()] ??
        props.spaceAppsByDomain[space.spaceHex] ??
        [];
      for (const pkg of domainApps) {
        if (!isCustomSpacePackage(pkg, space) || seen.has(pkg.appId)) continue;
        seen.add(pkg.appId);
        rawApps.push(pkg);
      }
      out.push({ space, apps: rawApps, index });
    });
    return out;
  });

  const quickSpaceLaunchApps = createMemo(() => {
    const byId = new Map(props.globalApps.map((a) => [a.appId, a]));
    const files = byId.get("sys.files") ?? null;
    const chat = byId.get("sys.chat") ?? null;
    const members = byId.get("sys.members") ?? null;
    return { files, chat, members };
  });

  const hasAnyCustomSpaceApps = createMemo(() =>
    spacesWithScopedApps().some((e) => e.apps.length > 0),
  );

  const filteredSpaceSections = createMemo(() => {
    const filter = contextFilter();
    if (filter === "global") return [];
    const q = query().trim();
    const out: Array<{ space: SpaceStatusSummary; apps: PackageSummary[]; index: number }> = [];
    for (const entry of spacesWithScopedApps()) {
      const { space, apps: rawApps, index } = entry;
      if (filter !== "all" && filter !== space.spaceHex) continue;
      if (!q) {
        if (rawApps.length > 0 || props.spaces.length > 1) {
          out.push({ space, apps: rawApps, index });
        }
        continue;
      }
      const spaceMatched =
        matchFuzzyFields(q, [
          { text: space.name, weight: 20 },
          { text: space.isPersonal ? props.dict.personalBadge : props.dict.sharedBadge, weight: 6 },
          { text: props.dict.spaces, weight: 2 },
        ]) !== null;
      const matchedApps = rawApps.filter(
        (app) =>
          matchFuzzyFields(q, [
            ...allLocalizedTextValues(app.name).map((text) => ({ text, weight: 20 })),
            { text: space.name, weight: 12 },
            { text: app.appId, weight: 4 },
          ]) !== null,
      );
      if (spaceMatched || matchedApps.length > 0) {
        out.push({ space, apps: spaceMatched ? rawApps : matchedApps, index });
      }
    }
    return out;
  });

  function isSectionExpanded(spaceHex: string, index: number): boolean {
    if (query().trim().length > 0 || contextFilter() === spaceHex) return true;
    const manuallyToggled = collapsedSpaces().has(spaceHex);
    const defaultCollapsed = props.spaces.length > 4 && index >= 3;
    return defaultCollapsed ? manuallyToggled : !manuallyToggled;
  }

  function toggleSection(spaceHex: string) {
    setCollapsedSpaces((prev) => {
      const next = new Set(prev);
      if (next.has(spaceHex)) next.delete(spaceHex);
      else next.add(spaceHex);
      return next;
    });
  }

  const hasAnyResults = createMemo(
    () =>
      filteredGlobalApps().length > 0 ||
      filteredSpaceSections().length > 0,
  );

  function renderTrustPill(space: SpaceStatusSummary) {
    if (space.isPersonal) {
      return (
        <span class="inline-flex items-center gap-1 rounded-full bg-[var(--ui-primary-container)]/70 px-1.5 py-0.5 text-[0.625rem] font-medium text-[var(--ui-on-primary-container)]">
          <UserIcon size={9} />
          <span>{props.dict.personalBadge}</span>
        </span>
      );
    }
    if (!space.canWrite) {
      return (
        <span class="inline-flex items-center gap-1 rounded-full bg-amber-500/15 px-1.5 py-0.5 text-[0.625rem] font-medium text-amber-700 dark:text-amber-300">
          <LockIcon size={9} />
          <span>{props.dict.readOnlyBadge}</span>
        </span>
      );
    }
    return (
      <span class="inline-flex items-center gap-1 rounded-full bg-[var(--ui-surface-high)] px-1.5 py-0.5 text-[0.625rem] font-medium text-[var(--ui-muted)]">
        <UsersIcon size={9} />
        <span>{props.dict.sharedBadge}</span>
      </span>
    );
  }

  function renderAppTile(
    app: PackageSummary,
    space: SpaceStatusSummary | null,
  ) {
    const pinSpec: DockPinSpec = {
      appId: app.appId,
      spaceHex: space ? space.spaceHex.toLowerCase() : null,
    };
    const isPinned = () => pinnedKeys().has(dockPinKey(pinSpec));
    const tileTestId = space
      ? `drawer-space-app-${space.spaceHex.slice(0, 8)}-${app.appId}`
      : `drawer-app-${app.appId}`;
    return (
      <div class="group relative flex flex-col">
        <button
          type="button"
          data-testid={tileTestId}
          data-app-id={app.appId}
          data-space-name={space?.name ?? ""}
          class="flex w-full flex-col items-center gap-1.5 rounded-2xl px-1.5 py-2.5 text-center transition-colors hover:bg-[var(--ui-surface-high)]/75 active:scale-[0.98]"
          onClick={(e) => {
            const iconEl = e.currentTarget.querySelector("[data-origin-icon]") ?? e.currentTarget;
            props.onLaunchApp(app.appId, space?.spaceHex ?? null, {
              split: e.metaKey || e.ctrlKey,
              originRect: rectFromEl(iconEl),
              sourceSpaceHex: space?.spaceHex ?? app.sourceSpaceHex ?? null,
            });
            props.onClose?.();
          }}
          onContextMenu={(e) => {
            if (props.mode !== "overlay") return;
            e.preventDefault();
            props.onToggleDockPin(pinSpec);
          }}
        >
          <span
            data-origin-icon="true"
            class="relative inline-flex items-center justify-center transition-transform duration-200 ease-[cubic-bezier(0.2,0,0,1)] group-hover:-translate-y-0.5 group-hover:scale-[1.06] group-active:scale-[0.95]"
          >
            <AppIcon
              appId={app.appId}
              iconDataUrl={app.iconDataUrl}
              size={props.mode === "mobile" ? 52 : 48}
            />
          </span>
          <span class="flex w-full items-center justify-center gap-1">
            <span class="truncate text-[0.7188rem] font-medium text-[var(--ui-ink)]">
              {resolveLocalizedText(app.name, locale(), app.appId)}
            </span>
          </span>
          <Show when={props.mode === "overlay" && isPinned()}>
            <span
              aria-hidden="true"
              class="-mt-0.5 h-[2.5px] w-3 rounded-full bg-[var(--ui-ink)]/20 transition-colors group-hover:bg-[var(--ui-primary)]/55"
            />
          </Show>
        </button>

        <Show when={props.mode === "overlay"}>
          <button
            type="button"
            data-testid={`drawer-pin-${space ? `${space.spaceHex.slice(0, 8)}-` : ""}${app.appId}`}
            class={cn(
              "absolute top-1 right-1 flex h-7 w-7 items-center justify-center rounded-lg border border-transparent transition-all",
              isPinned()
                ? "bg-[var(--ui-primary-container)] text-[var(--ui-on-primary-container)] opacity-0 group-hover:opacity-100 focus-visible:opacity-100"
                : "text-[var(--ui-muted)] opacity-0 group-hover:opacity-100 focus-visible:opacity-100 hover:bg-[var(--ui-surface)] hover:text-[var(--ui-ink)]",
            )}
            title={isPinned() ? props.dict.unpinFromDock : props.dict.pinToDock}
            aria-label={isPinned() ? props.dict.unpinFromDock : props.dict.pinToDock}
            onClick={(e) => {
              e.stopPropagation();
              props.onToggleDockPin(pinSpec);
            }}
          >
            <Show when={isPinned()} fallback={<PinIcon size={12} />}>
              <PinOffIcon size={12} />
            </Show>
          </button>
        </Show>
      </div>
    );
  }

  function renderDrawerBody() {
    return (
      <>
      {/* Search + Context Filter Pills */}
      <div class="shrink-0 space-y-2.5 border-b border-[var(--ui-border)] px-4 pt-3 pb-2.5">
        <div class="flex items-center gap-2 rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface-low)] px-3 py-1.5 focus-within:border-[var(--ui-primary)]">
          <SearchIcon size={15} class="shrink-0 text-[var(--ui-muted)]" />
          <input
            ref={(el) => {
              searchInputRef = el;
            }}
            type="text"
            data-testid="drawer-search-input"
            value={query()}
            placeholder={props.dict.drawerSearchPlaceholder}
            class="min-w-0 flex-1 bg-transparent text-[0.8125rem] text-[var(--ui-ink)] outline-none placeholder:text-[var(--ui-muted)]"
            onInput={(e) => setQuery(e.currentTarget.value)}
          />
          <Show when={query().length > 0}>
            <button
              type="button"
              class="flex h-5 w-5 items-center justify-center rounded text-[var(--ui-muted)] hover:bg-[var(--ui-surface-high)] hover:text-[var(--ui-ink)]"
              aria-label={props.dict.close}
              onClick={() => setQuery("")}
            >
              <XIcon size={12} />
            </button>
          </Show>
        </div>

        <Show when={hasAnyCustomSpaceApps()}>
          <div
            role="tablist"
            aria-label={props.dict.spaces}
            class="flex items-center gap-1.5 overflow-x-auto pb-0.5 [scrollbar-width:none] [&::-webkit-scrollbar]:hidden"
          >
            <button
              type="button"
              role="tab"
              aria-selected={contextFilter() === "all"}
              data-testid="drawer-filter-all"
              class={cn(
                "shrink-0 rounded-full px-2.5 py-1 text-[0.7188rem] font-medium transition-colors",
                contextFilter() === "all"
                  ? "bg-[var(--ui-primary-container)] text-[var(--ui-on-primary-container)]"
                  : "bg-[var(--ui-surface-low)] text-[var(--ui-muted)] hover:bg-[var(--ui-surface-high)] hover:text-[var(--ui-ink)]",
              )}
              onClick={() => setContextFilter("all")}
            >
              {props.dict.filterAll}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={contextFilter() === "global"}
              data-testid="drawer-filter-global"
              class={cn(
                "shrink-0 rounded-full px-2.5 py-1 text-[0.7188rem] font-medium transition-colors",
                contextFilter() === "global"
                  ? "bg-[var(--ui-primary-container)] text-[var(--ui-on-primary-container)]"
                  : "bg-[var(--ui-surface-low)] text-[var(--ui-muted)] hover:bg-[var(--ui-surface-high)] hover:text-[var(--ui-ink)]",
              )}
              onClick={() => setContextFilter("global")}
            >
              {props.dict.systemGlobalGroup}
            </button>
            <For each={spacesWithScopedApps().filter((e) => e.apps.length > 0)}>
              {({ space }) => (
                <button
                  type="button"
                  role="tab"
                  aria-selected={contextFilter() === space.spaceHex}
                  data-testid={`drawer-filter-space-${space.spaceHex.slice(0, 8)}`}
                  class={cn(
                    "flex shrink-0 items-center gap-1 rounded-full px-2.5 py-1 text-[0.7188rem] font-medium transition-colors",
                    contextFilter() === space.spaceHex
                      ? "bg-[var(--ui-primary-container)] text-[var(--ui-on-primary-container)]"
                      : "bg-[var(--ui-surface-low)] text-[var(--ui-muted)] hover:bg-[var(--ui-surface-high)] hover:text-[var(--ui-ink)]",
                  )}
                  onClick={() => setContextFilter(space.spaceHex)}
                >
                  <span class="max-w-[120px] truncate">{space.name}</span>
                </button>
              )}
            </For>
          </div>
        </Show>
      </div>

      {/* Grouped App Sections */}
      <div class="flex-1 space-y-5 overflow-y-auto px-4 py-3.5">
        {/* Running chips on Mobile Home */}
        <Show
          when={
            props.mode === "mobile" &&
            !query().trim() &&
            (props.runningInstances?.length ?? 0) > 0
          }
        >
          <section class="space-y-1.5">
            <div class="text-[0.6563rem] font-bold tracking-[0.06em] text-[var(--ui-muted)] uppercase">
              {props.dict.runningTasks}
            </div>
            <div class="flex items-center gap-2 overflow-x-auto pb-0.5 [scrollbar-width:none] [&::-webkit-scrollbar]:hidden">
              <For each={props.runningInstances ?? []}>
                {(inst) => {
                  const sp = () =>
                    inst.domainKind === "space"
                      ? spacesByHex().get(inst.domainId.toLowerCase())
                      : undefined;
                  return (
                    <div class="flex shrink-0 items-center gap-1 rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface)] pr-1 shadow-[var(--ui-shadow-xs)]">
                      <button
                        type="button"
                        class="flex items-center gap-1.5 py-1.5 pl-2.5 pr-1 text-left text-xs font-medium text-[var(--ui-ink)]"
                        onClick={() => props.onFocusInstance?.(inst)}
                      >
                        <AppIcon appId={inst.appId} iconDataUrl={inst.iconDataUrl} size={15} />
                        <span class="max-w-[110px] truncate">
                          {resolveInstanceTitle(inst, locale())}
                        </span>
                        <Show when={sp()}>
                          {(s) => (
                            <span class="max-w-[72px] truncate rounded bg-[var(--ui-surface-high)] px-1.5 py-0.5 text-[0.625rem] text-[var(--ui-muted)]">
                              {s().name}
                            </span>
                          )}
                        </Show>
                      </button>
                      <button
                        type="button"
                        class="flex h-6 w-6 items-center justify-center rounded-lg text-[var(--ui-muted)] hover:bg-[var(--ui-surface-high)] hover:text-[var(--ui-ink)]"
                        aria-label={props.dict.close}
                        onClick={() => props.onCloseInstance?.(inst.instanceId)}
                      >
                        <XIcon size={12} />
                      </button>
                    </div>
                  );
                }}
              </For>
            </div>
          </section>
        </Show>

        {/* Group 1: System & Global Apps */}
        <Show when={filteredGlobalApps().length > 0}>
          <section data-testid="drawer-section-global" class="space-y-2">
            <div class="flex items-center justify-between gap-2">
              <div class="flex items-center gap-2">
                <span class="text-[0.6875rem] font-bold tracking-[0.06em] text-[var(--ui-muted)] uppercase">
                  {props.dict.systemGlobalGroup}
                </span>
                <span class="rounded-full bg-[var(--ui-surface-high)] px-1.5 py-0.5 text-[0.625rem] font-medium text-[var(--ui-muted)]">
                  {props.dict.systemGlobalBadge}
                </span>
              </div>
            </div>
            <div class="grid grid-cols-2 gap-1.5 min-[260px]:grid-cols-3 min-[340px]:grid-cols-4 sm:grid-cols-5 md:grid-cols-6 lg:grid-cols-7">
              <For each={filteredGlobalApps()}>{(app) => renderAppTile(app, null)}</For>
            </div>
          </section>
        </Show>

        {/* Group 2+: Per-Space Context Sections */}
        <For each={filteredSpaceSections()}>
          {(section) => {
            const expanded = () => isSectionExpanded(section.space.spaceHex, section.index);
            const isEditing = () => editingSpaceHex() === section.space.spaceHex;
            return (
              <section
                data-testid={`drawer-section-space-${section.space.spaceHex.slice(0, 8)}`}
                data-space-name={section.space.name}
                class="space-y-2"
              >
                <div class="flex items-center justify-between gap-2">
                  <button
                    type="button"
                    class="flex min-w-0 items-center gap-2 rounded-lg py-0.5 pr-1 text-left transition-colors hover:text-[var(--ui-ink)]"
                    onClick={() => toggleSection(section.space.spaceHex)}
                  >
                    <span class="flex h-5 w-5 shrink-0 items-center justify-center rounded-md bg-[var(--ui-surface-high)] text-[0.6563rem] font-bold text-[var(--ui-ink)]">
                      {spaceMonogram(section.space.name)}
                    </span>
                    <span class="truncate text-[0.7813rem] font-semibold text-[var(--ui-ink)]">
                      {section.space.name}
                    </span>
                    {renderTrustPill(section.space)}
                    <span class="inline-flex text-[var(--ui-muted)]">
                      <ChevronRightIcon
                        size={13}
                        class={cn(
                          "transition-transform duration-150",
                          expanded() && "rotate-90",
                        )}
                      />
                    </span>
                  </button>

                  <Show when={props.mode === "overlay"}>
                    <div class="flex shrink-0 items-center gap-0.5">
                      <Show when={section.index > 0}>
                        <button
                          type="button"
                          class="rounded-md px-1.5 py-0.5 text-[0.6875rem] text-[var(--ui-muted)] hover:bg-[var(--ui-surface-high)] hover:text-[var(--ui-ink)]"
                          title={props.dict.moveSpaceUp}
                          aria-label={props.dict.moveSpaceUp}
                          onClick={() => props.onMoveSpace(section.space.spaceHex, -1)}
                        >
                          ↑
                        </button>
                      </Show>
                      <Show when={section.index < props.spaces.length - 1}>
                        <button
                          type="button"
                          class="rounded-md px-1.5 py-0.5 text-[0.6875rem] text-[var(--ui-muted)] hover:bg-[var(--ui-surface-high)] hover:text-[var(--ui-ink)]"
                          title={props.dict.moveSpaceDown}
                          aria-label={props.dict.moveSpaceDown}
                          onClick={() => props.onMoveSpace(section.space.spaceHex, 1)}
                        >
                          ↓
                        </button>
                      </Show>
                      <button
                        type="button"
                        class="rounded-md px-1.5 py-0.5 text-[0.6875rem] text-[var(--ui-muted)] hover:bg-[var(--ui-surface-high)] hover:text-[var(--ui-ink)]"
                        title={props.dict.renameSpaceAlias}
                        onClick={() => {
                          if (isEditing()) {
                            setEditingSpaceHex(null);
                          } else {
                            setAliasDraft(section.space.name);
                            setEditingSpaceHex(section.space.spaceHex);
                          }
                        }}
                      >
                        {props.dict.renameSpaceAlias}
                      </button>
                    </div>
                  </Show>
                </div>

                <Show when={isEditing()}>
                  <form
                    class="ns-anim-slide-down flex items-center gap-1.5 rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface-low)] p-1.5"
                    onSubmit={(e) => {
                      e.preventDefault();
                      props.onSetSpaceAlias(
                        section.space.spaceHex,
                        aliasDraft().trim() || null,
                      );
                      setEditingSpaceHex(null);
                    }}
                  >
                    <input
                      ref={(el) => queueMicrotask(() => el.focus())}
                      type="text"
                      value={aliasDraft()}
                      placeholder={props.dict.spaceAliasPlaceholder}
                      onInput={(e) => setAliasDraft(e.currentTarget.value)}
                      class="min-w-0 flex-1 bg-transparent px-1.5 text-xs text-[var(--ui-ink)] outline-none"
                    />
                    <Show
                      when={props.aliasedSpaceHexes.has(section.space.spaceHex.toLowerCase())}
                    >
                      <button
                        type="button"
                        class="rounded-lg px-2 py-1 text-[0.6875rem] text-[var(--ui-muted)] hover:bg-[var(--ui-surface-high)]"
                        onClick={() => {
                          props.onSetSpaceAlias(section.space.spaceHex, null);
                          setEditingSpaceHex(null);
                        }}
                      >
                        {props.dict.clearSpaceAlias}
                      </button>
                    </Show>
                    <button
                      type="submit"
                      class="rounded-lg bg-[var(--ui-primary)] px-2.5 py-1 text-[0.6875rem] font-semibold text-[var(--ui-on-primary,#fff)]"
                    >
                      {props.dict.save}
                    </button>
                  </form>
                </Show>

                <Show when={expanded()}>
                  <div class="ns-anim-slide-down space-y-2">
                    <div class="flex flex-wrap items-center gap-1.5">
                      <For
                        each={[
                          quickSpaceLaunchApps().files,
                          quickSpaceLaunchApps().chat,
                          section.space.isPersonal ? null : quickSpaceLaunchApps().members,
                        ].filter((a): a is PackageSummary => a !== null)}
                      >
                        {(app) => (
                          <button
                            type="button"
                            data-testid={`drawer-space-open-${section.space.spaceHex.slice(0, 8)}-${app.appId}`}
                            class="inline-flex items-center gap-1.5 rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface-low)] px-2.5 py-1.5 text-[0.7188rem] font-medium text-[var(--ui-ink)] transition-colors hover:bg-[var(--ui-surface-high)]"
                            onClick={(e) => {
                              props.onLaunchApp(app.appId, section.space.spaceHex, {
                                split: e.metaKey || e.ctrlKey,
                                originRect: rectFromEl(e.currentTarget),
                              });
                              props.onClose?.();
                            }}
                          >
                            <AppIcon appId={app.appId} iconDataUrl={app.iconDataUrl} size={15} />
                            <span>{resolveLocalizedText(app.name, locale(), app.appId)}</span>
                          </button>
                        )}
                      </For>
                    </div>
                    <Show when={section.apps.length > 0}>
                      <div class="grid grid-cols-2 gap-1.5 min-[260px]:grid-cols-3 min-[340px]:grid-cols-4 sm:grid-cols-5 md:grid-cols-6 lg:grid-cols-7">
                        <For each={section.apps}>
                          {(app) => renderAppTile(app, section.space)}
                        </For>
                      </div>
                    </Show>
                  </div>
                </Show>
              </section>
            );
          }}
        </For>

        <Show when={!hasAnyResults()}>
          <div class="py-10 text-center text-xs text-[var(--ui-muted)]">
            {props.dict.noResults}
          </div>
        </Show>
      </div>
      </>
    );
  }

  return (
    <Show when={props.mode === "mobile" || props.open || overlayMounted()}>
      <Show
        when={props.mode === "overlay"}
        fallback={
          <div
            data-testid="mobile-app-home"
            class="wb-chrome relative flex h-full w-full flex-col overflow-hidden"
          >
            <div
              class={cn(
                "flex h-full w-full flex-col overflow-hidden transition-transform duration-300 ease-[cubic-bezier(0.22,1,0.36,1)]",
                props.receded ? "scale-[0.975]" : "scale-100",
              )}
            >
              <header class="flex h-12 shrink-0 items-center justify-between gap-2 border-b border-[var(--ui-border)] px-4">
                <span class="text-[0.9375rem] font-semibold text-[var(--ui-ink)]">
                  {props.dict.apps}
                </span>
                <div class="flex shrink-0 items-center gap-0.5">
                  <button
                    type="button"
                    data-testid="host-action-accounts"
                    class="flex h-8 w-8 items-center justify-center rounded-lg text-[var(--ui-muted)] hover:bg-[var(--ui-surface-high)] hover:text-[var(--ui-ink)]"
                    title={props.dict.accounts}
                    aria-label={props.dict.accounts}
                    onClick={() => props.onHostAction?.("accounts")}
                  >
                    <UserIcon size={16} />
                  </button>
                </div>
              </header>
              {renderDrawerBody()}
            </div>
            <div
              aria-hidden="true"
              class={cn(
                "pointer-events-none absolute inset-0 bg-black/[0.06] transition-opacity duration-300 ease-[cubic-bezier(0.22,1,0.36,1)] dark:bg-black/25",
                props.receded ? "opacity-100" : "opacity-0",
              )}
            />
          </div>
        }
      >
        <div
          data-testid="app-drawer-overlay"
          data-closed={overlayExiting() ? "" : undefined}
          class={cn(
            "wb-overlay-backdrop ns-anim-scrim !items-center !pt-0 p-4",
            overlayExiting() && "pointer-events-none",
          )}
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) props.onClose?.();
          }}
        >
          <div
            data-closed={overlayExiting() ? "" : undefined}
            class="wb-surface-card ns-anim-dialog flex max-h-[min(82dvh,47.5rem)] w-[min(92vw,52.5rem)] flex-col overflow-hidden rounded-2xl border shadow-2xl"
          >
            <div class="flex items-center justify-between gap-2 border-b border-[var(--ui-border)] px-4 py-2.5">
              <span class="text-[0.875rem] font-semibold text-[var(--ui-ink)]">
                {props.dict.appDrawer}
              </span>
              <button
                type="button"
                class="flex h-8 w-8 items-center justify-center rounded-lg text-[var(--ui-muted)] transition-colors hover:bg-[var(--ui-surface-high)] hover:text-[var(--ui-ink)]"
                aria-label={props.dict.close}
                onClick={() => props.onClose?.()}
              >
                <XIcon size={16} />
              </button>
            </div>
            {renderDrawerBody()}
          </div>
        </div>
      </Show>
    </Show>
  );
}

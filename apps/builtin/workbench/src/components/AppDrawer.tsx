import { For, Show, createEffect, createMemo, createSignal, onCleanup } from "solid-js";
import {
  allLocalizedTextValues,
  resolveLocalizedText,
  type HostSecurityAction,
  type InstanceRecord,
  type PackageSummary,
  type SpaceStatusSummary,
} from "@noosalt/sdk";
import { useLocale } from "@noosalt/sdk-solid";
import {
  AppIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  LockIcon,
  PinIcon,
  PinOffIcon,
  PlusIcon,
  SearchIcon,
  ShieldPlusIcon,
  UserIcon,
  UsersIcon,
  XIcon,
  cn,
  matchFuzzyFields,
} from "@noosalt/ui";
import type { WorkbenchDict } from "../locales";
import { dockPinKey, type DockPinSpec } from "../storage/workbenchPrefs";

export interface AppDrawerProps {
  mode: "overlay" | "mobile";
  open: boolean;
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
    opts?: { split?: boolean; pin?: boolean },
  ) => void;
  onToggleDockPin: (pin: DockPinSpec) => void;
  onMoveSpace: (spaceHex: string, delta: -1 | 1) => void;
  onSetSpaceAlias: (spaceHex: string, alias: string | null) => void;
  onFocusInstance?: (inst: InstanceRecord) => void;
  onCloseInstance?: (instanceId: string) => void;
  onHostAction?: (action: HostSecurityAction) => void;
  onClose?: () => void;
}

type ContextFilter = "all" | "global" | string;

function spaceMonogram(name: string): string {
  const trimmed = name.trim();
  return trimmed.length > 0 ? trimmed.slice(0, 1).toUpperCase() : "S";
}

function isLaunchableSpaceApp(pkg: PackageSummary, space: SpaceStatusSummary): boolean {
  if (pkg.appId === "com.noosalt.workbench") return false;
  if (pkg.scope === "home") return false;
  if (space.isPersonal && pkg.appId === "com.noosalt.members") return false;
  return true;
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
  let searchInputRef: HTMLInputElement | undefined;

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
      for (const pkg of props.spaceAppsByDomain[space.spaceHex] ?? []) {
        if (!isLaunchableSpaceApp(pkg, space) || seen.has(pkg.appId)) continue;
        seen.add(pkg.appId);
        rawApps.push(pkg);
      }
      if (rawApps.length > 0) {
        out.push({ space, apps: rawApps, index });
      }
    });
    return out;
  });

  const filteredSpaceSections = createMemo(() => {
    const filter = contextFilter();
    if (filter === "global") return [];
    const q = query().trim();
    const out: Array<{ space: SpaceStatusSummary; apps: PackageSummary[]; index: number }> = [];
    for (const entry of spacesWithScopedApps()) {
      const { space, apps: rawApps, index } = entry;
      if (filter !== "all" && filter !== space.spaceHex) continue;
      const apps = q
        ? rawApps.filter(
            (app) =>
              matchFuzzyFields(q, [
                ...allLocalizedTextValues(app.name).map((text) => ({ text, weight: 20 })),
                { text: space.name, weight: 12 },
                { text: app.appId, weight: 4 },
              ]) !== null,
          )
        : rawApps;
      if (apps.length > 0) {
        out.push({ space, apps, index });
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
      filteredSpaceSections().some((s) => s.apps.length > 0),
  );

  function renderTrustPill(space: SpaceStatusSummary) {
    if (space.isPersonal) {
      return (
        <span class="inline-flex items-center gap-1 rounded-full bg-[var(--ns-primary-container)]/70 px-1.5 py-0.5 text-[10px] font-medium text-[var(--ns-on-primary-container)]">
          <LockIcon size={9} />
          <span>{props.dict.personalBadge}</span>
        </span>
      );
    }
    if (!space.canWrite) {
      return (
        <span class="inline-flex items-center gap-1 rounded-full bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-300">
          <LockIcon size={9} />
          <span>{props.dict.readOnlyBadge}</span>
        </span>
      );
    }
    return (
      <span class="inline-flex items-center gap-1 rounded-full bg-[var(--ns-surface-high)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--ns-muted)]">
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
          class="flex w-full flex-col items-center gap-1.5 rounded-2xl px-1.5 py-2.5 text-center transition-colors hover:bg-[var(--ns-surface-high)]/75 active:scale-[0.98]"
          onClick={(e) => {
            props.onLaunchApp(app.appId, space?.spaceHex ?? null, {
              split: e.metaKey || e.ctrlKey,
            });
            props.onClose?.();
          }}
          onContextMenu={(e) => {
            if (props.mode !== "overlay") return;
            e.preventDefault();
            props.onToggleDockPin(pinSpec);
          }}
        >
          <span class="relative inline-flex items-center justify-center transition-transform duration-200 ease-[cubic-bezier(0.2,0,0,1)] group-hover:scale-[1.06] group-active:scale-[0.95]">
            <AppIcon
              appId={app.appId}
              iconDataUrl={app.iconDataUrl}
              size={props.mode === "mobile" ? 50 : 46}
              class="shadow-[0_2px_8px_rgba(15,23,42,0.08)]"
            />
            <Show when={props.mode === "overlay" && isPinned()}>
              <span
                aria-hidden="true"
                class="absolute -top-0.5 -right-0.5 h-2.5 w-2.5 rounded-full bg-[var(--ns-primary)] ring-2 ring-[var(--ns-surface)]"
              />
            </Show>
          </span>
          <span class="w-full truncate text-[11.5px] font-medium text-[var(--ns-ink)]">
            {resolveLocalizedText(app.name, locale(), app.appId)}
          </span>
        </button>

        <Show when={props.mode === "overlay"}>
          <button
            type="button"
            data-testid={`drawer-pin-${space ? `${space.spaceHex.slice(0, 8)}-` : ""}${app.appId}`}
            class={cn(
              "absolute top-1 right-1 flex h-6 w-6 items-center justify-center rounded-lg border border-transparent transition-all",
              isPinned()
                ? "bg-[var(--ns-primary-container)] text-[var(--ns-on-primary-container)] opacity-0 group-hover:opacity-100 focus-visible:opacity-100"
                : "text-[var(--ns-muted)] opacity-0 group-hover:opacity-100 focus-visible:opacity-100 hover:bg-[var(--ns-surface)] hover:text-[var(--ns-ink)]",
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
      <div class="shrink-0 space-y-2.5 border-b border-[var(--ns-border)] px-4 pt-3 pb-2.5">
        <div class="flex items-center gap-2 rounded-xl border border-[var(--ns-border)] bg-[var(--ns-surface-low)] px-3 py-1.5 focus-within:border-[var(--ns-primary)]">
          <SearchIcon size={15} class="shrink-0 text-[var(--ns-muted)]" />
          <input
            ref={(el) => {
              searchInputRef = el;
            }}
            type="text"
            data-testid="drawer-search-input"
            value={query()}
            placeholder={props.dict.drawerSearchPlaceholder}
            class="min-w-0 flex-1 bg-transparent text-[13px] text-[var(--ns-ink)] outline-none placeholder:text-[var(--ns-muted)]"
            onInput={(e) => setQuery(e.currentTarget.value)}
          />
          <Show when={query().length > 0}>
            <button
              type="button"
              class="flex h-5 w-5 items-center justify-center rounded text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
              aria-label={props.dict.close}
              onClick={() => setQuery("")}
            >
              <XIcon size={12} />
            </button>
          </Show>
        </div>

        <Show when={spacesWithScopedApps().length > 0}>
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
                "shrink-0 rounded-full px-2.5 py-1 text-[11.5px] font-medium transition-colors",
                contextFilter() === "all"
                  ? "bg-[var(--ns-primary-container)] text-[var(--ns-on-primary-container)]"
                  : "bg-[var(--ns-surface-low)] text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]",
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
                "shrink-0 rounded-full px-2.5 py-1 text-[11.5px] font-medium transition-colors",
                contextFilter() === "global"
                  ? "bg-[var(--ns-primary-container)] text-[var(--ns-on-primary-container)]"
                  : "bg-[var(--ns-surface-low)] text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]",
              )}
              onClick={() => setContextFilter("global")}
            >
              {props.dict.systemGlobalGroup}
            </button>
            <For each={spacesWithScopedApps()}>
              {({ space }) => (
                <button
                  type="button"
                  role="tab"
                  aria-selected={contextFilter() === space.spaceHex}
                  data-testid={`drawer-filter-space-${space.spaceHex.slice(0, 8)}`}
                  class={cn(
                    "flex shrink-0 items-center gap-1 rounded-full px-2.5 py-1 text-[11.5px] font-medium transition-colors",
                    contextFilter() === space.spaceHex
                      ? "bg-[var(--ns-primary-container)] text-[var(--ns-on-primary-container)]"
                      : "bg-[var(--ns-surface-low)] text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]",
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
            <div class="text-[10.5px] font-bold tracking-[0.06em] text-[var(--ns-muted)] uppercase">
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
                    <div class="flex shrink-0 items-center gap-1 rounded-xl border border-[var(--ns-border)] bg-[var(--ns-surface)] pr-1 shadow-[var(--ns-shadow-xs)]">
                      <button
                        type="button"
                        class="flex items-center gap-1.5 py-1.5 pl-2.5 pr-1 text-left text-xs font-medium text-[var(--ns-ink)]"
                        onClick={() => props.onFocusInstance?.(inst)}
                      >
                        <AppIcon appId={inst.appId} iconDataUrl={inst.iconDataUrl} size={15} />
                        <span class="max-w-[110px] truncate">
                          {inst.activeTarget?.name ??
                            resolveLocalizedText(inst.name, locale(), inst.appId)}
                        </span>
                        <Show when={sp()}>
                          {(s) => (
                            <span class="max-w-[72px] truncate rounded bg-[var(--ns-surface-high)] px-1.5 py-0.5 text-[10px] text-[var(--ns-muted)]">
                              {s().name}
                            </span>
                          )}
                        </Show>
                      </button>
                      <button
                        type="button"
                        class="flex h-6 w-6 items-center justify-center rounded-lg text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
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
                <span class="text-[11px] font-bold tracking-[0.06em] text-[var(--ns-muted)] uppercase">
                  {props.dict.systemGlobalGroup}
                </span>
                <span class="rounded-full bg-[var(--ns-surface-high)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--ns-muted)]">
                  {props.dict.systemGlobalBadge}
                </span>
              </div>
            </div>
            <div class="grid grid-cols-2 gap-1.5 min-[260px]:grid-cols-3 min-[340px]:grid-cols-4 sm:grid-cols-5">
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
                    class="flex min-w-0 items-center gap-2 rounded-lg py-0.5 pr-1 text-left transition-colors hover:text-[var(--ns-ink)]"
                    onClick={() => toggleSection(section.space.spaceHex)}
                  >
                    <span class="flex h-5 w-5 shrink-0 items-center justify-center rounded-md bg-[var(--ns-surface-high)] text-[10.5px] font-bold text-[var(--ns-ink)]">
                      {spaceMonogram(section.space.name)}
                    </span>
                    <span class="truncate text-[12.5px] font-semibold text-[var(--ns-ink)]">
                      {section.space.name}
                    </span>
                    {renderTrustPill(section.space)}
                    <span class="text-[var(--ns-muted)]">
                      <Show when={expanded()} fallback={<ChevronRightIcon size={13} />}>
                        <ChevronDownIcon size={13} />
                      </Show>
                    </span>
                  </button>

                  <Show when={props.mode === "overlay"}>
                    <div class="flex shrink-0 items-center gap-0.5">
                      <Show when={section.index > 0}>
                        <button
                          type="button"
                          class="rounded-md px-1.5 py-0.5 text-[11px] text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
                          title={props.dict.moveSpaceUp}
                          onClick={() => props.onMoveSpace(section.space.spaceHex, -1)}
                        >
                          ↑
                        </button>
                      </Show>
                      <Show when={section.index < props.spaces.length - 1}>
                        <button
                          type="button"
                          class="rounded-md px-1.5 py-0.5 text-[11px] text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
                          title={props.dict.moveSpaceDown}
                          onClick={() => props.onMoveSpace(section.space.spaceHex, 1)}
                        >
                          ↓
                        </button>
                      </Show>
                      <button
                        type="button"
                        class="rounded-md px-1.5 py-0.5 text-[11px] text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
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
                    class="flex items-center gap-1.5 rounded-xl border border-[var(--ns-border)] bg-[var(--ns-surface-low)] p-1.5"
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
                      class="min-w-0 flex-1 bg-transparent px-1.5 text-xs text-[var(--ns-ink)] outline-none"
                    />
                    <Show
                      when={props.aliasedSpaceHexes.has(section.space.spaceHex.toLowerCase())}
                    >
                      <button
                        type="button"
                        class="rounded-lg px-2 py-1 text-[11px] text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)]"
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
                      class="rounded-lg bg-[var(--ns-primary)] px-2.5 py-1 text-[11px] font-semibold text-[var(--ns-on-primary,#fff)]"
                    >
                      {props.dict.save}
                    </button>
                  </form>
                </Show>

                <Show when={expanded()}>
                  <div class="grid grid-cols-2 gap-1.5 min-[260px]:grid-cols-3 min-[340px]:grid-cols-4 sm:grid-cols-5">
                    <For each={section.apps}>
                      {(app) => renderAppTile(app, section.space)}
                    </For>
                  </div>
                </Show>
              </section>
            );
          }}
        </For>

        <Show when={!hasAnyResults()}>
          <div class="py-10 text-center text-xs text-[var(--ns-muted)]">
            {props.dict.noResults}
          </div>
        </Show>
      </div>
      </>
    );
  }

  return (
    <Show when={props.mode === "mobile" || props.open}>
      <Show
        when={props.mode === "overlay"}
        fallback={
          <div
            data-testid="mobile-app-home"
            class="wb-chrome flex h-full w-full flex-col overflow-hidden"
          >
            <header class="flex h-12 shrink-0 items-center justify-between gap-2 border-b border-[var(--ns-border)] px-4">
              <span class="text-[15px] font-semibold text-[var(--ns-ink)]">
                {props.dict.apps}
              </span>
              <div class="flex shrink-0 items-center gap-0.5">
                <button
                  type="button"
                  data-testid="host-action-create-space"
                  class="flex h-8 w-8 items-center justify-center rounded-lg text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
                  title={props.dict.newSpace}
                  aria-label={props.dict.newSpace}
                  onClick={() => props.onHostAction?.("create_space")}
                >
                  <PlusIcon size={17} />
                </button>
                <button
                  type="button"
                  data-testid="host-action-join-space"
                  class="flex h-8 w-8 items-center justify-center rounded-lg text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
                  title={props.dict.joinSpace}
                  aria-label={props.dict.joinSpace}
                  onClick={() => props.onHostAction?.("join_space")}
                >
                  <ShieldPlusIcon size={16} />
                </button>
                <button
                  type="button"
                  data-testid="host-action-accounts"
                  class="flex h-8 w-8 items-center justify-center rounded-lg text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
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
        }
      >
        <div
          data-testid="app-drawer-overlay"
          class="wb-overlay-backdrop !items-center !pt-0 p-4"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) props.onClose?.();
          }}
        >
          <div
            class="wb-surface-card flex max-h-[min(82dvh,640px)] w-[min(92vw,600px)] flex-col overflow-hidden rounded-2xl border shadow-2xl"
          >
            <div class="flex items-center justify-between gap-2 border-b border-[var(--ns-border)] px-4 py-2.5">
              <span class="text-[13.5px] font-semibold text-[var(--ns-ink)]">
                {props.dict.appDrawer}
              </span>
              <div class="flex items-center gap-1">
                <button
                  type="button"
                  data-testid="host-action-create-space"
                  class="inline-flex h-7 items-center gap-1 rounded-lg px-2 text-xs font-medium text-[var(--ns-muted)] transition-colors hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
                  title={props.dict.newSpace}
                  aria-label={props.dict.newSpace}
                  onClick={() => {
                    props.onClose?.();
                    props.onHostAction?.("create_space");
                  }}
                >
                  <PlusIcon size={13} />
                  <span>{props.dict.newSpace}</span>
                </button>
                <button
                  type="button"
                  data-testid="host-action-join-space"
                  class="inline-flex h-7 items-center gap-1 rounded-lg px-2 text-xs font-medium text-[var(--ns-muted)] transition-colors hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
                  title={props.dict.joinSpace}
                  aria-label={props.dict.joinSpace}
                  onClick={() => {
                    props.onClose?.();
                    props.onHostAction?.("join_space");
                  }}
                >
                  <ShieldPlusIcon size={13} />
                  <span>{props.dict.joinSpace}</span>
                </button>
                <button
                  type="button"
                  class="flex h-7 w-7 items-center justify-center rounded-lg text-[var(--ns-muted)] transition-colors hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
                  aria-label={props.dict.close}
                  onClick={() => props.onClose?.()}
                >
                  <XIcon size={15} />
                </button>
              </div>
            </div>
            {renderDrawerBody()}
          </div>
        </div>
      </Show>
    </Show>
  );
}

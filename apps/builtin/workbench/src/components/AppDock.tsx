import { For, Show, batch, createEffect, createMemo, createSignal, onCleanup } from "solid-js";
import {
  resolveLocalizedText,
  type HostSecurityAction,
  type InstanceRecord,
  type PackageSummary,
  type SpaceStatusSummary,
} from "@spacekernel/sdk";
import { useLocale } from "@spacekernel/sdk-solid";
import {
  AppIcon,
  LayoutGridIcon,
  MemberAvatar,
  PanelRightCloseIcon,
  PanelRightOpenIcon,
  PinIcon,
  PinOffIcon,
  SearchIcon,
  UserIcon,
  XIcon,
  resolveAppAccent,
} from "@spacekernel/ui";
import type { Rect, SurfaceId } from "../layout/types";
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

export interface AppDockProps {
  dict: WorkbenchDict;
  pinnedApps: DockPinSpec[];
  globalApps: PackageSummary[];
  spaceAppsByDomain: Record<string, PackageSummary[]>;
  spacesByHex: ReadonlyMap<string, SpaceStatusSummary>;
  runningInstances: InstanceRecord[];
  activeSurfaceId: SurfaceId | null;
  drawerOpen: boolean;
  pinnedPaneCount: number;
  pinnedPaneOpen: boolean;
  menuOpen?: boolean;
  selfUserHex?: string | null;
  selfDisplayName?: string | null;
  selfAvatarUrl?: string | null;
  onToggleDrawer: () => void;
  onOpenQuickSwitcher: () => void;
  onActivatePin: (pin: DockPinSpec, originRect?: Rect) => void;
  onFocusInstance: (inst: InstanceRecord, originRect?: Rect) => void;
  onPinToDock: (pin: DockPinSpec) => void;
  onUnpinFromDock: (pin: DockPinSpec) => void;
  onMoveDockPin: (pin: DockPinSpec, delta: -1 | 1) => void;
  onPinSurfaceToPane: (surfaceId: SurfaceId) => void;
  onCloseSurface: (surfaceId: SurfaceId) => void;
  onTogglePinnedPane: () => void;
  onMenuOpenChange?: (open: boolean) => void;
  onHostAction: (action: HostSecurityAction) => void;
}

type DockMenuTarget =
  | { kind: "pinned"; pin: DockPinSpec; index: number; inst: InstanceRecord | null }
  | { kind: "running"; inst: InstanceRecord; pin: DockPinSpec };

interface ActiveTrackState {
  visible: boolean;
  centerY: number;
  accent: string;
  animate: boolean;
}

function spaceMonogram(name: string): string {
  const trimmed = name.trim();
  return trimmed.length > 0 ? trimmed.slice(0, 1).toUpperCase() : "S";
}

function instancePinSpec(inst: InstanceRecord): DockPinSpec {
  return {
    appId: inst.appId,
    spaceHex: inst.domainKind === "space" ? inst.domainId.toLowerCase() : null,
  };
}

/**
 * Vertical App Dock on the far-left edge with gliding accent indicator,
 * concentric frosted plinth for the focused app, and subtle live embers for running apps.
 */
const MOD_KEY =
  typeof navigator !== "undefined" &&
  /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent)
    ? "⌘"
    : "Ctrl+";

export function AppDock(props: AppDockProps) {
  const locale = useLocale();
  const [menuTarget, setMenuTarget] = createSignal<DockMenuTarget | null>(null);
  const [menuY, setMenuY] = createSignal(16);
  const [activeTrack, setActiveTrack] = createSignal<ActiveTrackState>({
    visible: false,
    centerY: 0,
    accent: "#2563EB",
    animate: false,
  });
  let navRef: HTMLElement | undefined;

  function closeMenu() {
    if (menuTarget() === null) return;
    setMenuTarget(null);
    props.onMenuOpenChange?.(false);
  }

  createEffect(() => {
    if (props.menuOpen === false && menuTarget() !== null) {
      setMenuTarget(null);
    }
  });

  onCleanup(() => {
    if (menuTarget() !== null) {
      props.onMenuOpenChange?.(false);
    }
  });

  createEffect(() => {
    if (menuTarget() === null) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") closeMenu();
    };
    window.addEventListener("keydown", onKey);
    onCleanup(() => window.removeEventListener("keydown", onKey));
  });

  const packageLookup = createMemo(() => {
    const map = new Map<string, PackageSummary>();
    for (const pkg of props.globalApps) {
      map.set(pkg.appId, pkg);
    }
    for (const list of Object.values(props.spaceAppsByDomain)) {
      for (const pkg of list) {
        if (!map.has(pkg.appId)) map.set(pkg.appId, pkg);
      }
    }
    return map;
  });

  const visiblePins = createMemo(() =>
    props.pinnedApps.filter(
      (pin) => pin.spaceHex === null || props.spacesByHex.has(pin.spaceHex),
    ),
  );

  const pinnedKeySet = createMemo(() => {
    const set = new Set<string>();
    for (const pin of visiblePins()) {
      set.add(dockPinKey(pin));
    }
    return set;
  });

  const matchingInstanceForPin = (pin: DockPinSpec): InstanceRecord | null => {
    const key = dockPinKey(pin);
    const active = props.runningInstances.find(
      (inst) =>
        inst.surfaceId === props.activeSurfaceId &&
        dockPinKey(instancePinSpec(inst)) === key,
    );
    if (active) return active;
    return (
      props.runningInstances.find(
        (inst) => dockPinKey(instancePinSpec(inst)) === key,
      ) ?? null
    );
  };

  const runningNonPinned = createMemo(() => {
    const pins = pinnedKeySet();
    const seenKeys = new Set<string>();
    const out: InstanceRecord[] = [];
    for (const inst of props.runningInstances) {
      const spec = instancePinSpec(inst);
      const key = dockPinKey(spec);
      if (pins.has(key)) continue;
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);
      out.push(inst);
    }
    return out;
  });

  function syncActiveTrack() {
    const nav = navRef;
    if (!nav) return;
    const activeRow = nav.querySelector<HTMLElement>('[data-dock-row-active="true"]');
    if (!activeRow) {
      setActiveTrack((prev) => (prev.visible ? { ...prev, visible: false } : prev));
      return;
    }
    const centerY = activeRow.offsetTop + activeRow.offsetHeight / 2;
    const accent = activeRow.dataset.appAccent || "#2563EB";
    setActiveTrack((prev) => ({
      visible: true,
      centerY,
      accent,
      animate: prev.visible,
    }));
  }

  createEffect(() => {
    // Subscribe to dock membership & active surface changes so the gliding pill stays exact.
    void props.activeSurfaceId;
    void visiblePins();
    void runningNonPinned();
    const raf = window.requestAnimationFrame(syncActiveTrack);
    onCleanup(() => window.cancelAnimationFrame(raf));
  });

  createEffect(() => {
    const nav = navRef;
    if (!nav || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => syncActiveTrack());
    ro.observe(nav);
    onCleanup(() => ro.disconnect());
  });

  function labelForPin(pin: DockPinSpec): string {
    const pkg = packageLookup().get(pin.appId);
    const appName = pkg
      ? resolveLocalizedText(pkg.name, locale(), pin.appId)
      : (pin.appId.split(".").pop() ?? pin.appId);
    if (!pin.spaceHex) return appName;
    const space = props.spacesByHex.get(pin.spaceHex);
    return space ? `${appName} · ${space.name}` : appName;
  }

  function openMenuFor(ev: MouseEvent, target: DockMenuTarget) {
    ev.preventDefault();
    (ev.currentTarget as HTMLElement | null)?.focus({ preventScroll: true });
    const rect = (ev.currentTarget as HTMLElement).getBoundingClientRect();
    batch(() => {
      setMenuY(Math.max(12, Math.min(window.innerHeight - 210, Math.round(rect.top))));
      props.onMenuOpenChange?.(true);
      setMenuTarget(target);
    });
  }

  return (
    <aside
      data-testid="workbench-dock"
      class="wb-rail flex h-full w-[3.75rem] shrink-0 flex-col items-center border-r py-2.5 max-[960px]:w-[3.25rem]"
    >
      {/* Top: App Drawer + Quick Switcher */}
      <div class="flex w-full flex-col items-center gap-1 pb-1.5">
        <button
          type="button"
          data-testid="dock-launcher-btn"
          data-active={props.drawerOpen ? "true" : "false"}
          aria-pressed={props.drawerOpen}
          class="wb-dock-util-btn"
          title={props.dict.appDrawer}
          aria-label={props.dict.appDrawer}
          onClick={props.onToggleDrawer}
        >
          <LayoutGridIcon size={17} />
        </button>

        <button
          type="button"
          data-testid="open-quick-switcher"
          class="wb-dock-util-btn"
          title={`${props.dict.quickSwitcher} (${MOD_KEY}K)`}
          aria-label={props.dict.quickSwitcher}
          onClick={props.onOpenQuickSwitcher}
        >
          <SearchIcon size={16} />
        </button>
      </div>

      <div class="wb-rail-divider my-1 shrink-0" />

      {/* Middle: Pinned Apps + Running Non-Pinned Apps */}
      <nav
        ref={(el) => {
          navRef = el;
        }}
        aria-label={props.dict.apps}
        class="wb-dock-nav relative flex min-h-0 w-full flex-1 flex-col items-center gap-0.5 overflow-x-hidden overflow-y-auto py-1 [scrollbar-width:none] [&::-webkit-scrollbar]:hidden"
      >
        {/* Gliding active ambient aura + precision luminous edge capsule */}
        <span
          aria-hidden="true"
          class="wb-dock-active-aura"
          data-visible={activeTrack().visible ? "true" : "false"}
          data-animate={activeTrack().animate ? "true" : "false"}
          style={{
            "--wb-active-accent": activeTrack().accent,
            transform: `translate3d(0, ${activeTrack().centerY}px, 0) translateY(-50%)`,
          }}
        />
        <span
          aria-hidden="true"
          class="wb-dock-active-pill"
          data-visible={activeTrack().visible ? "true" : "false"}
          data-animate={activeTrack().animate ? "true" : "false"}
          style={{
            "--wb-active-accent": activeTrack().accent,
            transform: `translate3d(0, ${activeTrack().centerY}px, 0) translateY(-50%)`,
          }}
        />

        <For each={visiblePins()}>
          {(pin, idx) => {
            const inst = () => matchingInstanceForPin(pin);
            const isActive = () => {
              const cur = inst();
              return Boolean(cur && cur.surfaceId === props.activeSurfaceId);
            };
            const isRunning = () => inst() !== null;
            const space = () => (pin.spaceHex ? props.spacesByHex.get(pin.spaceHex) : undefined);
            const pkg = () => packageLookup().get(pin.appId);
            const accent = () => resolveAppAccent(pin.appId);
            const testId = () =>
              pin.spaceHex
                ? `dock-app-${pin.appId}-${pin.spaceHex.slice(0, 8)}`
                : `dock-app-${pin.appId}`;
            return (
              <div
                class="wb-dock-row group"
                data-dock-row-active={isActive() ? "true" : "false"}
                data-app-accent={accent()}
                style={{ "--wb-app-accent": accent() }}
              >
                <span
                  aria-hidden="true"
                  class="wb-dock-pip"
                  data-state={isActive() ? "active" : isRunning() ? "running" : "idle"}
                />
                <button
                  type="button"
                  data-testid={testId()}
                  data-dock-pin-key={dockPinKey(pin)}
                  data-dock-surface-id={inst()?.surfaceId ?? ""}
                  data-active={isActive() ? "true" : "false"}
                  data-running={isRunning() ? "true" : "false"}
                  class="wb-dock-btn"
                  title={labelForPin(pin)}
                  aria-label={labelForPin(pin)}
                  onClick={(e) => props.onActivatePin(pin, rectFromEl(e.currentTarget))}
                  onContextMenu={(e) =>
                    openMenuFor(e, {
                      kind: "pinned",
                      pin,
                      index: idx(),
                      inst: inst(),
                    })
                  }
                >
                  <span class="wb-dock-icon-wrap">
                    <AppIcon
                      appId={pin.appId}
                      iconDataUrl={inst()?.iconDataUrl ?? pkg()?.iconDataUrl}
                      size={32}
                      radius={8}
                    />
                    <Show when={space()}>
                      {(sp) => (
                        <span
                          aria-hidden="true"
                          class="wb-dock-space-badge"
                          data-active={isActive() ? "true" : "false"}
                        >
                          {spaceMonogram(sp().name)}
                        </span>
                      )}
                    </Show>
                  </span>
                </button>
              </div>
            );
          }}
        </For>

        <Show when={runningNonPinned().length > 0}>
          <div class="wb-rail-divider my-1.5 shrink-0" />
          <For each={runningNonPinned()}>
            {(inst) => {
              const isActive = () => props.activeSurfaceId === inst.surfaceId;
              const accent = () => resolveAppAccent(inst.appId);
              const space = () =>
                inst.domainKind === "space"
                  ? props.spacesByHex.get(inst.domainId.toLowerCase())
                  : undefined;
              const label = () => {
                const base = resolveInstanceTitle(inst, locale());
                const sp = space();
                return sp ? `${base} · ${sp.name}` : base;
              };
              return (
                <div
                  class="wb-dock-row group"
                  data-dock-row-active={isActive() ? "true" : "false"}
                  data-app-accent={accent()}
                  style={{ "--wb-app-accent": accent() }}
                >
                  <span
                    aria-hidden="true"
                    class="wb-dock-pip"
                    data-state={isActive() ? "active" : "running"}
                  />
                  <button
                    type="button"
                    data-testid={`dock-running-${inst.appId}`}
                    data-dock-surface-id={inst.surfaceId}
                    data-active={isActive() ? "true" : "false"}
                    data-running="true"
                    class="wb-dock-btn"
                    title={label()}
                    aria-label={label()}
                    onClick={(e) => props.onFocusInstance(inst, rectFromEl(e.currentTarget))}
                    onContextMenu={(e) =>
                      openMenuFor(e, {
                        kind: "running",
                        inst,
                        pin: instancePinSpec(inst),
                      })
                    }
                  >
                    <span class="wb-dock-icon-wrap">
                      <AppIcon
                        appId={inst.appId}
                        iconDataUrl={inst.iconDataUrl}
                        size={32}
                        radius={8}
                      />
                      <Show when={space()}>
                        {(sp) => (
                          <span
                            aria-hidden="true"
                            class="wb-dock-space-badge"
                            data-active={isActive() ? "true" : "false"}
                          >
                            {spaceMonogram(sp().name)}
                          </span>
                        )}
                      </Show>
                    </span>
                  </button>
                </div>
              );
            }}
          </For>
        </Show>
      </nav>

      {/* Bottom: Pinned Pane toggle + Trusted Account Switcher */}
      <div class="wb-rail-divider my-1 shrink-0" />
      <div class="flex w-full flex-col items-center gap-1.5 pt-1">
        <Show when={props.pinnedPaneCount > 0}>
          <button
            type="button"
            data-testid="toggle-pinned-pane"
            data-active={props.pinnedPaneOpen ? "true" : "false"}
            class="wb-dock-util-btn relative"
            title={
              props.pinnedPaneOpen ? props.dict.collapsePinnedPane : props.dict.showPinnedPane
            }
            aria-label={
              props.pinnedPaneOpen ? props.dict.collapsePinnedPane : props.dict.showPinnedPane
            }
            onClick={props.onTogglePinnedPane}
          >
            <Show when={props.pinnedPaneOpen} fallback={<PanelRightOpenIcon size={16} />}>
              <PanelRightCloseIcon size={16} />
            </Show>
            <Show when={!props.pinnedPaneOpen && props.pinnedPaneCount > 0}>
              <span class="ns-anim-pop absolute -top-0.5 -right-0.5 flex h-4 min-w-4 items-center justify-center rounded-full bg-[var(--ui-primary)] px-1 text-[0.625rem] font-bold text-[var(--ui-on-primary)] shadow-xs">
                {props.pinnedPaneCount}
              </span>
            </Show>
          </button>
        </Show>

        <button
          type="button"
          data-testid="host-action-accounts"
          class="wb-dock-account-btn"
          title={
            props.selfDisplayName
              ? `${props.selfDisplayName} · ${props.dict.accounts}`
              : props.dict.accounts
          }
          aria-label={props.dict.accounts}
          onClick={() => props.onHostAction("accounts")}
        >
          <Show
            when={
              props.selfUserHex && (props.selfAvatarUrl || props.selfDisplayName)
            }
            fallback={<UserIcon size={16} />}
          >
            <MemberAvatar
              userHex={props.selfUserHex!}
              name={props.selfDisplayName}
              src={props.selfAvatarUrl}
              size={34}
            />
          </Show>
        </button>
      </div>

      {/* Right-click context menu for Dock items */}
      <Show when={menuTarget()}>
        {(target) => (
          <>
            <div
              class="fixed inset-0 z-40"
              onClick={() => closeMenu()}
              onContextMenu={(e) => {
                e.preventDefault();
                closeMenu();
              }}
            />
            <div
              role="menu"
              data-testid="dock-context-menu"
              style={{ top: `${menuY()}px` }}
              class="ns-anim-popover fixed left-[4.125rem] z-50 w-48 origin-top-left rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface-floating)] p-1.5 text-[0.8125rem] text-[var(--ui-ink)] shadow-[var(--ui-shadow-md)] max-[960px]:left-[3.625rem]"
            >
              <div class="truncate px-2 py-1 text-[0.6875rem] font-semibold text-[var(--ui-muted)]">
                {labelForPin(target().pin)}
              </div>

              <Show when={target().kind === "pinned"}>
                {(() => {
                  const t = target() as Extract<DockMenuTarget, { kind: "pinned" }>;
                  return (
                    <>
                      <Show when={t.index > 0}>
                        <button
                          type="button"
                          role="menuitem"
                          class="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left transition-colors hover:bg-[var(--ui-surface-high)]"
                          onClick={() => {
                            props.onMoveDockPin(t.pin, -1);
                            closeMenu();
                          }}
                        >
                          {props.dict.moveUp}
                        </button>
                      </Show>
                      <Show when={t.index < visiblePins().length - 1}>
                        <button
                          type="button"
                          role="menuitem"
                          class="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left transition-colors hover:bg-[var(--ui-surface-high)]"
                          onClick={() => {
                            props.onMoveDockPin(t.pin, 1);
                            closeMenu();
                          }}
                        >
                          {props.dict.moveDown}
                        </button>
                      </Show>
                      <button
                        type="button"
                        role="menuitem"
                        class="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left transition-colors hover:bg-[var(--ui-surface-high)]"
                        onClick={() => {
                          props.onUnpinFromDock(t.pin);
                          closeMenu();
                        }}
                      >
                        <PinOffIcon size={13} class="text-[var(--ui-muted)]" />
                        <span>{props.dict.unpinFromDock}</span>
                      </button>
                      <Show when={t.inst}>
                        {(inst) => (
                          <>
                            <div class="my-1 h-px bg-[var(--ui-border)]" />
                            <button
                              type="button"
                              role="menuitem"
                              class="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left transition-colors hover:bg-[var(--ui-surface-high)]"
                              onClick={() => {
                                props.onPinSurfaceToPane(inst().surfaceId);
                                closeMenu();
                              }}
                            >
                              <PinIcon size={13} class="text-[var(--ui-muted)]" />
                              <span>{props.dict.pinWindow}</span>
                            </button>
                            <button
                              type="button"
                              role="menuitem"
                              class="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left text-[var(--ui-muted)] transition-colors hover:bg-[var(--ui-surface-high)] hover:text-[var(--ui-ink)]"
                              onClick={() => {
                                props.onCloseSurface(inst().surfaceId);
                                closeMenu();
                              }}
                            >
                              <XIcon size={13} />
                              <span>{props.dict.close}</span>
                            </button>
                          </>
                        )}
                      </Show>
                    </>
                  );
                })()}
              </Show>

              <Show when={target().kind === "running"}>
                {(() => {
                  const t = target() as Extract<DockMenuTarget, { kind: "running" }>;
                  return (
                    <>
                      <button
                        type="button"
                        role="menuitem"
                        class="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left transition-colors hover:bg-[var(--ui-surface-high)]"
                        onClick={() => {
                          props.onPinToDock(t.pin);
                          closeMenu();
                        }}
                      >
                        <PinIcon size={13} class="text-[var(--ui-muted)]" />
                        <span>{props.dict.pinToDock}</span>
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        class="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left transition-colors hover:bg-[var(--ui-surface-high)]"
                        onClick={() => {
                          props.onPinSurfaceToPane(t.inst.surfaceId);
                          closeMenu();
                        }}
                      >
                        <PanelRightOpenIcon size={13} class="text-[var(--ui-muted)]" />
                        <span>{props.dict.pinWindow}</span>
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        class="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left text-[var(--ui-muted)] transition-colors hover:bg-[var(--ui-surface-high)] hover:text-[var(--ui-ink)]"
                        onClick={() => {
                          props.onCloseSurface(t.inst.surfaceId);
                          closeMenu();
                        }}
                      >
                        <XIcon size={13} />
                        <span>{props.dict.close}</span>
                      </button>
                    </>
                  );
                })()}
              </Show>
            </div>
          </>
        )}
      </Show>
    </aside>
  );
}

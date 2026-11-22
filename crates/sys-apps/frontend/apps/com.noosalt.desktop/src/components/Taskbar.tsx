import { For, Show, createEffect, createMemo, onCleanup } from "solid-js";
import type { PackageSummary } from "@noosalt/sdk";
import { AppIcon } from "@noosalt/ui";
import type { DesktopDict } from "../locales";
import type { DesktopWindowModel, LayoutMode } from "../windowModel";
import {
  countMountedDirs,
  displayAppName,
  formatMountsTooltip,
  formatShortWindowLabel,
  splitPackagesByGroup,
} from "./appHelpers";

export { displayAppName };

export interface TaskbarProps {
  installed: PackageSummary[];
  unpinnedSet: Set<string>;
  windows: DesktopWindowModel[];
  activeWindow: DesktopWindowModel | null;
  layoutMode: LayoutMode;
  drawerOpen: boolean;
  switcherOpen: boolean;
  stackAppId: string | null;
  permOpen: boolean;
  dict: DesktopDict;
  onToggleDrawer: () => void;
  onToggleSwitcher: () => void;
  onCloseSwitcher: () => void;
  onOpenStack: (appId: string | null) => void;
  onTogglePerm: () => void;
  onClosePerm: () => void;
  onLaunch: (app: PackageSummary) => void;
  onSpawnNew: (app: PackageSummary) => void;
  onFocusWindow: (pid: number) => void;
  onCloseWindow: (pid: number) => void;
  onSetLayout: (mode: LayoutMode) => void;
  onGrantDir: () => void;
}

export function Taskbar(props: TaskbarProps) {
  let switcherAnchorEl: HTMLDivElement | undefined;
  let permAnchorEl: HTMLDivElement | undefined;
  let iconsHostEl: HTMLDivElement | undefined;
  let hoverTimer: ReturnType<typeof setTimeout> | null = null;
  let leaveTimer: ReturnType<typeof setTimeout> | null = null;
  let stackPinnedByClick = false;

  function clearHoverTimers() {
    if (hoverTimer !== null) {
      clearTimeout(hoverTimer);
      hoverTimer = null;
    }
    if (leaveTimer !== null) {
      clearTimeout(leaveTimer);
      leaveTimer = null;
    }
  }

  onCleanup(clearHoverTimers);

  createEffect(() => {
    if (props.stackAppId === null) {
      stackPinnedByClick = false;
    }
  });

  createEffect(() => {
    const hasOverlay =
      props.switcherOpen || props.permOpen || props.stackAppId !== null;
    if (!hasOverlay) return;

    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as HTMLElement | null;
      if (props.switcherOpen && switcherAnchorEl && (!target || !switcherAnchorEl.contains(target))) {
        props.onCloseSwitcher();
      }
      if (props.permOpen && permAnchorEl && (!target || !permAnchorEl.contains(target))) {
        props.onClosePerm();
      }
      if (props.stackAppId !== null) {
        const activeSlot = target?.closest("[data-stack-slot]");
        const hitAppId = activeSlot?.getAttribute("data-stack-slot") || null;
        if (hitAppId !== props.stackAppId) {
          stackPinnedByClick = false;
          props.onOpenStack(null);
        }
      }
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (props.stackAppId !== null) {
        stackPinnedByClick = false;
        props.onOpenStack(null);
      }
      if (props.switcherOpen) props.onCloseSwitcher();
      if (props.permOpen) props.onClosePerm();
    };

    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    onCleanup(() => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    });
  });

  const windowsByApp = createMemo(() => {
    const map = new Map<string, DesktopWindowModel[]>();
    for (const w of props.windows) {
      const list = map.get(w.appId);
      if (list) list.push(w);
      else map.set(w.appId, [w]);
    }
    return map;
  });

  const taskbarGroups = createMemo(() => {
    const { builtins, customApps } = splitPackagesByGroup(props.installed);
    const openMap = windowsByApp();
    const pinnedBuiltins = builtins.filter((a) => !props.unpinnedSet.has(a.appId));
    const pinnedCustom = customApps.filter((a) => !props.unpinnedSet.has(a.appId));
    const unpinnedRunning = [...builtins, ...customApps].filter(
      (a) => props.unpinnedSet.has(a.appId) && openMap.has(a.appId),
    );
    return { pinnedBuiltins, pinnedCustom, unpinnedRunning };
  });

  const primaryDisplayWindow = createMemo(
    () => props.activeWindow ?? props.windows[props.windows.length - 1] ?? null,
  );

  function closeStack() {
    clearHoverTimers();
    stackPinnedByClick = false;
    props.onOpenStack(null);
  }

  function handleAppIconClick(app: PackageSummary, appWins: DesktopWindowModel[]) {
    clearHoverTimers();
    const winCount = appWins.length;
    if (winCount === 0) {
      closeStack();
      props.onLaunch(app);
      return;
    }
    const isActiveApp = props.activeWindow?.appId === app.appId;
    if (winCount === 1) {
      const onlyWin = appWins[0];
      if (!onlyWin) return;
      if (!isActiveApp || onlyWin.minimized()) {
        closeStack();
        props.onFocusWindow(onlyWin.pid);
        return;
      }
      if (app.launchMode === "multi_instance") {
        if (props.stackAppId === app.appId && stackPinnedByClick) {
          closeStack();
        } else {
          stackPinnedByClick = true;
          props.onOpenStack(app.appId);
        }
        return;
      }
      closeStack();
      return;
    }

    if (props.stackAppId === app.appId && stackPinnedByClick) {
      closeStack();
    } else {
      stackPinnedByClick = true;
      props.onOpenStack(app.appId);
    }
  }

  function handleSlotMouseEnter(app: PackageSummary, winCount: number) {
    if (leaveTimer !== null) {
      clearTimeout(leaveTimer);
      leaveTimer = null;
    }
    const supportsStack =
      winCount >= 2 || (winCount >= 1 && app.launchMode === "multi_instance");
    if (!supportsStack) return;
    if (
      stackPinnedByClick ||
      props.drawerOpen ||
      props.switcherOpen ||
      props.permOpen
    ) {
      return;
    }
    if (hoverTimer !== null) clearTimeout(hoverTimer);
    hoverTimer = setTimeout(() => {
      hoverTimer = null;
      if (!stackPinnedByClick && !props.drawerOpen && !props.switcherOpen && !props.permOpen) {
        props.onOpenStack(app.appId);
      }
    }, 220);
  }

  function handleSlotMouseLeave(appId: string) {
    if (hoverTimer !== null) {
      clearTimeout(hoverTimer);
      hoverTimer = null;
    }
    if (!stackPinnedByClick && props.stackAppId === appId) {
      leaveTimer = setTimeout(() => {
        leaveTimer = null;
        if (!stackPinnedByClick && props.stackAppId === appId) {
          props.onOpenStack(null);
        }
      }, 180);
    }
  }

  const renderAppSlot = (app: PackageSummary, isCustom: boolean) => {
    const label = () => displayAppName(app, props.dict);
    const appWins = () => windowsByApp().get(app.appId) || [];
    const winCount = () => appWins().length;
    const isActive = () => props.activeWindow?.appId === app.appId;
    const isStackOpen = () => props.stackAppId === app.appId;
    const activePid = () => props.activeWindow?.pid ?? null;

    return (
      <div
        class="tb-app-slot"
        data-stack-slot={app.appId}
        onMouseEnter={() => handleSlotMouseEnter(app, winCount())}
        onMouseLeave={() => handleSlotMouseLeave(app.appId)}
      >
        <button
          type="button"
          class={`tb-app-btn${isActive() ? " active" : ""}${
            winCount() > 0 ? " running" : ""
          }${isCustom ? " custom" : ""}`}
          data-app-launch={app.appId}
          title={label()}
          aria-label={label()}
          aria-expanded={isStackOpen()}
          onClick={() => handleAppIconClick(app, appWins())}
          onContextMenu={(e) => {
            if (winCount() === 0) return;
            e.preventDefault();
            clearHoverTimers();
            stackPinnedByClick = true;
            props.onOpenStack(app.appId);
          }}
        >
          <Show when={!isStackOpen()}>
            <span class="tb-tooltip" aria-hidden="true">
              {label()}
              <Show when={isCustom}>
                <span class="tb-tooltip-badge">{props.dict.installedBadge}</span>
              </Show>
            </span>
          </Show>
          <span class="tb-icon-wrap">
            <AppIcon
              appId={app.appId}
              iconDataUrl={app.iconDataUrl}
              accent={app.accent}
              size={32}
              radius={9}
            />
          </span>
          <Show when={winCount() >= 2}>
            <span class="tb-count-badge" aria-hidden="true">
              {winCount()}
            </span>
          </Show>
          <Show when={winCount() > 0}>
            <span class="tb-dots" aria-hidden="true">
              <span class="tb-dot main" />
              <Show when={winCount() >= 2}>
                <span class="tb-dot" />
              </Show>
              <Show when={winCount() >= 3}>
                <span class="tb-dot" />
              </Show>
            </span>
          </Show>
        </button>

        <Show when={isStackOpen()}>
          <div
            class="tb-popover pop-stack"
            id="appStackPopover"
            data-stack-app={app.appId}
            role="dialog"
            aria-label={label()}
          >
            <div class="pop-head">
              <span class="ns-truncate">{label()}</span>
              <span class="pop-head-meta">
                {props.dict.windowsCount(winCount())}
              </span>
            </div>
            <div class="pop-list">
              <For each={appWins()}>
                {(w) => (
                  <div
                    class={`pop-row${w.pid === activePid() ? " active" : ""}`}
                    data-stack-pid={String(w.pid)}
                    data-window-app={w.appId}
                  >
                    <button
                      type="button"
                      class="pop-row-focus"
                      onClick={() => {
                        closeStack();
                        props.onFocusWindow(w.pid);
                      }}
                    >
                      <AppIcon
                        appId={w.appId}
                        iconDataUrl={w.launch().iconDataUrl}
                        accent={w.launch().accent}
                        size={16}
                        radius={4}
                      />
                      <span class="pop-row-title ns-truncate">
                        {formatShortWindowLabel(w, props.dict)}
                      </span>
                    </button>
                    <button
                      type="button"
                      class="pop-row-close"
                      data-window-close={String(w.pid)}
                      title={props.dict.closeWin}
                      aria-label={props.dict.closeWin}
                      onClick={(e) => {
                        e.stopPropagation();
                        props.onCloseWindow(w.pid);
                      }}
                    >
                      <svg
                        width="11"
                        height="11"
                        viewBox="0 0 24 24"
                        fill="none"
                        stroke="currentColor"
                        stroke-width="2.4"
                        stroke-linecap="round"
                        aria-hidden="true"
                      >
                        <line x1="6" y1="6" x2="18" y2="18" />
                        <line x1="18" y1="6" x2="6" y2="18" />
                      </svg>
                    </button>
                  </div>
                )}
              </For>
            </div>
            <Show when={app.launchMode === "multi_instance"}>
              <button
                type="button"
                class="pop-new-btn"
                data-app-new-window={app.appId}
                onClick={() => {
                  closeStack();
                  props.onSpawnNew(app);
                }}
              >
                <svg
                  width="12"
                  height="12"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="2.4"
                  stroke-linecap="round"
                  aria-hidden="true"
                >
                  <line x1="12" y1="5" x2="12" y2="19" />
                  <line x1="5" y1="12" x2="19" y2="12" />
                </svg>
                <span>{props.dict.newWindow}</span>
              </button>
            </Show>
          </div>
        </Show>
      </div>
    );
  };

  return (
    <nav
      class="os-taskbar"
      id="launcher"
      aria-label={props.dict.systemGroup}
    >
      <div class="tb-left">
        <Show when={primaryDisplayWindow()}>
          {(activeWin) => (
            <div class="tb-switcher-anchor" ref={switcherAnchorEl}>
              <button
                type="button"
                id="winSwitcherBtn"
                class={`win-switcher-btn${props.switcherOpen ? " active" : ""}`}
                title={props.dict.openWindowsGroup}
                aria-label={props.dict.openWindowsGroup}
                aria-expanded={props.switcherOpen}
                onClick={() => props.onToggleSwitcher()}
              >
                <AppIcon
                  appId={activeWin().appId}
                  iconDataUrl={activeWin().launch().iconDataUrl}
                  accent={activeWin().launch().accent}
                  size={16}
                  radius={4}
                />
                <span class="ws-label ns-truncate">
                  {formatShortWindowLabel(activeWin(), props.dict)}
                </span>
                <span class="ws-count">{props.windows.length}</span>
                <svg
                  class="ws-chevron"
                  width="11"
                  height="11"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="2.4"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                  aria-hidden="true"
                >
                  <polyline points="18 15 12 9 6 15" />
                </svg>
              </button>

              <Show when={props.switcherOpen}>
                <div
                  class="tb-popover pop-switcher"
                  id="winSwitcherPopover"
                  role="dialog"
                  aria-label={props.dict.openWindowsGroup}
                >
                  <div class="pop-head">
                    <span>{props.dict.openWindowsGroup}</span>
                    <span class="pop-head-meta">{props.windows.length}</span>
                  </div>
                  <div class="pop-list">
                    <For each={props.windows}>
                      {(w) => {
                        const hasDocTitle = () => Boolean(w.target()?.name);
                        return (
                          <div
                            class={`pop-row${
                              w.pid === (props.activeWindow?.pid ?? null)
                                ? " active"
                                : ""
                            }`}
                            data-switcher-pid={String(w.pid)}
                            data-window-app={w.appId}
                          >
                            <button
                              type="button"
                              class="pop-row-focus"
                              onClick={() => {
                                props.onCloseSwitcher();
                                props.onFocusWindow(w.pid);
                              }}
                            >
                              <AppIcon
                                appId={w.appId}
                                iconDataUrl={w.launch().iconDataUrl}
                                accent={w.launch().accent}
                                size={18}
                                radius={5}
                              />
                              <span class="pop-row-text">
                                <span class="pop-row-title ns-truncate">
                                  {formatShortWindowLabel(w, props.dict)}
                                </span>
                                <Show when={hasDocTitle()}>
                                  <span class="pop-row-sub ns-truncate">
                                    {displayAppName(w.launch(), props.dict)}
                                  </span>
                                </Show>
                              </span>
                            </button>
                            <button
                              type="button"
                              class="pop-row-close"
                              data-window-close={String(w.pid)}
                              title={props.dict.closeWin}
                              aria-label={props.dict.closeWin}
                              onClick={(e) => {
                                e.stopPropagation();
                                props.onCloseWindow(w.pid);
                              }}
                            >
                              <svg
                                width="11"
                                height="11"
                                viewBox="0 0 24 24"
                                fill="none"
                                stroke="currentColor"
                                stroke-width="2.4"
                                stroke-linecap="round"
                                aria-hidden="true"
                              >
                                <line x1="6" y1="6" x2="18" y2="18" />
                                <line x1="18" y1="6" x2="6" y2="18" />
                              </svg>
                            </button>
                          </div>
                        );
                      }}
                    </For>
                  </div>
                </div>
              </Show>
            </div>
          )}
        </Show>
      </div>

      <div class="tb-center">
        <button
          type="button"
          id="appDrawerBtn"
          class={`tb-drawer-btn${props.drawerOpen ? " active" : ""}`}
          title={props.dict.openDrawer}
          aria-label={props.dict.openDrawer}
          aria-expanded={props.drawerOpen}
          onClick={() => {
            closeStack();
            props.onToggleDrawer();
          }}
        >
          <svg
            width="15"
            height="15"
            viewBox="0 0 24 24"
            fill="currentColor"
            aria-hidden="true"
          >
            <rect x="3" y="3" width="4.5" height="4.5" rx="1.2" />
            <rect x="9.75" y="3" width="4.5" height="4.5" rx="1.2" />
            <rect x="16.5" y="3" width="4.5" height="4.5" rx="1.2" />
            <rect x="3" y="9.75" width="4.5" height="4.5" rx="1.2" />
            <rect x="9.75" y="9.75" width="4.5" height="4.5" rx="1.2" />
            <rect x="16.5" y="9.75" width="4.5" height="4.5" rx="1.2" />
            <rect x="3" y="16.5" width="4.5" height="4.5" rx="1.2" />
            <rect x="9.75" y="16.5" width="4.5" height="4.5" rx="1.2" />
            <rect x="16.5" y="16.5" width="4.5" height="4.5" rx="1.2" />
          </svg>
        </button>

        <Show
          when={
            taskbarGroups().pinnedBuiltins.length > 0 ||
            taskbarGroups().pinnedCustom.length > 0 ||
            taskbarGroups().unpinnedRunning.length > 0
          }
        >
          <span class="tb-sep tb-drawer-sep" aria-hidden="true" />
          <div class="tb-icons" ref={iconsHostEl}>
            <For each={taskbarGroups().pinnedBuiltins}>
              {(app) => renderAppSlot(app, false)}
            </For>
            <Show when={taskbarGroups().pinnedCustom.length > 0}>
              <Show when={taskbarGroups().pinnedBuiltins.length > 0}>
                <span class="tb-sep" aria-hidden="true" />
              </Show>
              <For each={taskbarGroups().pinnedCustom}>
                {(app) => renderAppSlot(app, true)}
              </For>
            </Show>
            <Show when={taskbarGroups().unpinnedRunning.length > 0}>
              <span class="tb-sep" aria-hidden="true" />
              <For each={taskbarGroups().unpinnedRunning}>
                {(app) => renderAppSlot(app, !app.builtIn)}
              </For>
            </Show>
          </div>
        </Show>
      </div>

      <div class="tb-right" id="winActions">
        <Show when={props.activeWindow}>
          {(win) => (
            <>
              <div
                class="layout-switch"
                role="group"
                aria-label={props.dict.layoutSingle}
              >
                <button
                  type="button"
                  id="layoutSingleBtn"
                  class={`layout-btn${props.layoutMode === "single" ? " active" : ""}`}
                  title={props.dict.layoutSingle}
                  aria-label={props.dict.layoutSingle}
                  aria-pressed={props.layoutMode === "single"}
                  onClick={() => props.onSetLayout("single")}
                >
                  <svg
                    width="14"
                    height="14"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="2"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                  >
                    <rect x="3" y="4" width="18" height="16" rx="3" />
                  </svg>
                </button>
                <button
                  type="button"
                  id="layoutSplitBtn"
                  class={`layout-btn${props.layoutMode === "split" ? " active" : ""}`}
                  title={props.dict.layoutSplit}
                  aria-label={props.dict.layoutSplit}
                  aria-pressed={props.layoutMode === "split"}
                  onClick={() => props.onSetLayout("split")}
                >
                  <svg
                    width="14"
                    height="14"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="2"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                  >
                    <rect x="3" y="4" width="18" height="16" rx="3" />
                    <line x1="12" y1="4" x2="12" y2="20" />
                  </svg>
                </button>
                <button
                  type="button"
                  id="layoutFloatBtn"
                  class={`layout-btn${props.layoutMode === "float" ? " active" : ""}`}
                  title={props.dict.layoutFloat}
                  aria-label={props.dict.layoutFloat}
                  aria-pressed={props.layoutMode === "float"}
                  onClick={() => props.onSetLayout("float")}
                >
                  <svg
                    width="14"
                    height="14"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="2"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                  >
                    <rect x="3" y="7" width="13" height="12" rx="2.5" />
                    <path d="M9 7V5.5A2.5 2.5 0 0 1 11.5 3H19.5A2.5 2.5 0 0 1 22 5.5V13.5A2.5 2.5 0 0 1 19.5 16H16" />
                  </svg>
                </button>
              </div>

              <div class="perm-anchor" ref={permAnchorEl}>
                <button
                  type="button"
                  class={`tb-shield-btn${props.permOpen ? " active" : ""}`}
                  id="activePermPill"
                  title={
                    formatMountsTooltip(win().launch().mounts) ||
                    props.dict.folderAccess
                  }
                  aria-label={props.dict.folderAccess}
                  aria-expanded={props.permOpen}
                  onClick={() => props.onTogglePerm()}
                >
                  <svg
                    width="15"
                    height="15"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="2"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    aria-hidden="true"
                  >
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                  </svg>
                  <Show when={countMountedDirs(win().launch().mounts) > 0}>
                    <span class="tb-shield-dot" aria-hidden="true" />
                  </Show>
                </button>

                <Show when={props.permOpen}>
                  <div
                    class="tb-popover pop-shield"
                    id="permPopover"
                    role="dialog"
                    aria-label={props.dict.folderAccess}
                  >
                    <div class="pop-head">
                      <span>{props.dict.folderAccess}</span>
                      <span class="pop-head-meta ns-truncate">
                        {displayAppName(win().launch(), props.dict)}
                      </span>
                    </div>
                    <div class="perm-mounts-list">
                      <For each={win().launch().mounts || []}>
                        {(m) => (
                          <div class="perm-mount-row">
                            <span class="perm-mount-path ns-truncate">
                              {m.mountPoint}
                            </span>
                            <span class="perm-mount-mode">
                              {m.writable ? "rw" : "ro"}
                            </span>
                          </div>
                        )}
                      </For>
                    </div>
                    <button
                      type="button"
                      class="mini-btn grant-dir-btn"
                      id="grantDirBtn"
                      onClick={() => {
                        props.onClosePerm();
                        props.onGrantDir();
                      }}
                    >
                      <svg
                        width="13"
                        height="13"
                        viewBox="0 0 24 24"
                        fill="none"
                        stroke="currentColor"
                        stroke-width="2.1"
                        stroke-linecap="round"
                        stroke-linejoin="round"
                        aria-hidden="true"
                      >
                        <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
                        <line x1="12" y1="11" x2="12" y2="17" />
                        <line x1="9" y1="14" x2="15" y2="14" />
                      </svg>
                      <span>{props.dict.grantDir}</span>
                    </button>
                  </div>
                </Show>
              </div>
            </>
          )}
        </Show>
      </div>
    </nav>
  );
}

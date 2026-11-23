import {
  For,
  Show,
  createEffect,
  createMemo,
  onCleanup,
} from "solid-js";
import {
  PKG_APP_STORE,
  type AppEnv,
  type PackageSummary,
} from "@noosalt/sdk";
import { AppIcon } from "@noosalt/ui";
import type { DesktopDict } from "../locales";
import type { LayoutMode, WorkspacePaneModel } from "../workspaceModel";
import { ChannelGlyph, DocumentGlyph } from "./ChannelGlyph";
import {
  countMountedDirs,
  displayAppName,
  formatMountsTooltip,
  formatRoleLabel,
  formatShortPaneLabel,
  isDocumentOrExtraPane,
  packageIdentityKey,
  splitWorkspacePackages,
} from "./appHelpers";

export interface SpaceSidebarProps {
  env: AppEnv;
  installed: PackageSummary[];
  recommendedApps: PackageSummary[];
  recommendDismissed: boolean;
  unpinnedSet: Set<string>;
  panes: WorkspacePaneModel[];
  activePid: number | null;
  activePane: WorkspacePaneModel | null;
  splitPair: { primaryPid: number | null; secondaryPid: number | null };
  layoutMode: LayoutMode;
  collapsed: boolean;
  isNarrow: boolean;
  mobileOpen: boolean;
  permOpen: boolean;
  dict: DesktopDict;
  onToggleCollapse: () => void;
  onCloseMobile: () => void;
  onLaunchApp: (app: PackageSummary) => void;
  onSpawnNew: (app: PackageSummary) => void;
  onFocusPane: (pid: number) => void;
  onOpenBeside: (pid: number) => void;
  onClosePane: (pid: number) => void;
  onOpenQuickSwitcher: () => void;
  onOpenAppStore: () => void;
  onDismissRecommend: () => void;
  onSetLayout: (mode: LayoutMode) => void;
  onTogglePerm: () => void;
  onClosePerm: () => void;
  onGrantDir: () => void;
}

export function SpaceSidebar(props: SpaceSidebarProps) {
  let permAnchorEl: HTMLDivElement | undefined;

  createEffect(() => {
    if (!props.permOpen && !props.mobileOpen) return;

    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as HTMLElement | null;
      if (
        props.permOpen &&
        permAnchorEl &&
        (!target || !permAnchorEl.contains(target))
      ) {
        props.onClosePerm();
      }
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (props.permOpen) {
        props.onClosePerm();
        return;
      }
      if (props.mobileOpen) {
        props.onCloseMobile();
      }
    };

    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    onCleanup(() => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    });
  });

  const groups = createMemo(() => {
    const currentSpaceHex = props.env.spaceHex || "";
    const { workspaceBuiltins, spaceApps, globalTools } = splitWorkspacePackages(
      props.installed,
      currentSpaceHex,
    );
    const runningAppIds = new Set(props.panes.map((p) => p.appId));

    const visibleBuiltins = workspaceBuiltins.filter(
      (a) => !props.unpinnedSet.has(a.appId) || runningAppIds.has(a.appId),
    );
    const visibleSpaceApps = spaceApps.filter(
      (a) => !props.unpinnedSet.has(a.appId) || runningAppIds.has(a.appId),
    );
    const visibleGlobalTools = globalTools.filter(
      (a) => !props.unpinnedSet.has(a.appId) || runningAppIds.has(a.appId),
    );

    return {
      workspaceBuiltins: visibleBuiltins,
      spaceApps: visibleSpaceApps,
      globalTools: visibleGlobalTools,
    };
  });

  const panesByPackage = createMemo(() => {
    const map = new Map<string, WorkspacePaneModel[]>();
    for (const p of props.panes) {
      const key = packageIdentityKey({
        appId: p.appId,
        sourceSpaceHex: p.launch().sourceSpaceHex ?? null,
      });
      const list = map.get(key);
      if (list) list.push(p);
      else map.set(key, [p]);
    }
    return map;
  });

  const openDocumentPanes = createMemo(() =>
    props.panes.filter((p) => isDocumentOrExtraPane(p, props.panes)),
  );

  const activeMounts = createMemo(
    () => props.activePane?.launch().mounts || [],
  );
  const activeMountCount = createMemo(() => countMountedDirs(activeMounts()));
  const canSplit = () => props.panes.length >= 2;

  const isMiniRail = () => !props.isNarrow && props.collapsed;

  const updateOnlyRecommend = createMemo(
    () =>
      props.recommendedApps.length > 0 &&
      props.recommendedApps.every((a) => a.installStatus === "UpdateAvailable"),
  );

  const recommendedPreviewNames = createMemo(() =>
    props.recommendedApps
      .slice(0, 2)
      .map((a) => a.name || a.appId)
      .join(" · "),
  );

  function isAppActive(app: PackageSummary): boolean {
    const active = props.activePane;
    if (!active) return false;
    if (
      active.appId !== app.appId ||
      (active.launch().sourceSpaceHex ?? null) !== (app.sourceSpaceHex ?? null)
    ) {
      return false;
    }
    return !isDocumentOrExtraPane(active, props.panes);
  }

  function splitTagForApp(app: PackageSummary): string | null {
    if (props.layoutMode !== "split") return null;
    const list = panesByPackage().get(packageIdentityKey(app)) || [];
    const { primaryPid, secondaryPid } = props.splitPair;
    for (const p of list) {
      if (isDocumentOrExtraPane(p, props.panes)) continue;
      if (p.pid === primaryPid) return props.dict.splitPrimary;
      if (p.pid === secondaryPid) return props.dict.splitSecondary;
    }
    return null;
  }

  function renderChannelRow(
    app: PackageSummary,
    opts: { isCore: boolean; showGlobalBadge?: boolean },
  ) {
    const label = () => displayAppName(app, props.dict);
    const active = () => isAppActive(app);
    const splitTag = () => splitTagForApp(app);
    const isStore = app.appId === PKG_APP_STORE;
    const storeBadgeCount = () =>
      isStore ? props.recommendedApps.length : 0;

    return (
      <div
        class={`ws-nav-row${active() ? " active" : ""}${
          splitTag() && !active() ? " split-visible" : ""
        }`}
      >
        <button
          type="button"
          class="ws-nav-main"
          data-app-launch={app.appId}
          data-app-source-space={app.sourceSpaceHex || undefined}
          title={label()}
          aria-current={active() ? "page" : undefined}
          onClick={() => props.onLaunchApp(app)}
        >
          <span class="ws-nav-icon">
            <Show
              when={opts.isCore}
              fallback={
                <AppIcon
                  appId={app.appId}
                  iconDataUrl={app.iconDataUrl}
                  accent={app.accent}
                  size={20}
                  radius={6}
                />
              }
            >
              <ChannelGlyph appId={app.appId} size={17} />
            </Show>
          </span>
          <span class="ws-nav-label ns-truncate">{label()}</span>
          <Show when={opts.showGlobalBadge}>
            <span class="ws-nav-micro-tag">{props.dict.globalBadge}</span>
          </Show>
          <Show when={splitTag()}>
            {(tag) => <span class="ws-split-tag">{tag()}</span>}
          </Show>
          <Show when={storeBadgeCount() > 0 && !splitTag()}>
            <span class="ws-nav-badge" aria-label={String(storeBadgeCount())}>
              {storeBadgeCount()}
            </span>
          </Show>
        </button>

        <Show when={app.launchMode === "multi_instance"}>
          <button
            type="button"
            class="ws-nav-row-action"
            data-app-new-window={app.appId}
            title={props.dict.newSession}
            aria-label={`${props.dict.newSession}: ${label()}`}
            onClick={(e) => {
              e.stopPropagation();
              props.onSpawnNew(app);
            }}
          >
            <svg
              width="13"
              height="13"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2.2"
              stroke-linecap="round"
            >
              <line x1="12" y1="5" x2="12" y2="19" />
              <line x1="5" y1="12" x2="19" y2="12" />
            </svg>
          </button>
        </Show>
      </div>
    );
  }

  function renderPermPopover() {
    return (
      <Show when={props.permOpen && props.activePane}>
        {(pane) => (
          <div
            class="ws-popover"
            id="permPopover"
            role="dialog"
            aria-label={props.dict.folderAccess}
          >
            <div class="ws-pop-header">
              <span class="ws-pop-title">
                {props.dict.folderAccess} ·{" "}
                {displayAppName(pane().launch(), props.dict)}
              </span>
              <span class="ws-pop-count">{activeMountCount()}</span>
            </div>
            <Show
              when={activeMounts().length > 0}
              fallback={
                <div class="ws-pop-empty">{props.dict.noMounts}</div>
              }
            >
              <div class="ws-pop-list">
                <For each={activeMounts()}>
                  {(m) => (
                    <div class="ws-pop-mount">
                      <span class="ns-mono ns-truncate">{m.mountPoint}</span>
                      <span
                        class={`ws-pop-mode${m.writable ? " rw" : ""}`}
                      >
                        {m.writable ? "RW" : "RO"}
                      </span>
                    </div>
                  )}
                </For>
              </div>
            </Show>
            <div class="ws-pop-footer">
              <button
                type="button"
                class="ns-btn ns-btn-tonal ws-pop-grant-btn"
                id="grantDirBtn"
                onClick={() => {
                  props.onClosePerm();
                  props.onGrantDir();
                }}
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
                  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                  <line x1="12" y1="9" x2="12" y2="15" />
                  <line x1="9" y1="12" x2="15" y2="12" />
                </svg>
                <span>{props.dict.grantDir}</span>
              </button>
            </div>
          </div>
        )}
      </Show>
    );
  }

  return (
    <>
      <Show when={props.isNarrow && props.mobileOpen}>
        <div
          class="ws-drawer-scrim"
          onClick={() => props.onCloseMobile()}
        />
      </Show>

      <aside
        class={`ws-sidebar${isMiniRail() ? " mini" : ""}${
          props.isNarrow ? " mobile-drawer" : ""
        }${props.isNarrow && props.mobileOpen ? " open" : ""}`}
        id="spaceSidebar"
        aria-label={props.env.spaceName || props.dict.defaultSpaceName}
      >
        <Show
          when={!isMiniRail()}
          fallback={
            <div class="ws-mini-shell">
              <div class="ws-mini-header">
                <button
                  type="button"
                  class="ws-icon-btn"
                  id="sidebarToggleBtn"
                  title={props.dict.expandSidebar}
                  aria-label={props.dict.expandSidebar}
                  onClick={() => props.onToggleCollapse()}
                >
                  <svg
                    width="17"
                    height="17"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="1.9"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                  >
                    <rect x="3" y="4" width="18" height="16" rx="3" />
                    <line x1="9" y1="4" x2="9" y2="20" />
                    <polyline points="13 9.5 15.5 12 13 14.5" />
                  </svg>
                </button>
              </div>

              <div class="ws-mini-list">
                <For each={groups().workspaceBuiltins}>
                  {(app) => (
                    <button
                      type="button"
                      class={`ws-mini-item${isAppActive(app) ? " active" : ""}`}
                      data-app-launch={app.appId}
                      title={displayAppName(app, props.dict)}
                      aria-label={displayAppName(app, props.dict)}
                      onClick={() => props.onLaunchApp(app)}
                    >
                      <ChannelGlyph appId={app.appId} size={18} />
                      <Show
                        when={
                          app.appId === PKG_APP_STORE &&
                          props.recommendedApps.length > 0
                        }
                      >
                        <span class="ws-mini-dot" aria-hidden="true" />
                      </Show>
                    </button>
                  )}
                </For>

                <Show when={groups().spaceApps.length > 0}>
                  <span class="ws-mini-sep" aria-hidden="true" />
                  <For each={groups().spaceApps}>
                    {(app) => (
                      <button
                        type="button"
                        class={`ws-mini-item${isAppActive(app) ? " active" : ""}`}
                        data-app-launch={app.appId}
                        title={displayAppName(app, props.dict)}
                        aria-label={displayAppName(app, props.dict)}
                        onClick={() => props.onLaunchApp(app)}
                      >
                        <AppIcon
                          appId={app.appId}
                          iconDataUrl={app.iconDataUrl}
                          accent={app.accent}
                          size={22}
                          radius={6}
                        />
                      </button>
                    )}
                  </For>
                </Show>

                <Show when={openDocumentPanes().length > 0}>
                  <span class="ws-mini-sep" aria-hidden="true" />
                  <For each={openDocumentPanes()}>
                    {(pane) => (
                      <button
                        type="button"
                        class={`ws-mini-item${
                          props.activePid === pane.pid ? " active" : ""
                        }`}
                        data-pane-focus={pane.pid}
                        title={formatShortPaneLabel(pane, props.dict)}
                        aria-label={formatShortPaneLabel(pane, props.dict)}
                        onClick={() => props.onFocusPane(pane.pid)}
                      >
                        <DocumentGlyph size={17} />
                      </button>
                    )}
                  </For>
                </Show>
              </div>

              <div class="ws-mini-footer" ref={permAnchorEl}>
                <button
                  type="button"
                  class="ws-icon-btn"
                  id="appDrawerBtn"
                  title={`${props.dict.quickSwitchTitle} (⌘K)`}
                  aria-label={props.dict.quickSwitchTitle}
                  onClick={() => props.onOpenQuickSwitcher()}
                >
                  <svg
                    width="16"
                    height="16"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="2"
                    stroke-linecap="round"
                  >
                    <circle cx="11" cy="11" r="7" />
                    <line x1="20" y1="20" x2="16.2" y2="16.2" />
                  </svg>
                </button>
                <button
                  type="button"
                  class={`ws-icon-btn${
                    props.layoutMode === "split" ? " active" : ""
                  }`}
                  id="layoutSplitBtn"
                  disabled={!canSplit() && props.layoutMode !== "split"}
                  title={
                    canSplit()
                      ? props.layoutMode === "split"
                        ? props.dict.layoutSingle
                        : props.dict.layoutSplit
                      : props.dict.splitNeedTwo
                  }
                  aria-label={props.dict.layoutSplit}
                  onClick={() =>
                    props.onSetLayout(
                      props.layoutMode === "split" ? "single" : "split",
                    )
                  }
                >
                  <svg
                    width="16"
                    height="16"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="1.9"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                  >
                    <rect x="3.5" y="4.5" width="17" height="15" rx="2.5" />
                    <line x1="12" y1="4.5" x2="12" y2="19.5" />
                  </svg>
                </button>
                <Show when={props.activePane}>
                  <button
                    type="button"
                    class={`ws-icon-btn${props.permOpen ? " active" : ""}`}
                    id="activePermPill"
                    title={
                      formatMountsTooltip(activeMounts()) ||
                      props.dict.folderAccess
                    }
                    aria-label={props.dict.folderAccess}
                    aria-expanded={props.permOpen}
                    onClick={() => props.onTogglePerm()}
                  >
                    <svg
                      width="16"
                      height="16"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      stroke-width="1.9"
                      stroke-linecap="round"
                      stroke-linejoin="round"
                    >
                      <path d="M12 21.5s7.5-3.8 7.5-9.5V5.5L12 2.8 4.5 5.5V12c0 5.7 7.5 9.5 7.5 9.5z" />
                    </svg>
                    <Show when={activeMountCount() > 0}>
                      <span class="ws-mini-dot" aria-hidden="true" />
                    </Show>
                  </button>
                </Show>
                {renderPermPopover()}
              </div>
            </div>
          }
        >
          {/* Full Discord / Slack Space Channel Sidebar */}
          <div class="ws-sidebar-header">
            <div class="ws-space-identity">
              <div class="ws-space-title-row">
                <span class="ws-space-name ns-truncate" id="spaceHeaderTitle">
                  {props.env.spaceName || props.dict.defaultSpaceName}
                </span>
                <Show
                  when={props.env.isPersonalSpace}
                  fallback={
                    <Show when={props.env.spaceRole}>
                      <span class="ws-role-chip">
                        {formatRoleLabel(props.env.spaceRole, props.dict)}
                      </span>
                    </Show>
                  }
                >
                  <span class="ws-role-chip personal">
                    {props.dict.personalBadge}
                  </span>
                </Show>
              </div>
            </div>

            <button
              type="button"
              class="ws-icon-btn"
              id="sidebarToggleBtn"
              title={
                props.isNarrow
                  ? props.dict.closePane
                  : props.dict.collapseSidebar
              }
              aria-label={
                props.isNarrow
                  ? props.dict.closePane
                  : props.dict.collapseSidebar
              }
              onClick={() =>
                props.isNarrow
                  ? props.onCloseMobile()
                  : props.onToggleCollapse()
              }
            >
              <Show
                when={!props.isNarrow}
                fallback={
                  <svg
                    width="16"
                    height="16"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="2"
                    stroke-linecap="round"
                  >
                    <line x1="18" y1="6" x2="6" y2="18" />
                    <line x1="6" y1="6" x2="18" y2="18" />
                  </svg>
                }
              >
                <svg
                  width="17"
                  height="17"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="1.9"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                >
                  <rect x="3" y="4" width="18" height="16" rx="3" />
                  <line x1="9" y1="4" x2="9" y2="20" />
                  <polyline points="15 9.5 12.5 12 15 14.5" />
                </svg>
              </Show>
            </button>
          </div>

          <div class="ws-quick-jump-wrap">
            <button
              type="button"
              class="ws-jump-btn"
              id="appDrawerBtn"
              title={`${props.dict.quickSwitchTitle} (⌘K)`}
              onClick={() => props.onOpenQuickSwitcher()}
            >
              <svg
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2.1"
                stroke-linecap="round"
              >
                <circle cx="11" cy="11" r="7" />
                <line x1="20" y1="20" x2="16.2" y2="16.2" />
              </svg>
              <span class="ws-jump-text ns-truncate">
                {props.dict.quickSwitch}
              </span>
              <Show when={!props.isNarrow}>
                <kbd class="ws-kbd">⌘K</kbd>
              </Show>
            </button>
          </div>

          <Show
            when={
              props.recommendedApps.length > 0 && !props.recommendDismissed
            }
          >
            <div class="ws-recommend-card" id="spaceRecommendBanner">
              <div class="ws-recommend-top">
                <span class="ws-recommend-icon" aria-hidden="true">
                  <svg
                    width="14"
                    height="14"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="2.1"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                  >
                    <path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9z" />
                  </svg>
                </span>
                <span class="ws-recommend-title ns-truncate">
                  {updateOnlyRecommend()
                    ? props.dict.recommendedUpdateTitle(
                        props.recommendedApps.length,
                      )
                    : props.dict.recommendedTitle(
                        props.recommendedApps.length,
                      )}
                </span>
                <button
                  type="button"
                  class="ws-recommend-dismiss"
                  title={props.dict.dismiss}
                  aria-label={props.dict.dismiss}
                  onClick={() => props.onDismissRecommend()}
                >
                  ×
                </button>
              </div>
              <div class="ws-recommend-bottom">
                <span class="ws-recommend-names ns-truncate">
                  {recommendedPreviewNames()}
                </span>
                <button
                  type="button"
                  class="ws-recommend-cta"
                  onClick={() => props.onOpenAppStore()}
                >
                  {props.dict.recommendedAction}
                </button>
              </div>
            </div>
          </Show>

          <nav class="ws-nav-scroll" aria-label={props.dict.workspaceSection}>
            {/* 1. Core Workspace Channels */}
            <div class="ws-nav-section">
              <div class="ws-nav-section-head">
                <span>{props.dict.workspaceSection}</span>
              </div>
              <div class="ws-nav-items">
                <For each={groups().workspaceBuiltins}>
                  {(app) => renderChannelRow(app, { isCore: true })}
                </For>
              </div>
            </div>

            {/* 2. Current Space Custom Apps */}
            <Show when={groups().spaceApps.length > 0}>
              <div class="ws-nav-section">
                <div class="ws-nav-section-head">
                  <span>{props.dict.spaceAppsSection}</span>
                </div>
                <div class="ws-nav-items">
                  <For each={groups().spaceApps}>
                    {(app) => renderChannelRow(app, { isCore: false })}
                  </For>
                </div>
              </div>
            </Show>

            {/* 3. Global Cross-Space Tools & Editor */}
            <Show when={groups().globalTools.length > 0}>
              <div class="ws-nav-section">
                <div class="ws-nav-section-head">
                  <span>{props.dict.globalToolsSection}</span>
                </div>
                <div class="ws-nav-items">
                  <For each={groups().globalTools}>
                    {(app) =>
                      renderChannelRow(app, {
                        isCore: app.builtIn,
                        showGlobalBadge: !app.builtIn,
                      })
                    }
                  </For>
                </div>
              </div>
            </Show>

            {/* 4. Open Documents & Extra Sessions */}
            <Show when={openDocumentPanes().length > 0}>
              <div class="ws-nav-section" id="openPanesSection">
                <div class="ws-nav-section-head">
                  <span>{props.dict.openSection}</span>
                  <span class="ws-nav-section-count">
                    {openDocumentPanes().length}
                  </span>
                </div>
                <div class="ws-nav-items">
                  <For each={openDocumentPanes()}>
                    {(pane) => {
                      const active = () => props.activePid === pane.pid;
                      const splitTag = () => {
                        if (props.layoutMode !== "split") return null;
                        if (props.splitPair.primaryPid === pane.pid) {
                          return props.dict.splitPrimary;
                        }
                        if (props.splitPair.secondaryPid === pane.pid) {
                          return props.dict.splitSecondary;
                        }
                        return null;
                      };
                      return (
                        <div
                          class={`ws-nav-row ws-open-row${
                            active() ? " active" : ""
                          }${splitTag() && !active() ? " split-visible" : ""}`}
                          data-open-pane-pid={pane.pid}
                          data-open-pane-app={pane.appId}
                        >
                          <button
                            type="button"
                            class="ws-nav-main"
                            data-pane-focus={pane.pid}
                            title={formatShortPaneLabel(pane, props.dict)}
                            onClick={() => props.onFocusPane(pane.pid)}
                          >
                            <span class="ws-nav-icon">
                              <Show
                                when={pane.target() !== null}
                                fallback={
                                  <Show
                                    when={pane.builtIn}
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
                                    <ChannelGlyph appId={pane.appId} size={16} />
                                  </Show>
                                }
                              >
                                <DocumentGlyph size={15} />
                              </Show>
                            </span>
                            <span class="ws-nav-label ns-truncate">
                              {formatShortPaneLabel(pane, props.dict)}
                            </span>
                            <Show when={splitTag()}>
                              {(tag) => (
                                <span class="ws-split-tag">{tag()}</span>
                              )}
                            </Show>
                          </button>

                          <Show when={!props.isNarrow && props.panes.length >= 2 && !active()}>
                            <button
                              type="button"
                              class="ws-nav-row-action"
                              title={props.dict.openBeside}
                              aria-label={props.dict.openBeside}
                              onClick={(e) => {
                                e.stopPropagation();
                                props.onOpenBeside(pane.pid);
                              }}
                            >
                              <svg
                                width="13"
                                height="13"
                                viewBox="0 0 24 24"
                                fill="none"
                                stroke="currentColor"
                                stroke-width="2"
                                stroke-linecap="round"
                              >
                                <rect x="3.5" y="4.5" width="17" height="15" rx="2.5" />
                                <line x1="12" y1="4.5" x2="12" y2="19.5" />
                              </svg>
                            </button>
                          </Show>

                          <button
                            type="button"
                            class="ws-nav-row-action close"
                            data-pane-close={pane.pid}
                            title={props.dict.closePane}
                            aria-label={`${props.dict.closePane}: ${formatShortPaneLabel(
                              pane,
                              props.dict,
                            )}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              props.onClosePane(pane.pid);
                            }}
                          >
                            ×
                          </button>
                        </div>
                      );
                    }}
                  </For>
                </div>
              </div>
            </Show>
          </nav>

          {/* Compact Utility Footer */}
          <div class="ws-sidebar-footer" ref={permAnchorEl}>
            <Show when={!props.isNarrow}>
              <div class="ws-layout-seg" role="group">
                <button
                  type="button"
                  class={`ws-seg-icon${
                    props.layoutMode === "single" ? " active" : ""
                  }`}
                  id="layoutSingleBtn"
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
                  >
                    <rect x="4" y="4.5" width="16" height="15" rx="2.5" />
                  </svg>
                </button>
                <button
                  type="button"
                  class={`ws-seg-icon${
                    props.layoutMode === "split" ? " active" : ""
                  }`}
                  id="layoutSplitBtn"
                  disabled={!canSplit() && props.layoutMode !== "split"}
                  title={
                    canSplit()
                      ? props.dict.layoutSplit
                      : props.dict.splitNeedTwo
                  }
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
                  >
                    <rect x="3.5" y="4.5" width="17" height="15" rx="2.5" />
                    <line x1="12" y1="4.5" x2="12" y2="19.5" />
                  </svg>
                </button>
              </div>
            </Show>

            <Show when={props.activePane}>
              <button
                type="button"
                class={`ws-perm-pill${props.permOpen ? " active" : ""}`}
                id="activePermPill"
                title={
                  formatMountsTooltip(activeMounts()) ||
                  props.dict.folderAccess
                }
                aria-label={props.dict.folderAccess}
                aria-expanded={props.permOpen}
                onClick={() => props.onTogglePerm()}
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
                  <path d="M12 21.5s7.5-3.8 7.5-9.5V5.5L12 2.8 4.5 5.5V12c0 5.7 7.5 9.5 7.5 9.5z" />
                </svg>
                <span class="ns-truncate">
                  {activeMountCount() > 0
                    ? activeMountCount() === 1
                      ? props.dict.permOne
                      : props.dict.permMany(activeMountCount())
                    : props.dict.folderAccess}
                </span>
              </button>
            </Show>

            {renderPermPopover()}
          </div>
        </Show>
      </aside>
    </>
  );
}

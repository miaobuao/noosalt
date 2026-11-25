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
import {
  AppIcon,
  Columns2Icon,
  FileIcon,
  NsButton,
  NsIconButton,
  NsPopover,
  NsPopoverContent,
  NsPopoverTrigger,
  PanelLeftCloseIcon,
  PanelLeftOpenIcon,
  PlusIcon,
  SearchIcon,
  ShieldIcon,
  ShieldPlusIcon,
  SquareIcon,
  XIcon,
  cn,
} from "@noosalt/ui";
import type { DesktopDict } from "../locales";
import type { LayoutMode, WorkspacePaneModel } from "../workspaceModel";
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
  onSetLayout: (mode: LayoutMode) => void;
  onTogglePerm: () => void;
  onClosePerm: () => void;
  onGrantDir: () => void;
}

const sidebarSectionHeadClass =
  "flex items-center justify-between gap-2 px-2 pb-1 text-[10.5px] font-bold tracking-[0.06em] text-ns-muted uppercase";
const sidebarRowActionClass =
  "inline-flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded-[7px] border-0 bg-transparent text-ns-muted opacity-0 transition duration-120 group-hover:opacity-100 focus-visible:opacity-100 [@media(hover:none)]:opacity-100 hover:bg-ns-surface-high hover:text-ns-ink";

function navRowClass(active: boolean, splitVisible: boolean): string {
  return cn(
    "ws-nav-row group relative flex items-center gap-0.5 rounded-[10px] px-1 transition-colors duration-120",
    active
      ? "active bg-ns-secondary-container text-ns-on-secondary-container"
      : splitVisible
        ? "split-visible bg-ns-primary-container/35 text-ns-ink"
        : "text-ns-ink hover:bg-ns-surface-high/70",
  );
}

function miniItemClass(active: boolean): string {
  return cn(
    "relative inline-flex h-9 w-9 shrink-0 cursor-pointer items-center justify-center rounded-[11px] border-0 transition-colors duration-120",
    active
      ? "active bg-ns-secondary-container text-ns-on-secondary-container"
      : "bg-transparent text-ns-muted hover:bg-ns-surface-high hover:text-ns-ink",
  );
}

export function SpaceSidebar(props: SpaceSidebarProps) {
  createEffect(() => {
    if (!props.mobileOpen) return;

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        props.onCloseMobile();
      }
    };

    document.addEventListener("keydown", onKeyDown);
    onCleanup(() => {
      document.removeEventListener("keydown", onKeyDown);
    });
  });

  const groups = createMemo(() => {
    const { workspaceBuiltins, spaceApps } = splitWorkspacePackages(
      props.installed,
      props.dict,
    );
    const runningAppIds = new Set(props.panes.map((p) => p.appId));

    const visibleBuiltins = workspaceBuiltins.filter(
      (a) => !props.unpinnedSet.has(a.appId) || runningAppIds.has(a.appId),
    );
    const visibleSpaceApps = spaceApps.filter(
      (a) => !props.unpinnedSet.has(a.appId) || runningAppIds.has(a.appId),
    );

    return {
      workspaceBuiltins: visibleBuiltins,
      spaceApps: visibleSpaceApps,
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

  function renderChannelRow(app: PackageSummary) {
    const label = () => displayAppName(app, props.dict);
    const active = () => isAppActive(app);
    const splitTag = () => splitTagForApp(app);
    const isStore = app.appId === PKG_APP_STORE;
    const storeBadgeCount = () =>
      isStore ? props.recommendedApps.length : 0;

    return (
      <div class={navRowClass(active(), Boolean(splitTag() && !active()))}>
        <button
          type="button"
          class="flex min-w-0 flex-1 cursor-pointer items-center gap-2.5 border-0 bg-transparent px-1.5 py-1.5 text-left font-[inherit] text-[13px] text-inherit outline-none"
          data-app-launch={app.appId}
          data-app-source-space={app.sourceSpaceHex || undefined}
          title={label()}
          aria-current={active() ? "page" : undefined}
          onClick={() => props.onLaunchApp(app)}
        >
          <span class="inline-flex h-5 w-5 shrink-0 items-center justify-center">
            <AppIcon
              appId={app.appId}
              iconDataUrl={app.iconDataUrl}
              accent={app.accent}
              size={20}
              radius={6}
            />
          </span>
          <span
            class={cn(
              "ns-truncate min-w-0 flex-1",
              active() ? "font-semibold" : "font-medium",
            )}
          >
            {label()}
          </span>
          <Show when={splitTag()}>
            {(tag) => (
              <span class="shrink-0 rounded bg-ns-primary-container px-1.5 py-0.5 text-[10px] font-bold text-ns-on-primary-container">
                {tag()}
              </span>
            )}
          </Show>
          <Show when={storeBadgeCount() > 0 && !splitTag()}>
            <span
              class="inline-flex h-[18px] min-w-[18px] shrink-0 items-center justify-center rounded-ns-pill bg-ns-primary px-1.5 text-[10.5px] font-bold text-ns-on-primary"
              aria-label={String(storeBadgeCount())}
            >
              {storeBadgeCount()}
            </span>
          </Show>
        </button>

        <Show when={app.launchMode === "multi_instance"}>
          <button
            type="button"
            class={sidebarRowActionClass}
            data-app-new-window={app.appId}
            title={props.dict.newSession}
            aria-label={`${props.dict.newSession}: ${label()}`}
            onClick={(e) => {
              e.stopPropagation();
              props.onSpawnNew(app);
            }}
          >
            <PlusIcon size={13} strokeWidth={2.2} />
          </button>
        </Show>
      </div>
    );
  }

  function renderPermControl(isMini: boolean) {
    return (
      <Show when={props.activePane}>
        {(pane) => (
          <NsPopover
            open={props.permOpen}
            onOpenChange={(open) => {
              if (open !== props.permOpen) {
                if (open) props.onTogglePerm();
                else props.onClosePerm();
              }
            }}
            placement={isMini ? "right-end" : "top-start"}
            gutter={8}
          >
            <NsPopoverTrigger
              type="button"
              id="activePermPill"
              class={
                isMini
                  ? cn(
                      "relative inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-[9px] border-0 transition-colors duration-140",
                      props.permOpen
                        ? "active bg-ns-secondary-container text-ns-on-secondary-container"
                        : "bg-transparent text-ns-muted hover:bg-ns-surface-high hover:text-ns-ink",
                    )
                  : cn(
                      "inline-flex min-w-0 flex-1 cursor-pointer items-center gap-1.5 rounded-ns-pill border px-2.5 py-1.5 font-[inherit] text-[12px] font-semibold transition-colors duration-140",
                      props.permOpen
                        ? "active border-ns-primary/35 bg-ns-primary-container text-ns-on-primary-container"
                        : "border-ns-border bg-ns-surface text-ns-ink hover:bg-ns-surface-high",
                    )
              }
              title={
                formatMountsTooltip(activeMounts()) || props.dict.folderAccess
              }
              aria-label={props.dict.folderAccess}
              aria-expanded={props.permOpen}
            >
              <Show
                when={isMini}
                fallback={
                  <>
                    <ShieldIcon size={14} strokeWidth={2} class="shrink-0" />
                    <span class="ns-truncate">
                      {activeMountCount() > 0
                        ? activeMountCount() === 1
                          ? props.dict.permOne
                          : props.dict.permMany(activeMountCount())
                        : props.dict.folderAccess}
                    </span>
                  </>
                }
              >
                <ShieldIcon size={16} strokeWidth={1.9} />
                <Show when={activeMountCount() > 0}>
                  <span
                    class="absolute top-1.5 right-1.5 h-1.5 w-1.5 rounded-full bg-ns-primary"
                    aria-hidden="true"
                  />
                </Show>
              </Show>
            </NsPopoverTrigger>

            <NsPopoverContent
              id="permPopover"
              aria-label={props.dict.folderAccess}
              class="ws-pop-in z-100 w-[264px] overflow-hidden p-0"
            >
              <div class="flex items-center justify-between gap-2 border-b border-ns-border px-3.5 py-2.5">
                <span class="ns-truncate text-[12.5px] font-bold text-ns-ink">
                  {props.dict.folderAccess} ·{" "}
                  {displayAppName(pane().launch(), props.dict)}
                </span>
                <span class="inline-flex h-5 min-w-5 items-center justify-center rounded-ns-pill bg-ns-surface-container px-1.5 text-[11px] font-bold text-ns-muted">
                  {activeMountCount()}
                </span>
              </div>
              <Show
                when={activeMounts().length > 0}
                fallback={
                  <div class="px-3.5 py-3 text-[12.5px] text-ns-muted">
                    {props.dict.noMounts}
                  </div>
                }
              >
                <div class="flex max-h-[180px] flex-col gap-1 overflow-y-auto px-2.5 py-2">
                  <For each={activeMounts()}>
                    {(m) => (
                      <div class="flex items-center justify-between gap-2 rounded-lg bg-ns-surface-low px-2.5 py-1.5 text-[12px]">
                        <span class="ns-mono ns-truncate text-ns-ink">
                          {m.mountPoint}
                        </span>
                        <span
                          class={cn(
                            "shrink-0 rounded px-1.5 py-0.5 text-[10px] font-bold",
                            m.writable
                              ? "rw bg-ns-primary-container text-ns-on-primary-container"
                              : "bg-ns-surface-container text-ns-muted",
                          )}
                        >
                          {m.writable ? "RW" : "RO"}
                        </span>
                      </div>
                    )}
                  </For>
                </div>
              </Show>
              <div class="border-t border-ns-border p-2.5">
                <NsButton
                  variant="tonal"
                  id="grantDirBtn"
                  class="min-h-[34px] w-full text-[12.5px]"
                  onClick={() => {
                    props.onClosePerm();
                    props.onGrantDir();
                  }}
                >
                  <ShieldPlusIcon size={14} strokeWidth={2} />
                  <span>{props.dict.grantDir}</span>
                </NsButton>
              </div>
            </NsPopoverContent>
          </NsPopover>
        )}
      </Show>
    );
  }

  return (
    <>
      <Show when={props.isNarrow && props.mobileOpen}>
        <div
          class="fixed inset-0 z-40 bg-ns-scrim backdrop-blur-[1px]"
          onClick={() => props.onCloseMobile()}
        />
      </Show>

      <aside
        class={cn(
          "ws-sidebar flex min-h-0 flex-col border-r border-ns-border bg-ns-surface-low shadow-[inset_-1px_0_0_color-mix(in_srgb,var(--ns-border)_40%,transparent)]",
          props.isNarrow
            ? cn(
                "mobile-drawer fixed inset-y-0 left-0 z-50 w-[min(296px,84vw)] overflow-hidden rounded-r-[20px] shadow-[0_18px_48px_rgba(0,0,0,0.3)] transition-transform duration-220 ease-[var(--ns-ease-emphasized)]",
                props.mobileOpen ? "open translate-x-0" : "-translate-x-[104%]",
              )
            : cn(
                "relative z-20 shrink-0 transition-[width] duration-240 ease-[var(--ns-ease-emphasized)]",
                isMiniRail() ? "mini w-[52px]" : "w-[248px]",
              ),
        )}
        id="spaceSidebar"
        aria-label={props.env.spaceName || props.dict.defaultSpaceName}
      >
        <Show
          when={!isMiniRail()}
          fallback={
            <div class="flex min-h-0 flex-1 flex-col items-center justify-between py-2.5">
              <div class="flex h-[32px] w-full items-center justify-center px-1.5">
                <NsIconButton
                  size="sm"
                  id="sidebarToggleBtn"
                  title={props.dict.expandSidebar}
                  aria-label={props.dict.expandSidebar}
                  onClick={() => props.onToggleCollapse()}
                >
                  <PanelLeftOpenIcon size={17} strokeWidth={1.9} />
                </NsIconButton>
              </div>

              <div class="flex min-h-0 flex-1 flex-col items-center gap-1.5 overflow-y-auto px-1.5 py-2 [scrollbar-width:none]">
                <For each={groups().workspaceBuiltins}>
                  {(app) => (
                    <button
                      type="button"
                      class={miniItemClass(isAppActive(app))}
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
                      <Show
                        when={
                          app.appId === PKG_APP_STORE &&
                          props.recommendedApps.length > 0
                        }
                      >
                        <span
                          class="absolute top-1.5 right-1.5 h-1.5 w-1.5 rounded-full bg-ns-primary"
                          aria-hidden="true"
                        />
                      </Show>
                    </button>
                  )}
                </For>

                <Show when={groups().spaceApps.length > 0}>
                  <span
                    class="my-1 h-px w-5 shrink-0 bg-ns-border"
                    aria-hidden="true"
                  />
                  <For each={groups().spaceApps}>
                    {(app) => (
                      <button
                        type="button"
                        class={miniItemClass(isAppActive(app))}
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
                  <span
                    class="my-1 h-px w-5 shrink-0 bg-ns-border"
                    aria-hidden="true"
                  />
                  <For each={openDocumentPanes()}>
                    {(pane) => (
                      <button
                        type="button"
                        class={miniItemClass(props.activePid === pane.pid)}
                        data-pane-focus={pane.pid}
                        title={formatShortPaneLabel(pane, props.dict)}
                        aria-label={formatShortPaneLabel(pane, props.dict)}
                        onClick={() => props.onFocusPane(pane.pid)}
                      >
                        <Show
                          when={pane.target() !== null}
                          fallback={
                            <AppIcon
                              appId={pane.appId}
                              iconDataUrl={pane.launch().iconDataUrl}
                              accent={pane.launch().accent}
                              size={20}
                              radius={6}
                            />
                          }
                        >
                          <FileIcon size={17} strokeWidth={1.9} aria-hidden="true" />
                        </Show>
                      </button>
                    )}
                  </For>
                </Show>
              </div>

              <div class="flex flex-col items-center gap-1.5 border-t border-ns-border px-1.5 pt-2">
                <NsIconButton
                  size="sm"
                  id="appDrawerBtn"
                  title={`${props.dict.quickSwitchTitle} (⌘K)`}
                  aria-label={props.dict.quickSwitchTitle}
                  onClick={() => props.onOpenQuickSwitcher()}
                >
                  <SearchIcon size={16} strokeWidth={2} />
                </NsIconButton>
                <NsIconButton
                  size="sm"
                  id="layoutSplitBtn"
                  class={
                    props.layoutMode === "split"
                      ? "active bg-ns-secondary-container text-ns-on-secondary-container"
                      : undefined
                  }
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
                  <Columns2Icon size={16} strokeWidth={1.9} />
                </NsIconButton>
                {renderPermControl(true)}
              </div>
            </div>
          }
        >
          {/* Full Discord / Slack Space Channel Sidebar */}
          <div class="flex h-[52px] shrink-0 items-center justify-between gap-2 px-3">
            <div class="flex min-w-0 flex-1 flex-col">
              <div class="flex min-w-0 items-center gap-1.5">
                <span
                  class="ns-truncate text-[14.5px] font-bold tracking-[-0.015em] text-ns-ink"
                  id="spaceHeaderTitle"
                >
                  {props.env.spaceName || props.dict.defaultSpaceName}
                </span>
                <Show
                  when={props.env.isPersonalSpace}
                  fallback={
                    <Show when={props.env.spaceRole}>
                      <span class="shrink-0 rounded-ns-pill bg-ns-surface-container px-2 py-0.5 text-[10.5px] font-semibold text-ns-muted">
                        {formatRoleLabel(props.env.spaceRole, props.dict)}
                      </span>
                    </Show>
                  }
                >
                  <span class="shrink-0 rounded-ns-pill bg-ns-primary-container px-2 py-0.5 text-[10.5px] font-semibold text-ns-on-primary-container">
                    {props.dict.personalBadge}
                  </span>
                </Show>
              </div>
            </div>

            <NsIconButton
              size="sm"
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
                fallback={<XIcon size={16} strokeWidth={2} />}
              >
                <PanelLeftCloseIcon size={17} strokeWidth={1.9} />
              </Show>
            </NsIconButton>
          </div>

          <div class="px-2.5 pb-2">
            <button
              type="button"
              class="flex h-[34px] w-full cursor-pointer items-center gap-2 rounded-[10px] border border-ns-border bg-ns-surface px-2.5 font-[inherit] text-[12.5px] font-medium text-ns-muted transition-colors duration-140 hover:border-ns-outline-variant hover:text-ns-ink"
              id="appDrawerBtn"
              title={`${props.dict.quickSwitchTitle} (⌘K)`}
              onClick={() => props.onOpenQuickSwitcher()}
            >
              <SearchIcon size={14} strokeWidth={2.1} class="shrink-0" />
              <span class="ns-truncate flex-1 text-left">
                {props.dict.quickSwitch}
              </span>
              <Show when={!props.isNarrow}>
                <kbd class="rounded-[5px] border border-ns-border bg-ns-surface-container px-1.5 py-px font-[inherit] text-[10.5px] font-semibold text-ns-muted">
                  ⌘K
                </kbd>
              </Show>
            </button>
          </div>

          <nav
            class="flex min-h-0 flex-1 flex-col gap-3.5 overflow-y-auto px-2 py-1 [scrollbar-width:thin]"
            aria-label={props.dict.workspaceSection}
          >
            {/* 1. Core Workspace Channels */}
            <div class="flex flex-col gap-0.5">
              <div class={sidebarSectionHeadClass}>
                <span>{props.dict.workspaceSection}</span>
              </div>
              <div class="flex flex-col gap-0.5">
                <For each={groups().workspaceBuiltins}>
                  {(app) => renderChannelRow(app)}
                </For>
              </div>
            </div>

            {/* 2. Space & Utility Apps (Lexicographic / CJK Pinyin) */}
            <Show when={groups().spaceApps.length > 0}>
              <div class="flex flex-col gap-0.5" id="spaceAppsSection">
                <div class={sidebarSectionHeadClass}>
                  <span>{props.dict.spaceAppsSection}</span>
                </div>
                <div class="flex flex-col gap-0.5">
                  <For each={groups().spaceApps}>
                    {(app) => renderChannelRow(app)}
                  </For>
                </div>
              </div>
            </Show>

            {/* 3. Open Documents & Extra Sessions */}
            <Show when={openDocumentPanes().length > 0}>
              <div class="flex flex-col gap-0.5" id="openPanesSection">
                <div class={sidebarSectionHeadClass}>
                  <span>{props.dict.openSection}</span>
                  <span class="rounded-ns-pill bg-ns-surface-container px-1.5 py-px text-[10px] font-bold text-ns-muted">
                    {openDocumentPanes().length}
                  </span>
                </div>
                <div class="flex flex-col gap-0.5">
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
                          class={cn(
                            "ws-open-row",
                            navRowClass(active(), Boolean(splitTag() && !active())),
                          )}
                          data-open-pane-pid={pane.pid}
                          data-open-pane-app={pane.appId}
                        >
                          <button
                            type="button"
                            class="flex min-w-0 flex-1 cursor-pointer items-center gap-2.5 border-0 bg-transparent px-1.5 py-1.5 text-left font-[inherit] text-[13px] text-inherit outline-none"
                            data-pane-focus={pane.pid}
                            title={formatShortPaneLabel(pane, props.dict)}
                            onClick={() => props.onFocusPane(pane.pid)}
                          >
                            <span
                              class={cn(
                                "inline-flex h-5 w-5 shrink-0 items-center justify-center",
                                active()
                                  ? "text-ns-primary"
                                  : "text-ns-muted group-hover:text-ns-ink",
                              )}
                            >
                              <Show
                                when={pane.target() !== null}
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
                                <FileIcon size={15} strokeWidth={1.9} aria-hidden="true" />
                              </Show>
                            </span>
                            <span
                              class={cn(
                                "ns-truncate min-w-0 flex-1",
                                active() ? "font-semibold" : "font-medium",
                              )}
                            >
                              {formatShortPaneLabel(pane, props.dict)}
                            </span>
                            <Show when={splitTag()}>
                              {(tag) => (
                                <span class="shrink-0 rounded bg-ns-primary-container px-1.5 py-0.5 text-[10px] font-bold text-ns-on-primary-container">
                                  {tag()}
                                </span>
                              )}
                            </Show>
                          </button>

                          <Show when={!props.isNarrow && props.panes.length >= 2 && !active()}>
                            <button
                              type="button"
                              class={sidebarRowActionClass}
                              title={props.dict.openBeside}
                              aria-label={props.dict.openBeside}
                              onClick={(e) => {
                                e.stopPropagation();
                                props.onOpenBeside(pane.pid);
                              }}
                            >
                              <Columns2Icon size={13} strokeWidth={2} />
                            </button>
                          </Show>

                          <button
                            type="button"
                            class={cn(
                              sidebarRowActionClass,
                              "hover:bg-ns-error/12 hover:text-ns-error",
                            )}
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
                            <XIcon size={13} strokeWidth={2.1} />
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
          <div class="flex shrink-0 items-center justify-between gap-2 border-t border-ns-border px-2.5 py-2">
            <Show when={!props.isNarrow}>
              <div
                class="inline-flex shrink-0 items-center rounded-[9px] bg-ns-surface-container p-0.5"
                role="group"
              >
                <button
                  type="button"
                  class={cn(
                    "inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-[7px] border-0 transition-colors duration-120",
                    props.layoutMode === "single"
                      ? "active bg-ns-surface text-ns-ink shadow-xs"
                      : "bg-transparent text-ns-muted hover:text-ns-ink",
                  )}
                  id="layoutSingleBtn"
                  title={props.dict.layoutSingle}
                  aria-label={props.dict.layoutSingle}
                  aria-pressed={props.layoutMode === "single"}
                  onClick={() => props.onSetLayout("single")}
                >
                  <SquareIcon size={14} strokeWidth={2} />
                </button>
                <button
                  type="button"
                  class={cn(
                    "inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-[7px] border-0 transition-colors duration-120 disabled:cursor-not-allowed disabled:opacity-40",
                    props.layoutMode === "split"
                      ? "active bg-ns-surface text-ns-ink shadow-xs"
                      : "bg-transparent text-ns-muted hover:text-ns-ink",
                  )}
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
                  aria-pressed={props.layoutMode === "split"}
                  onClick={() => props.onSetLayout("split")}
                >
                  <Columns2Icon size={14} strokeWidth={2} />
                </button>
              </div>
            </Show>

            {renderPermControl(false)}
          </div>
        </Show>
      </aside>
    </>
  );
}

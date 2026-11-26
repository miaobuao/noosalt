import { For, Show, createMemo, createSignal } from "solid-js";
import type { InstanceRecord, PackageSummary, SpaceStatusSummary } from "@noosalt/sdk";
import {
  AppIcon,
  ArrowLeftIcon,
  Columns2Icon,
  PanelLeftCloseIcon,
  PanelLeftOpenIcon,
  PanelRightCloseIcon,
  PanelRightOpenIcon,
  PinIcon,
  SearchIcon,
  XIcon,
  cn,
} from "@noosalt/ui";
import {
  collectLeaves,
  projectDesktopLayout,
  shouldHideTabBar,
} from "../layout/bspTree";
import type {
  DropZone,
  LayoutNode,
  LeafId,
  LeafNode,
  Rect,
  SpaceWorkspaceState,
  SplitId,
  SurfaceId,
} from "../layout/types";
import type { WorkbenchDict } from "../locales";

export interface SpaceFrameProps {
  dict: WorkbenchDict;
  space: SpaceStatusSummary | null;
  workspace: SpaceWorkspaceState;
  installedApps: PackageSummary[];
  spaceInstances: InstanceRecord[];
  instancesBySurface: Map<SurfaceId, InstanceRecord>;
  activeSurfaceId: SurfaceId | null;
  compact: boolean;
  sidebarCollapsed: boolean;
  netRect: Rect;
  pinnedCount: number;
  pinnedOpen: boolean;
  onToggleSidebar: () => void;
  onLaunchApp: (appId: string, opts?: { split?: boolean; pin?: boolean }) => void;
  onFocusSurface: (surfaceId: SurfaceId) => void;
  onPinSurface: (surfaceId: SurfaceId) => void;
  onCloseSurface: (surfaceId: SurfaceId) => void;
  onCompactBack: () => void;
  onSetSplitRatio: (splitId: SplitId, ratio: number) => void;
  onMoveSurfaceToDropZone: (surfaceId: SurfaceId, targetLeafId: LeafId, zone: DropZone) => void;
  onDragSessionChange: (active: boolean) => void;
  onOpenQuickSwitcher: () => void;
  onTogglePinnedPane: () => void;
  onWorkspaceCanvasRef: (el: HTMLDivElement | undefined) => void;
  onSlotRef: (surfaceId: SurfaceId, el: HTMLDivElement | undefined) => void;
}

const TAB_BAR_HEIGHT = 34;

export function SpaceFrame(props: SpaceFrameProps) {
  const [draggingSurface, setDraggingSurface] = createSignal<SurfaceId | null>(null);
  const [hoverDrop, setHoverDrop] = createSignal<{ leafId: LeafId; zone: DropZone } | null>(
    null,
  );
  const [draggingSplitId, setDraggingSplitId] = createSignal<SplitId | null>(null);

  const visibleSurfaceIds = createMemo(() => {
    const proj = projectDesktopLayout(props.workspace, props.netRect);
    return new Set(proj.visibleLeaves.map((v) => v.leaf.activeTab));
  });

  const activeAppId = createMemo(() => {
    const sid = props.activeSurfaceId;
    return sid ? props.instancesBySurface.get(sid)?.appId ?? null : null;
  });

  const runningAppIds = createMemo(() => {
    const set = new Set<string>();
    for (const inst of props.spaceInstances) {
      set.add(inst.appId);
    }
    return set;
  });

  const openDocumentInstances = createMemo(() =>
    props.spaceInstances.filter((inst) => Boolean(inst.activeTarget?.name)),
  );

  const hasMultipleLeaves = createMemo(() => collectLeaves(props.workspace.root).length > 1);

  function instanceLabel(surfaceId: SurfaceId): string {
    const inst = props.instancesBySurface.get(surfaceId);
    if (!inst) return surfaceId;
    if (inst.activeTarget?.name) return `${inst.activeTarget.name}`;
    return inst.name;
  }

  function startDividerDrag(
    splitId: SplitId,
    axis: "horizontal" | "vertical",
    containerEl: HTMLElement,
    ev: PointerEvent,
  ) {
    ev.preventDefault();
    const target = ev.currentTarget as HTMLElement | null;
    target?.setPointerCapture(ev.pointerId);
    setDraggingSplitId(splitId);
    props.onDragSessionChange(true);

    const bounds = containerEl.getBoundingClientRect();
    const onMove = (moveEv: PointerEvent) => {
      const ratio =
        axis === "horizontal"
          ? (moveEv.clientX - bounds.left) / Math.max(1, bounds.width)
          : (moveEv.clientY - bounds.top) / Math.max(1, bounds.height);
      props.onSetSplitRatio(splitId, ratio);
    };
    const onEnd = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onEnd);
      window.removeEventListener("pointercancel", onEnd);
      setDraggingSplitId(null);
      props.onDragSessionChange(false);
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onEnd);
    window.addEventListener("pointercancel", onEnd);
  }

  function renderLeaf(leaf: LeafNode, hideTabBar: boolean) {
    const activeInst = () => props.instancesBySurface.get(leaf.activeTab) ?? null;
    const isFocused = () => props.activeSurfaceId === leaf.activeTab;

    return (
      <div
        data-testid={`bsp-leaf-${leaf.id}`}
        class={cn(
          "relative flex h-full w-full flex-col overflow-hidden bg-transparent",
          hasMultipleLeaves() &&
            "rounded-[10px] border border-[var(--ns-border)]",
          isFocused() &&
            !hideTabBar &&
            hasMultipleLeaves() &&
            "ring-1 ring-[var(--ns-primary)]/40",
        )}
      >
        <Show when={!hideTabBar}>
          <div
            class="wb-chrome flex shrink-0 items-center gap-1 overflow-x-auto border-b px-1.5"
            style={{ height: `${TAB_BAR_HEIGHT}px` }}
          >
            <For each={leaf.tabs}>
              {(surfaceId) => {
                const inst = () => props.instancesBySurface.get(surfaceId);
                const selected = () => leaf.activeTab === surfaceId;
                return (
                  <div
                    role="tab"
                    tabIndex={0}
                    aria-selected={selected()}
                    draggable={true}
                    onDragStart={() => {
                      setDraggingSurface(surfaceId);
                      props.onDragSessionChange(true);
                    }}
                    onDragEnd={() => {
                      setDraggingSurface(null);
                      setHoverDrop(null);
                      props.onDragSessionChange(false);
                    }}
                    onClick={() => props.onFocusSurface(surfaceId)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        props.onFocusSurface(surfaceId);
                      }
                    }}
                    class={cn(
                      "flex h-[26px] max-w-[200px] shrink-0 cursor-pointer items-center gap-1.5 rounded-[8px] px-2 text-xs transition-colors",
                      selected()
                        ? "bg-[var(--ns-surface)] font-medium text-[var(--ns-ink)] shadow-[var(--ns-shadow-xs)]"
                        : "text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)]/70 hover:text-[var(--ns-ink)]",
                    )}
                  >
                    <AppIcon
                      appId={inst()?.appId ?? "com.noosalt.workbench"}
                      iconDataUrl={inst()?.iconDataUrl}
                      size={14}
                    />
                    <span class="truncate">{instanceLabel(surfaceId)}</span>
                    <button
                      type="button"
                      data-testid={`pin-tab-${surfaceId}`}
                      class="flex h-4 w-4 shrink-0 items-center justify-center rounded text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
                      title={props.dict.pinWindow}
                      aria-label={props.dict.pinWindow}
                      onClick={(e) => {
                        e.stopPropagation();
                        props.onPinSurface(surfaceId);
                      }}
                    >
                      <PinIcon size={11} />
                    </button>
                    <button
                      type="button"
                      class="flex h-4 w-4 shrink-0 items-center justify-center rounded text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
                      title={props.dict.close}
                      aria-label={props.dict.close}
                      onClick={(e) => {
                        e.stopPropagation();
                        props.onCloseSurface(surfaceId);
                      }}
                    >
                      <XIcon size={11} />
                    </button>
                  </div>
                );
              }}
            </For>
          </div>
        </Show>

        <div
          ref={(el) => props.onSlotRef(leaf.activeTab, el)}
          data-slot-surface-id={leaf.activeTab}
          class={cn(
            "relative min-h-0 flex-1",
            activeInst()?.lifecycle.state === "Running"
              ? "wb-slot-transparent"
              : "wb-slot-interactive flex items-center justify-center",
          )}
        >
          <Show when={activeInst() && activeInst()!.lifecycle.state !== "Running"}>
            <span class="rounded-full bg-[var(--ns-surface-high)] px-3 py-1 text-xs text-[var(--ns-muted)]">
              {activeInst()?.lifecycle.state === "Resuming"
                ? props.dict.resuming
                : props.dict.dormant}
            </span>
          </Show>

          <Show when={draggingSurface() !== null}>
            <div
              class="absolute inset-0 z-50 grid grid-cols-3 grid-rows-3 gap-1.5 bg-[var(--ns-scrim)] p-2.5 backdrop-blur-[2px]"
              onDragOver={(e) => e.preventDefault()}
            >
              {(
                [
                  { zone: "top" as DropZone, cls: "col-start-2 row-start-1", label: props.dict.dropTop },
                  { zone: "left" as DropZone, cls: "col-start-1 row-start-2", label: props.dict.dropLeft },
                  { zone: "center" as DropZone, cls: "col-start-2 row-start-2", label: props.dict.dropCenter },
                  { zone: "right" as DropZone, cls: "col-start-3 row-start-2", label: props.dict.dropRight },
                  { zone: "bottom" as DropZone, cls: "col-start-2 row-start-3", label: props.dict.dropBottom },
                ] as const
              ).map((entry) => (
                <div
                  class={cn(
                    "flex items-center justify-center rounded-xl border border-dashed text-xs font-medium transition-colors",
                    entry.cls,
                    hoverDrop()?.leafId === leaf.id && hoverDrop()?.zone === entry.zone
                      ? "border-[var(--ns-primary)] bg-[var(--ns-primary-container)]/80 text-[var(--ns-on-primary-container)]"
                      : "border-[var(--ns-border)] bg-[var(--ns-surface)]/80 text-[var(--ns-muted)]",
                  )}
                  onDragEnter={() => setHoverDrop({ leafId: leaf.id, zone: entry.zone })}
                  onDragOver={(e) => e.preventDefault()}
                  onDrop={(e) => {
                    e.preventDefault();
                    const dragged = draggingSurface();
                    setDraggingSurface(null);
                    setHoverDrop(null);
                    props.onDragSessionChange(false);
                    if (dragged) {
                      props.onMoveSurfaceToDropZone(dragged, leaf.id, entry.zone);
                    }
                  }}
                >
                  {entry.label}
                </div>
              ))}
            </div>
          </Show>
        </div>
      </div>
    );
  }

  function renderNode(node: LayoutNode, hideTabBar: boolean) {
    if (node.kind === "leaf") {
      return renderLeaf(node, hideTabBar);
    }
    let splitContainer: HTMLDivElement | undefined;
    const isH = node.axis === "horizontal";
    const firstPct = `calc(${(node.ratio * 100).toFixed(2)}% - 3px)`;
    const secondPct = `calc(${((1 - node.ratio) * 100).toFixed(2)}% - 3px)`;

    return (
      <div
        ref={(el) => {
          splitContainer = el;
        }}
        data-testid={`bsp-split-${node.axis}`}
        class={cn("flex h-full w-full min-h-0 min-w-0", isH ? "flex-row" : "flex-col")}
      >
        <div
          class="min-h-0 min-w-0"
          style={isH ? { width: firstPct, height: "100%" } : { height: firstPct, width: "100%" }}
        >
          {renderNode(node.first, hideTabBar)}
        </div>
        <div
          role="separator"
          aria-orientation={isH ? "vertical" : "horizontal"}
          data-dragging={draggingSplitId() === node.id ? "true" : "false"}
          class={cn("shrink-0", isH ? "wb-divider-h w-1.5" : "wb-divider-v h-1.5")}
          onPointerDown={(ev) => {
            if (splitContainer) {
              startDividerDrag(node.id, node.axis, splitContainer, ev);
            }
          }}
        />
        <div
          class="min-h-0 min-w-0"
          style={
            isH ? { width: secondPct, height: "100%" } : { height: secondPct, width: "100%" }
          }
        >
          {renderNode(node.second, hideTabBar)}
        </div>
      </div>
    );
  }

  const projection = () => projectDesktopLayout(props.workspace, props.netRect);

  return (
    <main
      data-testid="workbench-space-frame"
      class={cn(
        "flex h-full min-w-0 flex-1 overflow-hidden bg-transparent",
        props.compact ? "flex-col" : "flex-row",
      )}
    >
      <Show
        when={!props.compact}
        fallback={
          <header class="wb-chrome flex h-11 shrink-0 items-center justify-between gap-2 border-b px-2.5">
            <button
              type="button"
              data-testid="compact-back-btn"
              class="flex h-8 items-center gap-1.5 rounded-lg px-2 text-xs font-medium text-[var(--ns-ink)] hover:bg-[var(--ns-surface-high)]"
              onClick={props.onCompactBack}
            >
              <ArrowLeftIcon size={15} />
              <span>{props.dict.back}</span>
            </button>
            <span class="min-w-0 flex-1 truncate text-center text-sm font-medium text-[var(--ns-ink)]">
              {props.activeSurfaceId ? instanceLabel(props.activeSurfaceId) : props.space?.name}
            </span>
            <Show when={props.activeSurfaceId}>
              {(sid) => (
                <button
                  type="button"
                  data-testid="compact-close-btn"
                  class="flex h-8 w-8 items-center justify-center rounded-lg text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
                  title={props.dict.close}
                  aria-label={props.dict.close}
                  onClick={() => props.onCloseSurface(sid())}
                >
                  <XIcon size={15} />
                </button>
              )}
            </Show>
          </header>
        }
      >
        <aside
          data-testid="space-app-sidebar"
          class={cn(
            "wb-chrome flex h-full shrink-0 flex-col border-r transition-[width] duration-150",
            props.sidebarCollapsed ? "w-[52px]" : "w-[208px]",
          )}
        >
          <div
            class={cn(
              "flex h-11 shrink-0 items-center border-b border-[var(--ns-border)]",
              props.sidebarCollapsed ? "justify-center px-1" : "justify-between gap-1.5 px-3",
            )}
          >
            <Show when={!props.sidebarCollapsed}>
              <div class="min-w-0 flex-1">
                <div class="truncate text-[13.5px] font-semibold text-[var(--ns-ink)]">
                  {props.space?.name ?? props.dict.coldStartTitle}
                </div>
              </div>
            </Show>
            <button
              type="button"
              data-testid="toggle-space-sidebar"
              class="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg text-[var(--ns-muted)] transition-colors hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]"
              title={
                props.sidebarCollapsed
                  ? props.dict.expandSidebar
                  : props.dict.collapseSidebar
              }
              aria-label={
                props.sidebarCollapsed
                  ? props.dict.expandSidebar
                  : props.dict.collapseSidebar
              }
              onClick={props.onToggleSidebar}
            >
              <Show when={props.sidebarCollapsed} fallback={<PanelLeftCloseIcon size={15} />}>
                <PanelLeftOpenIcon size={15} />
              </Show>
            </button>
          </div>

          <div
            class={cn(
              "flex-1 overflow-y-auto",
              props.sidebarCollapsed ? "flex flex-col items-center gap-1.5 py-2" : "space-y-4 p-2",
            )}
          >
            <section class={props.sidebarCollapsed ? "flex flex-col items-center gap-1" : "space-y-0.5"}>
              <Show when={!props.sidebarCollapsed}>
                <div class="px-2 pb-1 text-[10.5px] font-bold tracking-[0.06em] text-[var(--ns-muted)] uppercase">
                  {props.dict.apps}
                </div>
              </Show>
              <For each={props.installedApps}>
                {(app) => {
                  const isActive = () => activeAppId() === app.appId;
                  const isRunning = () => runningAppIds().has(app.appId);
                  return (
                    <Show
                      when={!props.sidebarCollapsed}
                      fallback={
                        <button
                          type="button"
                          data-testid={`space-app-${app.appId}`}
                          class={cn(
                            "relative flex h-9 w-9 items-center justify-center rounded-[11px] transition-colors",
                            isActive()
                              ? "bg-[var(--ns-secondary-container)] text-[var(--ns-on-secondary-container)]"
                              : "text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]",
                          )}
                          title={app.name}
                          aria-label={app.name}
                          onClick={(e) =>
                            props.onLaunchApp(app.appId, { split: e.metaKey || e.ctrlKey })
                          }
                        >
                          <AppIcon appId={app.appId} iconDataUrl={app.iconDataUrl} size={18} />
                          <Show when={isRunning() && !isActive()}>
                            <span class="absolute right-1 bottom-1 h-1.5 w-1.5 rounded-full bg-[var(--ns-primary)]/70" />
                          </Show>
                        </button>
                      }
                    >
                      <div
                        class={cn(
                          "group flex items-center gap-0.5 rounded-[10px] px-1 transition-colors",
                          isActive()
                            ? "bg-[var(--ns-secondary-container)] text-[var(--ns-on-secondary-container)]"
                            : "text-[var(--ns-ink)] hover:bg-[var(--ns-surface-high)]/70",
                        )}
                      >
                        <button
                          type="button"
                          data-testid={`space-app-${app.appId}`}
                          class="flex h-8 min-w-0 flex-1 items-center gap-2.5 px-1.5 text-left text-[13px] font-medium"
                          onClick={(e) =>
                            props.onLaunchApp(app.appId, { split: e.metaKey || e.ctrlKey })
                          }
                        >
                          <AppIcon appId={app.appId} iconDataUrl={app.iconDataUrl} size={17} />
                          <span class="min-w-0 flex-1 truncate">{app.name}</span>
                          <Show when={isRunning() && !isActive()}>
                            <span class="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--ns-primary)]/65" />
                          </Show>
                        </button>
                        <button
                          type="button"
                          data-testid={`pin-app-${app.appId}`}
                          class="flex h-6 w-6 shrink-0 items-center justify-center rounded-[7px] text-[var(--ns-muted)] opacity-0 transition group-hover:opacity-100 hover:bg-[var(--ns-surface-highest)] hover:text-[var(--ns-ink)]"
                          title={props.dict.pinWindow}
                          aria-label={props.dict.pinWindow}
                          onClick={(e) => {
                            e.stopPropagation();
                            props.onLaunchApp(app.appId, { pin: true });
                          }}
                        >
                          <PinIcon size={12} />
                        </button>
                        <button
                          type="button"
                          class="flex h-6 w-6 shrink-0 items-center justify-center rounded-[7px] text-[var(--ns-muted)] opacity-0 transition group-hover:opacity-100 hover:bg-[var(--ns-surface-highest)] hover:text-[var(--ns-ink)]"
                          title={props.dict.dropRight}
                          aria-label={props.dict.dropRight}
                          onClick={(e) => {
                            e.stopPropagation();
                            props.onLaunchApp(app.appId, { split: true });
                          }}
                        >
                          <Columns2Icon size={13} />
                        </button>
                      </div>
                    </Show>
                  );
                }}
              </For>
            </section>

            <Show when={!props.sidebarCollapsed && openDocumentInstances().length > 0}>
              <section class="space-y-0.5">
                <div class="px-2 pb-1 text-[10.5px] font-bold tracking-[0.06em] text-[var(--ns-muted)] uppercase">
                  {props.dict.openWindows}
                </div>
                <For each={openDocumentInstances()}>
                  {(inst) => {
                    const isFocused = () => props.activeSurfaceId === inst.surfaceId;
                    const isSplitVisible = () => visibleSurfaceIds().has(inst.surfaceId);
                    return (
                      <div
                        class={cn(
                          "group flex items-center gap-0.5 rounded-[10px] px-1 transition-colors",
                          isFocused()
                            ? "bg-[var(--ns-secondary-container)] text-[var(--ns-on-secondary-container)]"
                            : isSplitVisible()
                              ? "bg-[var(--ns-primary-container)]/35 text-[var(--ns-ink)]"
                              : "text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)]/70 hover:text-[var(--ns-ink)]",
                        )}
                      >
                        <button
                          type="button"
                          class="flex h-7 min-w-0 flex-1 items-center gap-2 px-1.5 text-left text-xs font-medium"
                          onClick={() => props.onFocusSurface(inst.surfaceId)}
                        >
                          <AppIcon appId={inst.appId} iconDataUrl={inst.iconDataUrl} size={14} />
                          <span class="min-w-0 flex-1 truncate">
                            {inst.activeTarget?.name ?? inst.name}
                          </span>
                        </button>
                        <button
                          type="button"
                          class="flex h-5 w-5 shrink-0 items-center justify-center rounded text-[var(--ns-muted)] opacity-0 transition group-hover:opacity-100 hover:bg-[var(--ns-surface-highest)] hover:text-[var(--ns-ink)]"
                          title={props.dict.pinWindow}
                          aria-label={props.dict.pinWindow}
                          onClick={(e) => {
                            e.stopPropagation();
                            props.onPinSurface(inst.surfaceId);
                          }}
                        >
                          <PinIcon size={11} />
                        </button>
                        <button
                          type="button"
                          class="flex h-5 w-5 shrink-0 items-center justify-center rounded text-[var(--ns-muted)] opacity-0 transition group-hover:opacity-100 hover:bg-[var(--ns-surface-highest)] hover:text-[var(--ns-ink)]"
                          title={props.dict.close}
                          aria-label={props.dict.close}
                          onClick={(e) => {
                            e.stopPropagation();
                            props.onCloseSurface(inst.surfaceId);
                          }}
                        >
                          <XIcon size={11} />
                        </button>
                      </div>
                    );
                  }}
                </For>
              </section>
            </Show>
          </div>

          <div
            class={cn(
              "flex shrink-0 border-t border-[var(--ns-border)] p-2",
              props.sidebarCollapsed ? "flex-col items-center gap-1" : "items-center gap-1.5",
            )}
          >
            <button
              type="button"
              data-testid="open-quick-switcher"
              class={cn(
                "flex items-center justify-center gap-1.5 rounded-lg border border-[var(--ns-border)] text-xs text-[var(--ns-muted)] transition-colors hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]",
                props.sidebarCollapsed ? "h-8 w-8" : "h-8 flex-1 px-2.5",
              )}
              title={props.dict.quickSwitcher}
              aria-label={props.dict.quickSwitcher}
              onClick={props.onOpenQuickSwitcher}
            >
              <SearchIcon size={14} />
              <Show when={!props.sidebarCollapsed}>
                <span class="flex-1 truncate text-left">{props.dict.quickSwitcher}</span>
                <span class="text-[10.5px] opacity-70">⌘K</span>
              </Show>
            </button>
            <Show when={props.pinnedCount > 0}>
              <button
                type="button"
                data-testid="toggle-pinned-pane"
                class={cn(
                  "relative flex h-8 w-8 shrink-0 items-center justify-center rounded-lg transition-colors",
                  props.pinnedOpen
                    ? "bg-[var(--ns-primary-container)] text-[var(--ns-on-primary-container)]"
                    : "text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]",
                )}
                title={
                  props.pinnedOpen ? props.dict.collapsePinnedPane : props.dict.showPinnedPane
                }
                aria-label={
                  props.pinnedOpen ? props.dict.collapsePinnedPane : props.dict.showPinnedPane
                }
                onClick={props.onTogglePinnedPane}
              >
                <Show when={props.pinnedOpen} fallback={<PanelRightOpenIcon size={15} />}>
                  <PanelRightCloseIcon size={15} />
                </Show>
                <Show when={!props.pinnedOpen && props.pinnedCount > 0}>
                  <span class="absolute -top-0.5 -right-0.5 flex h-3.5 min-w-3.5 items-center justify-center rounded-full bg-[var(--ns-primary)] px-1 text-[9px] font-bold text-[var(--ns-on-primary)]">
                    {props.pinnedCount}
                  </span>
                </Show>
              </button>
            </Show>
          </div>
        </aside>
      </Show>

      <div class="flex h-full min-w-0 flex-1 flex-col overflow-hidden bg-transparent">
        <Show when={!props.compact && projection().narrowFallbackActive}>
          <div
            data-testid="narrow-fallback-bar"
            class="wb-chrome flex h-8 shrink-0 items-center gap-1.5 overflow-x-auto border-b px-2.5 text-xs"
          >
            <span class="shrink-0 text-[var(--ns-muted)]">
              {props.dict.narrowPaneBanner}:
            </span>
            <For
              each={[
                ...projection().visibleLeaves.map((v) => v.leaf),
                ...projection().hiddenLeaves,
              ]}
            >
              {(leaf) => {
                const isVisible = () =>
                  projection().visibleLeaves.some((v) => v.leaf.id === leaf.id);
                return (
                  <button
                    type="button"
                    class={cn(
                      "shrink-0 rounded-md px-2 py-0.5 text-xs",
                      isVisible()
                        ? "bg-[var(--ns-primary-container)] font-medium text-[var(--ns-on-primary-container)]"
                        : "text-[var(--ns-muted)] hover:bg-[var(--ns-surface-high)]",
                    )}
                    onClick={() => props.onFocusSurface(leaf.activeTab)}
                  >
                    {instanceLabel(leaf.activeTab)}
                  </button>
                );
              }}
            </For>
          </div>
        </Show>

        <div
          ref={(el) => props.onWorkspaceCanvasRef(el)}
          class={cn(
            "relative min-h-0 flex-1 overflow-hidden bg-transparent",
            !props.compact && hasMultipleLeaves() && "bg-[var(--ns-bg)] p-1.5",
          )}
        >
          <Show
            when={props.compact}
            fallback={
              <Show
                when={props.workspace.root}
                fallback={
                  <div class="wb-slot-interactive flex h-full w-full flex-col items-center justify-center gap-2 p-6 text-center">
                    <div class="text-sm font-medium text-[var(--ns-ink)]">
                      {props.space ? props.dict.emptySpaceTitle : props.dict.coldStartTitle}
                    </div>
                    <Show when={props.space}>
                      <div class="text-xs text-[var(--ns-muted)]">
                        {props.dict.emptySpaceHint}
                      </div>
                    </Show>
                  </div>
                }
              >
                {(root) => (
                  <>
                    {(() => {
                      const currentRoot = root();
                      const proj = projection();
                      return proj.narrowFallbackActive && proj.visibleLeaves[0]
                        ? renderLeaf(proj.visibleLeaves[0]!.leaf, false)
                        : renderNode(currentRoot, shouldHideTabBar(currentRoot));
                    })()}
                  </>
                )}
              </Show>
            }
          >
            <Show when={props.activeSurfaceId}>
              {(sid) => (
                <div
                  ref={(el) => props.onSlotRef(sid(), el)}
                  data-slot-surface-id={sid()}
                  class={cn(
                    "h-full w-full",
                    props.instancesBySurface.get(sid())?.lifecycle.state === "Running"
                      ? "wb-slot-transparent"
                      : "wb-slot-interactive flex items-center justify-center",
                  )}
                >
                  <Show
                    when={
                      props.instancesBySurface.get(sid()) &&
                      props.instancesBySurface.get(sid())!.lifecycle.state !== "Running"
                    }
                  >
                    <span class="rounded-full bg-[var(--ns-surface-high)] px-3 py-1 text-xs text-[var(--ns-muted)]">
                      {props.instancesBySurface.get(sid())?.lifecycle.state === "Resuming"
                        ? props.dict.resuming
                        : props.dict.dormant}
                    </span>
                  </Show>
                </div>
              )}
            </Show>
          </Show>
        </div>
      </div>
    </main>
  );
}

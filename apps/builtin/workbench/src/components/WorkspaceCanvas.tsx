import { For, Show, createMemo, createSignal, onCleanup } from "solid-js";
import {
  type InstanceRecord,
  type SpaceStatusSummary,
} from "@spacekernel/sdk";
import { useLocale } from "@spacekernel/sdk-solid";
import {
  AppIcon,
  ArrowLeftIcon,
  LayoutGridIcon,
  PinIcon,
  XIcon,
  cn,
} from "@spacekernel/ui";
import {
  DROP_PLACEHOLDER_SURFACE_ID,
  collectLeaves,
  computeLeafRects,
  projectDesktopLayout,
} from "../layout/bspTree";
import { resolveInstanceTitle } from "../layout/instanceTitle";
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

export interface DragPreviewTarget {
  surfaceId: SurfaceId;
  targetLeafId: LeafId;
  zone: DropZone;
}

export type ChromeFlightPhase = "pending" | "flying";

export interface WorkspaceCanvasProps {
  dict: WorkbenchDict;
  hasSpaces: boolean;
  hasWallpaper: boolean;
  workspace: SpaceWorkspaceState;
  previewWorkspace?: SpaceWorkspaceState | null;
  spacesByHex: ReadonlyMap<string, SpaceStatusSummary>;
  instancesBySurface: Map<SurfaceId, InstanceRecord>;
  chromeFlightBySurface?: ReadonlyMap<SurfaceId, ChromeFlightPhase>;
  activeSurfaceId: SurfaceId | null;
  compact: boolean;
  netRect: Rect;
  onOpenDrawer: () => void;
  onFocusSurface: (surfaceId: SurfaceId) => void;
  onPinSurface: (surfaceId: SurfaceId) => void;
  onCloseSurface: (surfaceId: SurfaceId) => void;
  onCompactBack: () => void;
  onSetSplitRatio: (splitId: SplitId, ratio: number) => void;
  onMoveSurfaceToDropZone: (
    surfaceId: SurfaceId,
    targetLeafId: LeafId,
    zone: DropZone,
  ) => void;
  onDragPreviewChange?: (preview: DragPreviewTarget | null) => void;
  onDragSessionChange: (active: boolean) => void;
  onWorkspaceCanvasRef: (el: HTMLDivElement | undefined) => void;
  onSlotRef: (surfaceId: SurfaceId, el: HTMLDivElement | undefined) => void;
}

const TAB_BAR_HEIGHT = 36;
const DRAG_THRESHOLD_PX = 6;
const EDGE_BAND_RATIO = 0.28;

function resolveZoneInLeaf(
  clientX: number,
  clientY: number,
  rect: Rect,
): DropZone {
  const localX = clientX - rect.x;
  const localY = clientY - rect.y;
  if (localY <= TAB_BAR_HEIGHT) {
    return "center";
  }
  const bodyY = localY - TAB_BAR_HEIGHT;
  const bodyH = Math.max(1, rect.height - TAB_BAR_HEIGHT);
  const w = Math.max(1, rect.width);
  const rx = localX / w;
  const ry = bodyY / bodyH;
  const distLeft = rx;
  const distRight = 1 - rx;
  const distTop = ry;
  const distBottom = 1 - ry;
  const minDist = Math.min(distLeft, distRight, distTop, distBottom);
  if (minDist > EDGE_BAND_RATIO) {
    return "center";
  }
  if (minDist === distTop) return "top";
  if (minDist === distBottom) return "bottom";
  if (minDist === distLeft) return "left";
  return "right";
}

/**
 * Single unified BSP tiling workspace canvas.
 * Windows from any Space or global app live together cleanly, with Space-scoped tabs
 * carrying an explicit low-contrast Space context badge and live pointer-driven layout displacement.
 */
export function WorkspaceCanvas(props: WorkspaceCanvasProps) {
  const locale = useLocale();
  const [draggingSurface, setDraggingSurface] = createSignal<SurfaceId | null>(null);
  const [dragPointer, setDragPointer] = createSignal<{ x: number; y: number } | null>(
    null,
  );
  const [hoverDrop, setHoverDrop] = createSignal<{
    leafId: LeafId;
    zone: DropZone;
  } | null>(null);
  const [draggingSplitId, setDraggingSplitId] = createSignal<SplitId | null>(null);
  let canvasContainerEl: HTMLDivElement | undefined;
  let activeCleanupDrag: (() => void) | null = null;
  let suppressNextTabClick = false;

  onCleanup(() => {
    activeCleanupDrag?.();
    activeCleanupDrag = null;
  });

  const renderedWorkspace = createMemo(
    () => props.previewWorkspace ?? props.workspace,
  );

  const hasMultipleLeaves = createMemo(
    () => collectLeaves(renderedWorkspace().root).length > 1,
  );

  function instanceLabel(surfaceId: SurfaceId): string {
    const inst = props.instancesBySurface.get(surfaceId);
    if (!inst) return surfaceId;
    return resolveInstanceTitle(inst, locale());
  }

  function instanceSpaceBadge(surfaceId: SurfaceId): string | null {
    const inst = props.instancesBySurface.get(surfaceId);
    if (!inst || inst.domainKind !== "space") return null;
    return props.spacesByHex.get(inst.domainId.toLowerCase())?.name ?? null;
  }

  function zoneHintLabel(zone: DropZone): string {
    switch (zone) {
      case "top":
        return props.dict.dropTop;
      case "bottom":
        return props.dict.dropBottom;
      case "left":
        return props.dict.dropLeft;
      case "right":
        return props.dict.dropRight;
      case "center":
        return props.dict.dropCenter;
    }
  }

  function startTabDrag(surfaceId: SurfaceId, ev: PointerEvent) {
    if (props.compact || ev.button !== 0) return;
    activeCleanupDrag?.();

    const startX = ev.clientX;
    const startY = ev.clientY;
    let started = false;
    let baseLeafRects: Array<{ leafId: LeafId; rect: Rect }> = [];

    const captureBaseLeafRects = () => {
      const baseRect: Rect = canvasContainerEl
        ? (() => {
            const bounds = canvasContainerEl.getBoundingClientRect();
            return {
              x: Math.round(bounds.left),
              y: Math.round(bounds.top),
              width: Math.max(1, Math.round(bounds.width)),
              height: Math.max(1, Math.round(bounds.height)),
            };
          })()
        : {
            x: props.netRect.x,
            y: props.netRect.y,
            width: Math.max(1, props.netRect.width),
            height: Math.max(1, props.netRect.height),
          };
      const map = computeLeafRects(props.workspace.root, baseRect, 6);
      baseLeafRects = Array.from(map.entries()).map(([leafId, rect]) => ({
        leafId,
        rect,
      }));
    };

    const updateHoverFromPointer = (clientX: number, clientY: number) => {
      let found: { leafId: LeafId; zone: DropZone } | null = null;
      for (const entry of baseLeafRects) {
        const r = entry.rect;
        if (
          clientX >= r.x &&
          clientX <= r.x + r.width &&
          clientY >= r.y &&
          clientY <= r.y + r.height
        ) {
          found = {
            leafId: entry.leafId,
            zone: resolveZoneInLeaf(clientX, clientY, r),
          };
          break;
        }
      }
      const prev = hoverDrop();
      if (prev?.leafId !== found?.leafId || prev?.zone !== found?.zone) {
        setHoverDrop(found);
        props.onDragPreviewChange?.(
          found
            ? { surfaceId, targetLeafId: found.leafId, zone: found.zone }
            : null,
        );
      }
    };

    const cleanupListeners = () => {
      window.removeEventListener("pointermove", onMove, true);
      window.removeEventListener("pointerup", onUp, true);
      window.removeEventListener("pointercancel", onCancel, true);
      window.removeEventListener("keydown", onKeyDown, true);
      if (activeCleanupDrag === cancelAll) activeCleanupDrag = null;
    };

    const finishDrag = (commit: boolean) => {
      cleanupListeners();
      if (!started) return;
      const finalTarget = hoverDrop();
      setDraggingSurface(null);
      setDragPointer(null);
      setHoverDrop(null);
      props.onDragPreviewChange?.(null);
      if (commit && finalTarget) {
        props.onMoveSurfaceToDropZone(
          surfaceId,
          finalTarget.leafId,
          finalTarget.zone,
        );
      }
      props.onDragSessionChange(false);
    };

    const cancelAll = () => finishDrag(false);

    const onMove = (moveEv: PointerEvent) => {
      const dx = moveEv.clientX - startX;
      const dy = moveEv.clientY - startY;
      if (!started) {
        if (Math.hypot(dx, dy) < DRAG_THRESHOLD_PX) return;
        started = true;
        suppressNextTabClick = true;
        captureBaseLeafRects();
        setDraggingSurface(surfaceId);
        props.onDragSessionChange(true);
      }
      moveEv.preventDefault();
      setDragPointer({ x: moveEv.clientX, y: moveEv.clientY });
      updateHoverFromPointer(moveEv.clientX, moveEv.clientY);
    };

    const onUp = (upEv: PointerEvent) => {
      if (started) {
        upEv.preventDefault();
        window.setTimeout(() => {
          suppressNextTabClick = false;
        }, 0);
      }
      finishDrag(true);
    };

    const onCancel = () => {
      suppressNextTabClick = false;
      finishDrag(false);
    };

    const onKeyDown = (keyEv: KeyboardEvent) => {
      if (keyEv.key === "Escape") {
        keyEv.preventDefault();
        suppressNextTabClick = false;
        finishDrag(false);
      }
    };

    activeCleanupDrag = cancelAll;
    window.addEventListener("pointermove", onMove, true);
    window.addEventListener("pointerup", onUp, true);
    window.addEventListener("pointercancel", onCancel, true);
    window.addEventListener("keydown", onKeyDown, true);
  }

  function startDividerDrag(
    splitId: SplitId,
    axis: "horizontal" | "vertical",
    containerEl: HTMLElement,
    ev: PointerEvent,
  ) {
    ev.preventDefault();
    activeCleanupDrag?.();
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
    const cleanup = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onEnd);
      window.removeEventListener("pointercancel", onEnd);
      if (activeCleanupDrag === cleanup) activeCleanupDrag = null;
    };
    const onEnd = () => {
      cleanup();
      setDraggingSplitId(null);
      props.onDragSessionChange(false);
    };
    activeCleanupDrag = () => {
      cleanup();
      setDraggingSplitId(null);
      props.onDragSessionChange(false);
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onEnd);
    window.addEventListener("pointercancel", onEnd);
  }

  function renderLeaf(leaf: LeafNode) {
    const isPlaceholderPane = () => leaf.activeTab === DROP_PLACEHOLDER_SURFACE_ID;
    const hasPlaceholderTab = () =>
      !isPlaceholderPane() && leaf.tabs.includes(DROP_PLACEHOLDER_SURFACE_ID);
    const activeInst = () =>
      isPlaceholderPane()
        ? null
        : (props.instancesBySurface.get(leaf.activeTab) ?? null);
    const isFocused = () =>
      !isPlaceholderPane() && props.activeSurfaceId === leaf.activeTab;
    const draggedInst = () => {
      const sid = draggingSurface();
      return sid ? (props.instancesBySurface.get(sid) ?? null) : null;
    };

    if (isPlaceholderPane()) {
      const draggedSid = draggingSurface();
      const zone = hoverDrop()?.zone ?? "center";
      return (
        <div
          data-testid="bsp-drop-placeholder"
          class="ns-anim-fade flex h-full w-full flex-col items-center justify-center gap-2 rounded-[10px] border-2 border-dashed border-[var(--ui-primary)]/65 bg-[var(--ui-primary-container)]/20 p-4 text-center transition-all duration-150"
        >
          <Show when={draggedSid}>
            {(sid) => (
              <div class="inline-flex items-center gap-2 rounded-xl border border-[var(--ui-primary)]/35 bg-[var(--ui-surface)]/90 px-3 py-1.5 shadow-sm">
                <AppIcon
                  appId={draggedInst()?.appId ?? "sys.workbench"}
                  iconDataUrl={draggedInst()?.iconDataUrl}
                  size={16}
                />
                <span class="max-w-[200px] truncate text-xs font-semibold text-[var(--ui-ink)]">
                  {instanceLabel(sid())}
                </span>
              </div>
            )}
          </Show>
          <span class="text-[0.6875rem] font-medium text-[var(--ui-primary)]">
            {zoneHintLabel(zone)}
          </span>
        </div>
      );
    }

    const leafFlightPhase = () =>
      leaf.tabs.length === 1
        ? props.chromeFlightBySurface?.get(leaf.activeTab)
        : undefined;

    return (
      <div
        data-testid={`bsp-leaf-${leaf.id}`}
        class={cn(
          "relative flex h-full w-full flex-col bg-transparent transition-[border-color,box-shadow] duration-150",
          leafFlightPhase() ? "overflow-visible" : "overflow-hidden",
          hasMultipleLeaves() &&
            (leafFlightPhase()
              ? "rounded-[10px] border border-transparent"
              : "rounded-[10px] border border-[var(--ui-border)]"),
          isFocused() &&
            hasMultipleLeaves() &&
            !leafFlightPhase() &&
            "ring-1 ring-[var(--ui-primary)]/40",
          hasPlaceholderTab() &&
            "rounded-[10px] border-2 border-dashed border-[var(--ui-primary)]/65",
        )}
      >
        <div
          role="tablist"
          aria-label={props.dict.openWindows}
          data-testid="window-tab-bar"
          data-chrome-surface-id={leaf.tabs.length === 1 ? leaf.activeTab : undefined}
          data-chrome-flight={leafFlightPhase() ?? "idle"}
          class={cn(
            "wb-chrome flex h-9 shrink-0 items-center gap-1 overflow-x-auto border-b px-1.5 [scrollbar-width:none] [&::-webkit-scrollbar]:hidden",
            leafFlightPhase() === "pending" && "wb-chrome-flight-pending",
            leafFlightPhase() === "flying" && "wb-chrome-in-flight",
          )}
        >
            <For each={leaf.tabs}>
              {(surfaceId) => {
                if (surfaceId === DROP_PLACEHOLDER_SURFACE_ID) {
                  const draggedSid = draggingSurface();
                  return (
                    <div
                      data-testid="tab-drop-placeholder"
                      class="ns-anim-pop flex h-7 max-w-[14rem] shrink-0 items-center gap-1.5 rounded-[0.5rem] border border-dashed border-[var(--ui-primary)]/70 bg-[var(--ui-primary-container)]/30 px-2 text-xs font-medium text-[var(--ui-primary)]"
                    >
                      <Show when={draggedSid}>
                        {(sid) => (
                          <>
                            <AppIcon
                              appId={draggedInst()?.appId ?? "sys.workbench"}
                              iconDataUrl={draggedInst()?.iconDataUrl}
                              size={14}
                            />
                            <span class="truncate">{instanceLabel(sid())}</span>
                          </>
                        )}
                      </Show>
                    </div>
                  );
                }
                const inst = () => props.instancesBySurface.get(surfaceId);
                const selected = () => leaf.activeTab === surfaceId;
                const badge = () => instanceSpaceBadge(surfaceId);
                return (
                  <div
                    role="tab"
                    tabIndex={0}
                    aria-selected={selected()}
                    onPointerDown={(e) => startTabDrag(surfaceId, e)}
                    onMouseDown={(e) => {
                      if (e.button === 1) e.preventDefault();
                    }}
                    onAuxClick={(e) => {
                      if (e.button === 1) {
                        e.preventDefault();
                        props.onCloseSurface(surfaceId);
                      }
                    }}
                    onClick={() => {
                      if (suppressNextTabClick) return;
                      props.onFocusSurface(surfaceId);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        props.onFocusSurface(surfaceId);
                      }
                    }}
                    class={cn(
                      "group flex h-7 max-w-[16.5rem] shrink-0 cursor-pointer items-center gap-1.5 rounded-[0.5rem] px-2 text-xs transition-all duration-150",
                      selected()
                        ? "wb-tab-active"
                        : "text-[var(--ui-muted)] hover:bg-[var(--ui-surface-high)]/70 hover:text-[var(--ui-ink)]",
                    )}
                  >
                    <AppIcon
                      appId={inst()?.appId ?? "sys.workbench"}
                      iconDataUrl={inst()?.iconDataUrl}
                      size={15}
                    />
                    <span class="truncate">{instanceLabel(surfaceId)}</span>
                    <Show when={inst()?.windowDirty}>
                      <span
                        data-testid="tab-dirty-dot"
                        class="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--ui-primary)]"
                        aria-hidden="true"
                      />
                    </Show>
                    <Show when={badge()}>
                      {(spaceName) => (
                        <span
                          data-testid="tab-space-badge"
                          class="max-w-[6rem] shrink-0 truncate rounded-md bg-[var(--ui-surface-high)] px-1.5 py-px text-[0.65rem] font-medium text-[var(--ui-muted)]"
                        >
                          {spaceName()}
                        </span>
                      )}
                    </Show>
                    <button
                      type="button"
                      data-testid={`pin-tab-${surfaceId}`}
                      class={cn(
                        "flex h-[1.375rem] w-[1.375rem] shrink-0 items-center justify-center rounded-md text-[var(--ui-muted)] transition-opacity hover:bg-[var(--ui-surface-high)] hover:text-[var(--ui-ink)]",
                        selected()
                          ? "opacity-75 hover:opacity-100"
                          : "opacity-0 group-hover:opacity-100",
                      )}
                      title={props.dict.pinWindow}
                      aria-label={props.dict.pinWindow}
                      onPointerDown={(e) => e.stopPropagation()}
                      onClick={(e) => {
                        e.stopPropagation();
                        props.onPinSurface(surfaceId);
                      }}
                    >
                      <PinIcon size={12} />
                    </button>
                    <button
                      type="button"
                      class="flex h-[1.375rem] w-[1.375rem] shrink-0 items-center justify-center rounded-md text-[var(--ui-muted)] hover:bg-[var(--ui-surface-high)] hover:text-[var(--ui-ink)]"
                      title={props.dict.close}
                      aria-label={props.dict.close}
                      onPointerDown={(e) => e.stopPropagation()}
                      onClick={(e) => {
                        e.stopPropagation();
                        props.onCloseSurface(surfaceId);
                      }}
                    >
                      <XIcon size={12} />
                    </button>
                  </div>
                );
              }}
            </For>
        </div>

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
            <span class="rounded-full bg-[var(--ui-surface-high)] px-3 py-1 text-xs text-[var(--ui-muted)]">
              {activeInst()?.lifecycle.state === "Resuming"
                ? props.dict.resuming
                : props.dict.dormant}
            </span>
          </Show>
        </div>
      </div>
    );
  }

  function renderNode(node: LayoutNode) {
    if (node.kind === "leaf") {
      return renderLeaf(node);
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
          style={
            isH
              ? { width: firstPct, height: "100%" }
              : { height: firstPct, width: "100%" }
          }
        >
          {renderNode(node.first)}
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
          onDblClick={() => props.onSetSplitRatio(node.id, 0.5)}
        />
        <div
          class="min-h-0 min-w-0"
          style={
            isH
              ? { width: secondPct, height: "100%" }
              : { height: secondPct, width: "100%" }
          }
        >
          {renderNode(node.second)}
        </div>
      </div>
    );
  }

  const projection = () => projectDesktopLayout(renderedWorkspace(), props.netRect);
  const anyChromeInFlight = createMemo(
    () => (props.chromeFlightBySurface?.size ?? 0) > 0,
  );
  const compactFlightPhase = createMemo(() => {
    const sid = props.activeSurfaceId;
    return sid ? props.chromeFlightBySurface?.get(sid) : undefined;
  });

  return (
    <main
      data-testid="workbench-canvas"
      class={cn(
        "flex h-full min-w-0 flex-1 flex-col bg-transparent",
        anyChromeInFlight() ? "overflow-visible" : "overflow-hidden",
      )}
    >
      <Show when={props.compact}>
        <header
          data-testid="compact-window-header"
          data-chrome-surface-id={props.activeSurfaceId ?? undefined}
          data-chrome-flight={compactFlightPhase() ?? "idle"}
          class={cn(
            "wb-chrome grid h-11 shrink-0 grid-cols-[1fr_minmax(0,auto)_1fr] items-center gap-2 border-b px-2.5",
            compactFlightPhase() === "pending" && "wb-chrome-flight-pending",
            compactFlightPhase() === "flying" && "wb-chrome-in-flight",
          )}
        >
          <button
            type="button"
            data-testid="compact-back-btn"
            class="flex h-8 w-fit shrink-0 items-center gap-1.5 justify-self-start whitespace-nowrap rounded-lg px-2 text-xs font-medium text-[var(--ui-ink)] hover:bg-[var(--ui-surface-high)]"
            onClick={props.onCompactBack}
          >
            <ArrowLeftIcon size={15} />
            <span>{props.dict.back}</span>
          </button>
          <div
            data-testid="compact-window-title"
            class="flex min-w-0 max-w-full items-center justify-center gap-1.5 justify-self-center"
          >
            <Show
              when={
                props.activeSurfaceId
                  ? props.instancesBySurface.get(props.activeSurfaceId)
                  : null
              }
            >
              {(activeInst) => (
                <AppIcon
                  appId={activeInst().appId}
                  iconDataUrl={activeInst().iconDataUrl}
                  size={16}
                />
              )}
            </Show>
            <span class="truncate text-sm font-medium text-[var(--ui-ink)]">
              {props.activeSurfaceId
                ? instanceLabel(props.activeSurfaceId)
                : props.dict.apps}
            </span>
            <Show
              when={
                props.activeSurfaceId
                  ? Boolean(props.instancesBySurface.get(props.activeSurfaceId)?.windowDirty)
                  : false
              }
            >
              <span
                data-testid="compact-dirty-dot"
                class="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--ui-primary)]"
                aria-hidden="true"
              />
            </Show>
            <Show
              when={
                props.activeSurfaceId
                  ? instanceSpaceBadge(props.activeSurfaceId)
                  : null
              }
            >
              {(spaceName) => (
                <span class="max-w-[96px] shrink-0 truncate rounded-md bg-[var(--ui-surface-high)] px-1.5 py-0.5 text-[0.6563rem] font-medium text-[var(--ui-muted)]">
                  {spaceName()}
                </span>
              )}
            </Show>
          </div>
          <div class="flex items-center justify-end justify-self-end">
            <Show when={props.activeSurfaceId}>
              {(sid) => (
                <button
                  type="button"
                  data-testid="compact-close-btn"
                  class="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-[var(--ui-muted)] hover:bg-[var(--ui-surface-high)] hover:text-[var(--ui-ink)]"
                  title={props.dict.close}
                  aria-label={props.dict.close}
                  onClick={() => props.onCloseSurface(sid())}
                >
                  <XIcon size={15} />
                </button>
              )}
            </Show>
          </div>
        </header>
      </Show>

      <Show when={!props.compact && projection().narrowFallbackActive}>
        <div
          data-testid="narrow-fallback-bar"
          class="wb-chrome flex h-8 shrink-0 items-center gap-1.5 overflow-x-auto border-b px-2.5 text-xs"
        >
          <span class="shrink-0 text-[var(--ui-muted)]">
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
                      ? "bg-[var(--ui-primary-container)] font-medium text-[var(--ui-on-primary-container)]"
                      : "text-[var(--ui-muted)] hover:bg-[var(--ui-surface-high)]",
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
        ref={(el) => {
          canvasContainerEl = el;
          props.onWorkspaceCanvasRef(el);
        }}
        class={cn(
          "relative min-h-0 flex-1 bg-transparent",
          anyChromeInFlight() ? "overflow-visible" : "overflow-hidden",
          !props.compact && hasMultipleLeaves() && "p-1.5",
        )}
      >
        <Show
          when={props.compact}
          fallback={
            <Show
              when={renderedWorkspace().root}
              fallback={
                <div
                  data-testid="workbench-empty-canvas"
                  class={cn(
                    "flex h-full w-full flex-col items-center justify-center p-6 text-center",
                    props.hasWallpaper
                      ? "wb-empty-canvas-wallpaper"
                      : "wb-slot-interactive",
                  )}
                >
                  <div
                    class={cn(
                      "flex flex-col items-center justify-center gap-3",
                      props.hasWallpaper &&
                        "wb-empty-card-wallpaper rounded-2xl border border-[var(--ui-border)] px-7 py-5 shadow-[var(--ui-shadow-md)]",
                    )}
                  >
                    <div class="text-sm font-semibold text-[var(--ui-ink)]">
                      {props.hasSpaces
                        ? props.dict.emptyWorkspaceTitle
                        : props.dict.coldStartTitle}
                    </div>
                    <Show when={props.hasSpaces}>
                      <div class="text-xs text-[var(--ui-muted)]">
                        {props.dict.emptyWorkspaceHint}
                      </div>
                      <button
                        type="button"
                        class="mt-1 inline-flex items-center gap-1.5 rounded-xl bg-[var(--ui-primary-container)] px-3.5 py-2 text-xs font-medium text-[var(--ui-on-primary-container)] transition-colors hover:opacity-90"
                        onClick={props.onOpenDrawer}
                      >
                        <LayoutGridIcon size={14} />
                        <span>{props.dict.openDrawerAction}</span>
                      </button>
                    </Show>
                  </div>
                </div>
              }
            >
              {(root) => (
                <>
                  {(() => {
                    const currentRoot = root();
                    const proj = projection();
                    return proj.narrowFallbackActive && proj.visibleLeaves[0]
                      ? renderLeaf(proj.visibleLeaves[0]!.leaf)
                      : renderNode(currentRoot);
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
                  <span class="rounded-full bg-[var(--ui-surface-high)] px-3 py-1 text-xs text-[var(--ui-muted)]">
                    {props.instancesBySurface.get(sid())?.lifecycle.state === "Resuming"
                      ? props.dict.resuming
                      : props.dict.dormant}
                  </span>
                </Show>
              </div>
            )}
          </Show>
        </Show>

        {/* Transparent pointer capture shield + floating tab ghost during live layout drag */}
        <Show when={draggingSurface()}>
          {(dragSid) => {
            const inst = () => props.instancesBySurface.get(dragSid());
            const pos = () => dragPointer();
            return (
              <>
                <div
                  data-testid="tab-drag-capture-layer"
                  class="pointer-events-auto fixed inset-0 z-40 cursor-grabbing bg-transparent"
                />
                <Show when={pos()}>
                  {(pt) => (
                    <div
                      data-testid="tab-drag-ghost"
                      style={{
                        left: `${pt().x + 12}px`,
                        top: `${pt().y + 12}px`,
                      }}
                      class="ns-anim-pop pointer-events-none fixed z-50 flex h-[28px] max-w-[220px] items-center gap-1.5 rounded-[9px] border border-[var(--ui-primary)]/45 bg-[var(--ui-surface)]/95 px-2.5 text-xs font-medium text-[var(--ui-ink)] shadow-lg backdrop-blur-sm"
                    >
                      <AppIcon
                        appId={inst()?.appId ?? "sys.workbench"}
                        iconDataUrl={inst()?.iconDataUrl}
                        size={14}
                      />
                      <span class="truncate">{instanceLabel(dragSid())}</span>
                    </div>
                  )}
                </Show>
              </>
            );
          }}
        </Show>
      </div>
    </main>
  );
}

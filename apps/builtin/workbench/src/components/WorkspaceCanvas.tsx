import { For, Show, createMemo, createSignal, onCleanup } from "solid-js";
import {
  resolveLocalizedText,
  type InstanceRecord,
  type SpaceStatusSummary,
} from "@noosalt/sdk";
import { useLocale } from "@noosalt/sdk-solid";
import {
  AppIcon,
  ArrowLeftIcon,
  LayoutGridIcon,
  PinIcon,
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

export interface WorkspaceCanvasProps {
  dict: WorkbenchDict;
  hasSpaces: boolean;
  workspace: SpaceWorkspaceState;
  spacesByHex: ReadonlyMap<string, SpaceStatusSummary>;
  instancesBySurface: Map<SurfaceId, InstanceRecord>;
  activeSurfaceId: SurfaceId | null;
  compact: boolean;
  netRect: Rect;
  onOpenDrawer: () => void;
  onFocusSurface: (surfaceId: SurfaceId) => void;
  onPinSurface: (surfaceId: SurfaceId) => void;
  onCloseSurface: (surfaceId: SurfaceId) => void;
  onCompactBack: () => void;
  onSetSplitRatio: (splitId: SplitId, ratio: number) => void;
  onMoveSurfaceToDropZone: (surfaceId: SurfaceId, targetLeafId: LeafId, zone: DropZone) => void;
  onDragSessionChange: (active: boolean) => void;
  onWorkspaceCanvasRef: (el: HTMLDivElement | undefined) => void;
  onSlotRef: (surfaceId: SurfaceId, el: HTMLDivElement | undefined) => void;
}

const TAB_BAR_HEIGHT = 34;

/**
 * Single unified BSP tiling workspace canvas.
 * Windows from any Space or global app live together cleanly, with Space-scoped tabs
 * carrying an explicit low-contrast Space context badge.
 */
export function WorkspaceCanvas(props: WorkspaceCanvasProps) {
  const locale = useLocale();
  const [draggingSurface, setDraggingSurface] = createSignal<SurfaceId | null>(null);
  const [hoverDrop, setHoverDrop] = createSignal<{ leafId: LeafId; zone: DropZone } | null>(
    null,
  );
  const [draggingSplitId, setDraggingSplitId] = createSignal<SplitId | null>(null);
  let activeCleanupDrag: (() => void) | null = null;

  onCleanup(() => {
    activeCleanupDrag?.();
    activeCleanupDrag = null;
  });

  const hasMultipleLeaves = createMemo(() => collectLeaves(props.workspace.root).length > 1);

  function instanceLabel(surfaceId: SurfaceId): string {
    const inst = props.instancesBySurface.get(surfaceId);
    if (!inst) return surfaceId;
    if (inst.activeTarget?.name) return `${inst.activeTarget.name}`;
    return resolveLocalizedText(inst.name, locale(), inst.appId);
  }

  function instanceSpaceBadge(surfaceId: SurfaceId): string | null {
    const inst = props.instancesBySurface.get(surfaceId);
    if (!inst || inst.domainKind !== "space") return null;
    return props.spacesByHex.get(inst.domainId.toLowerCase())?.name ?? null;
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

  function renderLeaf(leaf: LeafNode, hideTabBar: boolean) {
    const activeInst = () => props.instancesBySurface.get(leaf.activeTab) ?? null;
    const isFocused = () => props.activeSurfaceId === leaf.activeTab;

    return (
      <div
        data-testid={`bsp-leaf-${leaf.id}`}
        class={cn(
          "relative flex h-full w-full flex-col overflow-hidden bg-transparent",
          hasMultipleLeaves() && "rounded-[10px] border border-[var(--ns-border)]",
          isFocused() &&
            !hideTabBar &&
            hasMultipleLeaves() &&
            "ring-1 ring-[var(--ns-primary)]/40",
        )}
      >
        <Show when={!hideTabBar}>
          <div
            class="wb-chrome flex shrink-0 items-center gap-1 overflow-x-auto border-b px-1.5 [scrollbar-width:none] [&::-webkit-scrollbar]:hidden"
            style={{ height: `${TAB_BAR_HEIGHT}px` }}
          >
            <For each={leaf.tabs}>
              {(surfaceId) => {
                const inst = () => props.instancesBySurface.get(surfaceId);
                const selected = () => leaf.activeTab === surfaceId;
                const badge = () => instanceSpaceBadge(surfaceId);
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
                      "group flex h-[26px] max-w-[260px] shrink-0 cursor-pointer items-center gap-1.5 rounded-[8px] px-2 text-xs transition-colors",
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
                    <Show when={badge()}>
                      {(spaceName) => (
                        <span
                          data-testid="tab-space-badge"
                          class="max-w-[92px] shrink-0 truncate rounded-md bg-[var(--ns-surface-high)] px-1.5 py-px text-[10px] font-medium text-[var(--ns-muted)]"
                        >
                          {spaceName()}
                        </span>
                      )}
                    </Show>
                    <button
                      type="button"
                      data-testid={`pin-tab-${surfaceId}`}
                      class={cn(
                        "flex h-4 w-4 shrink-0 items-center justify-center rounded text-[var(--ns-muted)] transition-opacity hover:bg-[var(--ns-surface-high)] hover:text-[var(--ns-ink)]",
                        selected() ? "opacity-75 hover:opacity-100" : "opacity-0 group-hover:opacity-100",
                      )}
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

  const shouldHideSoleTabBar = (root: LayoutNode): boolean => {
    if (!shouldHideTabBar(root) || root.kind !== "leaf") return false;
    const soleInst = props.instancesBySurface.get(root.activeTab);
    return soleInst?.domainKind !== "space";
  };

  return (
    <main
      data-testid="workbench-canvas"
      class="flex h-full min-w-0 flex-1 flex-col overflow-hidden bg-transparent"
    >
      <Show when={props.compact}>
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
          <div class="flex min-w-0 flex-1 items-center justify-center gap-1.5">
            <span class="truncate text-sm font-medium text-[var(--ns-ink)]">
              {props.activeSurfaceId ? instanceLabel(props.activeSurfaceId) : props.dict.apps}
            </span>
            <Show when={props.activeSurfaceId ? instanceSpaceBadge(props.activeSurfaceId) : null}>
              {(spaceName) => (
                <span class="max-w-[96px] shrink-0 truncate rounded-md bg-[var(--ns-surface-high)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--ns-muted)]">
                  {spaceName()}
                </span>
              )}
            </Show>
          </div>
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
      </Show>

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
                <div class="wb-slot-interactive flex h-full w-full flex-col items-center justify-center gap-3 p-6 text-center">
                  <div class="text-sm font-semibold text-[var(--ns-ink)]">
                    {props.hasSpaces ? props.dict.emptyWorkspaceTitle : props.dict.coldStartTitle}
                  </div>
                  <Show when={props.hasSpaces}>
                    <div class="text-xs text-[var(--ns-muted)]">
                      {props.dict.emptyWorkspaceHint}
                    </div>
                    <button
                      type="button"
                      class="mt-1 inline-flex items-center gap-1.5 rounded-xl bg-[var(--ns-primary-container)] px-3.5 py-2 text-xs font-medium text-[var(--ns-on-primary-container)] transition-colors hover:opacity-90"
                      onClick={props.onOpenDrawer}
                    >
                      <LayoutGridIcon size={14} />
                      <span>{props.dict.openDrawerAction}</span>
                    </button>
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
                      : renderNode(currentRoot, shouldHideSoleTabBar(currentRoot));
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
    </main>
  );
}

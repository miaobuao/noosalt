import { For, Show, createSignal, onCleanup } from "solid-js";
import {
  type InstanceRecord,
  type SpaceStatusSummary,
} from "@spacekernel/sdk";
import { useLocale } from "@spacekernel/sdk-solid";
import {
  AppIcon,
  PanelRightCloseIcon,
  PinOffIcon,
  XIcon,
  cn,
} from "@spacekernel/ui";
import { resolveInstanceTitle } from "../layout/instanceTitle";
import {
  DEFAULT_PINNED_PANE_WIDTH,
  clampPinnedPaneWidth,
  type GlobalPinnedPaneState,
} from "../layout/pinnedPane";
import type { SurfaceId } from "../layout/types";
import type { WorkbenchDict } from "../locales";

export interface PinnedPaneProps {
  dict: WorkbenchDict;
  pane: GlobalPinnedPaneState;
  viewportWidth: number;
  spacesByHex: ReadonlyMap<string, SpaceStatusSummary>;
  instancesBySurface: Map<SurfaceId, InstanceRecord>;
  activeSurfaceId: SurfaceId | null;
  onSelectTab: (surfaceId: SurfaceId) => void;
  onUnpinSurface: (surfaceId: SurfaceId) => void;
  onCloseSurface: (surfaceId: SurfaceId) => void;
  onCollapsePane: () => void;
  onResizeWidth: (widthPx: number) => void;
  onDragSessionChange: (active: boolean) => void;
  onContainerRef: (el: HTMLElement | undefined) => void;
  onSlotRef: (surfaceId: SurfaceId, el: HTMLDivElement | undefined) => void;
}

export function PinnedPane(props: PinnedPaneProps) {
  const locale = useLocale();
  const [draggingDivider, setDraggingDivider] = createSignal(false);
  let activeCleanupDrag: (() => void) | null = null;

  onCleanup(() => {
    activeCleanupDrag?.();
    activeCleanupDrag = null;
  });

  const clampedWidth = () => {
    const requested =
      props.pane.widthPx === DEFAULT_PINNED_PANE_WIDTH && props.viewportWidth >= 1800
        ? Math.round(Math.min(520, Math.max(DEFAULT_PINNED_PANE_WIDTH, props.viewportWidth * 0.24)))
        : props.pane.widthPx;
    return clampPinnedPaneWidth(requested, props.viewportWidth);
  };

  const activeSurface = () => props.pane.activeTab;
  const activeInst = () => {
    const sid = activeSurface();
    return sid ? props.instancesBySurface.get(sid) ?? null : null;
  };

  function labelFor(surfaceId: SurfaceId): string {
    const inst = props.instancesBySurface.get(surfaceId);
    if (!inst) return surfaceId;
    return resolveInstanceTitle(inst, locale());
  }

  function startResize(ev: PointerEvent) {
    ev.preventDefault();
    activeCleanupDrag?.();
    const target = ev.currentTarget as HTMLElement | null;
    target?.setPointerCapture(ev.pointerId);
    setDraggingDivider(true);
    props.onDragSessionChange(true);

    const startX = ev.clientX;
    const startWidth = clampedWidth();
    const onMove = (moveEv: PointerEvent) => {
      const delta = startX - moveEv.clientX;
      props.onResizeWidth(clampPinnedPaneWidth(startWidth + delta, props.viewportWidth));
    };
    const cleanup = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onEnd);
      window.removeEventListener("pointercancel", onEnd);
      if (activeCleanupDrag === cleanup) activeCleanupDrag = null;
    };
    const onEnd = () => {
      cleanup();
      setDraggingDivider(false);
      props.onDragSessionChange(false);
    };
    activeCleanupDrag = () => {
      cleanup();
      setDraggingDivider(false);
      props.onDragSessionChange(false);
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onEnd);
    window.addEventListener("pointercancel", onEnd);
  }

  return (
    <Show when={props.pane.open && props.pane.tabs.length > 0}>
      <div
        role="separator"
        aria-orientation="vertical"
        aria-label={props.dict.pinnedPane}
        data-testid="pinned-pane-divider"
        data-dragging={draggingDivider() ? "true" : "false"}
        class="wb-divider-h w-1.5 shrink-0"
        onPointerDown={startResize}
      />

      <aside
        ref={(el) => props.onContainerRef(el)}
        data-testid="global-pinned-pane"
        class={cn(
          "ns-anim-slide-right flex h-full shrink-0 flex-col overflow-hidden border-l border-[var(--ui-border)] bg-transparent transition-shadow duration-150",
          activeSurface() &&
            props.activeSurfaceId === activeSurface() &&
            "ring-1 ring-inset ring-[var(--ui-primary)]/40",
        )}
        style={{ width: `${clampedWidth()}px` }}
      >
        <div
          class="wb-chrome flex h-9 shrink-0 items-center justify-between gap-1 border-b px-1.5"
        >
          <div
            role="tablist"
            aria-label={props.dict.pinnedPane}
            class="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto"
          >
            <For each={props.pane.tabs}>
              {(surfaceId) => {
                const inst = () => props.instancesBySurface.get(surfaceId);
                const selected = () => activeSurface() === surfaceId;
                const spaceBadge = () => {
                  const cur = inst();
                  if (!cur || cur.domainKind !== "space") return null;
                  return props.spacesByHex.get(cur.domainId.toLowerCase())?.name ?? null;
                };
                return (
                  <div
                    role="tab"
                    tabIndex={0}
                    aria-selected={selected()}
                    data-testid={`pinned-tab-${surfaceId}`}
                    onClick={() => props.onSelectTab(surfaceId)}
                    onMouseDown={(e) => {
                      if (e.button === 1) e.preventDefault();
                    }}
                    onAuxClick={(e) => {
                      if (e.button === 1) {
                        e.preventDefault();
                        props.onCloseSurface(surfaceId);
                      }
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        props.onSelectTab(surfaceId);
                      }
                    }}
                    class={cn(
                      "flex h-7 max-w-[14rem] shrink-0 cursor-pointer items-center gap-1.5 rounded-[0.5rem] px-2 text-xs transition-all duration-150",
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
                    <span class="truncate">{labelFor(surfaceId)}</span>
                    <Show when={inst()?.windowDirty}>
                      <span
                        data-testid="tab-dirty-dot"
                        class="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--ui-primary)]"
                        aria-hidden="true"
                      />
                    </Show>
                    <Show when={spaceBadge()}>
                      {(spaceName) => (
                        <span class="max-w-[5rem] shrink-0 truncate rounded-md bg-[var(--ui-surface-high)] px-1.5 py-px text-[0.65rem] font-medium text-[var(--ui-muted)]">
                          {spaceName()}
                        </span>
                      )}
                    </Show>
                    <button
                      type="button"
                      data-testid={`unpin-tab-${surfaceId}`}
                      class="flex h-[1.375rem] w-[1.375rem] shrink-0 items-center justify-center rounded-md text-[var(--ui-muted)] hover:bg-[var(--ui-surface-high)] hover:text-[var(--ui-ink)]"
                      title={props.dict.unpinWindow}
                      aria-label={props.dict.unpinWindow}
                      onClick={(e) => {
                        e.stopPropagation();
                        props.onUnpinSurface(surfaceId);
                      }}
                    >
                      <PinOffIcon size={12} />
                    </button>
                    <button
                      type="button"
                      class="flex h-[1.375rem] w-[1.375rem] shrink-0 items-center justify-center rounded-md text-[var(--ui-muted)] hover:bg-[var(--ui-surface-high)] hover:text-[var(--ui-ink)]"
                      title={props.dict.close}
                      aria-label={props.dict.close}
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

          <button
            type="button"
            data-testid="collapse-pinned-pane"
            class="flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-[var(--ui-muted)] transition-colors hover:bg-[var(--ui-surface-high)] hover:text-[var(--ui-ink)]"
            title={props.dict.collapsePinnedPane}
            aria-label={props.dict.collapsePinnedPane}
            onClick={props.onCollapsePane}
          >
            <PanelRightCloseIcon size={15} />
          </button>
        </div>

        <Show when={activeSurface()} keyed>
          {(sid) => (
            <div
              ref={(el) => props.onSlotRef(sid, el)}
              data-slot-surface-id={sid}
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
          )}
        </Show>
      </aside>
    </Show>
  );
}

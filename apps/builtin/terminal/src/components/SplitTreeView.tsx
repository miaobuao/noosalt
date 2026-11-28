import {
  Show,
  createEffect,
  createMemo,
  createSignal,
  onCleanup,
} from "solid-js";
import {
  CompressIcon,
  Maximize2Icon,
  RefreshCwIcon,
  SquareSplitHorizontalIcon,
  SquareSplitVerticalIcon,
  XIcon,
  cn,
} from "@spacekernel/ui";
import {
  containsPane,
  type LayoutNode,
  type SplitDirection,
  type SplitNode,
} from "../layoutTree";
import type { TerminalDict } from "../locales";
import type { PaneSession, PaneSessionStatus } from "../paneSession";

function dictExitLabel(
  status: PaneSessionStatus | undefined,
  dict: TerminalDict,
): string {
  return dict.exited(status?.kind === "exited" ? status.exitCode : null);
}

export interface SplitTreeViewProps {
  node: LayoutNode;
  activePaneId: string;
  zoomedPaneId: string | null;
  paneCount: number;
  paneNumbers: Record<string, number>;
  sessions: Map<string, PaneSession>;
  dict: TerminalDict;
  onFocusPane: (paneId: string) => void;
  onSplitPane: (paneId: string, direction: SplitDirection) => void;
  onClosePane: (paneId: string) => void;
  onToggleZoom: (paneId: string) => void;
  onRestartPane: (paneId: string) => void;
  onResizeSplit: (splitId: string, ratio: number) => void;
  onResetSplit: (splitId: string) => void;
}

const paneMicroBtnClass =
  "inline-flex h-5 w-5 cursor-pointer items-center justify-center rounded-[5px] border-0 bg-transparent text-ui-muted transition-colors duration-100 hover:bg-ui-surface-high hover:text-ui-ink";

interface PaneLeafViewProps {
  paneId: string;
  activePaneId: string;
  isZoomed: boolean;
  paneCount: number;
  paneNumber: number;
  session: PaneSession | undefined;
  dict: TerminalDict;
  onFocusPane: (paneId: string) => void;
  onSplitPane: (paneId: string, direction: SplitDirection) => void;
  onClosePane: (paneId: string) => void;
  onToggleZoom: (paneId: string) => void;
  onRestartPane: (paneId: string) => void;
}

function PaneLeafView(props: PaneLeafViewProps) {
  let slotEl: HTMLDivElement | undefined;
  const isActive = () => props.activePaneId === props.paneId;

  createEffect(() => {
    const s = props.session;
    if (s && slotEl) {
      s.mount(slotEl);
    }
  });

  const sessionStatus = () => props.session?.status();
  const isStopped = () => {
    const st = sessionStatus();
    return st?.kind === "exited" || st?.kind === "error";
  };
  const bannerError = () => {
    const st = sessionStatus();
    if (!st) return null;
    if (st.kind === "error") return st.message;
    if (st.kind === "ready" && st.lastWriteError) return st.lastWriteError;
    return null;
  };

  const showHeader = createMemo(
    () =>
      props.paneCount > 1 ||
      props.isZoomed ||
      isStopped() ||
      bannerError() !== null,
  );

  const statusDotClass = createMemo(() => {
    const st = sessionStatus();
    if (!st || st.kind === "connecting") return "bg-ui-primary animate-pulse";
    if (st.kind === "exited" || st.kind === "error") return "bg-ui-error";
    return isActive() ? "bg-ui-success" : "bg-ui-outline";
  });

  return (
    <div
      data-pane-id={props.paneId}
      data-active={isActive() ? "true" : "false"}
      onPointerDown={() => props.onFocusPane(props.paneId)}
      class={cn(
        "relative flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden bg-ui-surface transition-opacity duration-120",
        props.paneCount > 1 &&
          (isActive() ? "ring-1 ring-inset ring-ui-primary/45" : "opacity-95"),
      )}
    >
      <Show when={showHeader()}>
        <div
          class={cn(
            "ns-anim-slide-down flex h-[26px] shrink-0 items-center justify-between gap-2 border-b border-ui-border px-2.5 select-none transition-colors duration-100",
            isActive()
              ? "bg-ui-primary-container/25 text-ui-ink"
              : "bg-ui-surface-low/80 text-ui-muted",
          )}
        >
          <div class="flex min-w-0 items-center gap-1.5">
            <span
              class={cn("h-1.5 w-1.5 shrink-0 rounded-full", statusDotClass())}
            />
            <span class="ns-truncate text-[0.6875rem] font-semibold">
              {props.session?.title() || props.dict.paneLabel(props.paneNumber)}
            </span>
            <Show when={props.isZoomed}>
              <span class="ns-anim-pop rounded bg-ui-primary-container px-1.5 py-px text-[0.625rem] font-bold text-ui-on-primary-container">
                {props.dict.zoomedBadge}
              </span>
            </Show>
            <Show when={isStopped()}>
              <span class="ns-truncate text-[0.6875rem] text-ui-error">
                ·{" "}
                {dictExitLabel(sessionStatus(), props.dict)}
              </span>
            </Show>
          </div>

          <div class="flex shrink-0 items-center gap-0.5">
            <Show when={isStopped()}>
              <button
                type="button"
                class={paneMicroBtnClass}
                title={props.dict.restart}
                aria-label={props.dict.restart}
                onClick={(e) => {
                  e.stopPropagation();
                  props.onRestartPane(props.paneId);
                }}
              >
                <RefreshCwIcon size={11} strokeWidth={2.1} />
              </button>
            </Show>
            <button
              type="button"
              class={paneMicroBtnClass}
              title={props.dict.splitRight}
              aria-label={props.dict.splitRight}
              onClick={(e) => {
                e.stopPropagation();
                props.onSplitPane(props.paneId, "horizontal");
              }}
            >
              <SquareSplitHorizontalIcon size={12} strokeWidth={2} />
            </button>
            <button
              type="button"
              class={paneMicroBtnClass}
              title={props.dict.splitDown}
              aria-label={props.dict.splitDown}
              onClick={(e) => {
                e.stopPropagation();
                props.onSplitPane(props.paneId, "vertical");
              }}
            >
              <SquareSplitVerticalIcon size={12} strokeWidth={2} />
            </button>
            <Show when={props.paneCount > 1 || props.isZoomed}>
              <button
                type="button"
                class={paneMicroBtnClass}
                title={
                  props.isZoomed ? props.dict.unzoomPane : props.dict.zoomPane
                }
                aria-label={
                  props.isZoomed ? props.dict.unzoomPane : props.dict.zoomPane
                }
                onClick={(e) => {
                  e.stopPropagation();
                  props.onToggleZoom(props.paneId);
                }}
              >
                <Show
                  when={props.isZoomed}
                  fallback={<Maximize2Icon size={11} strokeWidth={2} />}
                >
                  <CompressIcon size={11} strokeWidth={2} />
                </Show>
              </button>
            </Show>
            <Show when={props.paneCount > 1 && !props.isZoomed}>
              <button
                type="button"
                class={cn(
                  paneMicroBtnClass,
                  "hover:bg-ui-error/12 hover:text-ui-error",
                )}
                title={props.dict.closePane}
                aria-label={props.dict.closePane}
                onClick={(e) => {
                  e.stopPropagation();
                  props.onClosePane(props.paneId);
                }}
              >
                <XIcon size={12} strokeWidth={2.1} />
              </button>
            </Show>
          </div>
        </div>
      </Show>

      <Show when={bannerError()}>
        {(msg) => (
          <div class="ns-anim-slide-down border-b border-ui-border bg-ui-error-container/35 px-3 py-1.5 text-[0.75rem] text-ui-error">
            {msg()}
          </div>
        )}
      </Show>

      <div
        ref={slotEl}
        class={cn(
          "min-h-0 min-w-0 flex-1 overflow-hidden",
          props.paneCount > 1 && !props.isZoomed ? "px-2.5 py-2" : "px-3.5 py-2.5",
        )}
      />
    </div>
  );
}

interface SubtreeViewProps extends Omit<SplitTreeViewProps, "zoomedPaneId"> {
  isZoomed: boolean;
}

interface SplitBranchViewProps extends Omit<SubtreeViewProps, "node" | "isZoomed"> {
  split: SplitNode;
}

function SplitBranchView(props: SplitBranchViewProps) {
  let containerEl: HTMLDivElement | undefined;
  const [dragging, setDragging] = createSignal(false);
  let activeCleanup: (() => void) | null = null;

  onCleanup(() => {
    activeCleanup?.();
  });

  function startDrag(e: PointerEvent) {
    if (e.button !== 0 || !containerEl) return;
    e.preventDefault();
    e.stopPropagation();

    const split = props.split;
    const rect = containerEl.getBoundingClientRect();
    const isHoriz = split.direction === "horizontal";
    const span = isHoriz ? rect.width : rect.height;
    if (span <= 0) return;

    const handle = e.currentTarget as HTMLElement;
    handle.setPointerCapture?.(e.pointerId);
    setDragging(true);

    const onMove = (ev: PointerEvent) => {
      const nextRatio = isHoriz
        ? (ev.clientX - rect.left) / rect.width
        : (ev.clientY - rect.top) / rect.height;
      props.onResizeSplit(split.splitId, nextRatio);
    };

    const finish = () => {
      activeCleanup?.();
      activeCleanup = null;
    };

    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", finish);
    window.addEventListener("pointercancel", finish);

    activeCleanup = () => {
      setDragging(false);
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", finish);
      window.removeEventListener("pointercancel", finish);
    };
  }

  return (
    <div
      ref={containerEl}
      class={cn(
        "relative flex min-h-0 min-w-0 flex-1 overflow-hidden",
        props.split.direction === "horizontal" ? "flex-row" : "flex-col",
      )}
    >
      <div
        class="flex min-h-0 min-w-0 overflow-hidden"
        style={{ flex: `${props.split.ratio} 1 0%` }}
      >
        <SubtreeView
          node={props.split.first}
          activePaneId={props.activePaneId}
          isZoomed={false}
          paneCount={props.paneCount}
          paneNumbers={props.paneNumbers}
          sessions={props.sessions}
          dict={props.dict}
          onFocusPane={props.onFocusPane}
          onSplitPane={props.onSplitPane}
          onClosePane={props.onClosePane}
          onToggleZoom={props.onToggleZoom}
          onRestartPane={props.onRestartPane}
          onResizeSplit={props.onResizeSplit}
          onResetSplit={props.onResetSplit}
        />
      </div>

      <div
        role="separator"
        aria-orientation={
          props.split.direction === "horizontal" ? "vertical" : "horizontal"
        }
        onPointerDown={startDrag}
        onDblClick={() => props.onResetSplit(props.split.splitId)}
        class={cn(
          "group relative z-10 flex shrink-0 items-center justify-center select-none bg-transparent",
          props.split.direction === "horizontal"
            ? "w-[5px] cursor-col-resize"
            : "h-[5px] cursor-row-resize",
        )}
      >
        <span
          class={cn(
            "transition-colors duration-100",
            props.split.direction === "horizontal"
              ? "h-full w-px"
              : "h-px w-full",
            dragging()
              ? props.split.direction === "horizontal"
                ? "w-[2px] bg-ui-primary"
                : "h-[2px] bg-ui-primary"
              : "bg-ui-border group-hover:bg-ui-primary",
          )}
        />
      </div>

      <div
        class="flex min-h-0 min-w-0 overflow-hidden"
        style={{ flex: `${1 - props.split.ratio} 1 0%` }}
      >
        <SubtreeView
          node={props.split.second}
          activePaneId={props.activePaneId}
          isZoomed={false}
          paneCount={props.paneCount}
          paneNumbers={props.paneNumbers}
          sessions={props.sessions}
          dict={props.dict}
          onFocusPane={props.onFocusPane}
          onSplitPane={props.onSplitPane}
          onClosePane={props.onClosePane}
          onToggleZoom={props.onToggleZoom}
          onRestartPane={props.onRestartPane}
          onResizeSplit={props.onResizeSplit}
          onResetSplit={props.onResetSplit}
        />
      </div>
    </div>
  );
}

function SubtreeView(props: SubtreeViewProps) {
  const leafNode = createMemo(() =>
    props.node.kind === "leaf" ? props.node : null,
  );
  const splitNode = createMemo(() =>
    props.node.kind === "split" ? props.node : null,
  );

  return (
    <Show
      when={leafNode()}
      fallback={
        <Show when={splitNode()}>
          {(split) => (
            <SplitBranchView
              split={split()}
              activePaneId={props.activePaneId}
              paneCount={props.paneCount}
              paneNumbers={props.paneNumbers}
              sessions={props.sessions}
              dict={props.dict}
              onFocusPane={props.onFocusPane}
              onSplitPane={props.onSplitPane}
              onClosePane={props.onClosePane}
              onToggleZoom={props.onToggleZoom}
              onRestartPane={props.onRestartPane}
              onResizeSplit={props.onResizeSplit}
              onResetSplit={props.onResetSplit}
            />
          )}
        </Show>
      }
    >
      {(leaf) => (
        <PaneLeafView
          paneId={leaf().paneId}
          activePaneId={props.activePaneId}
          isZoomed={props.isZoomed}
          paneCount={props.paneCount}
          paneNumber={props.paneNumbers[leaf().paneId] ?? 1}
          session={props.sessions.get(leaf().paneId)}
          dict={props.dict}
          onFocusPane={props.onFocusPane}
          onSplitPane={props.onSplitPane}
          onClosePane={props.onClosePane}
          onToggleZoom={props.onToggleZoom}
          onRestartPane={props.onRestartPane}
        />
      )}
    </Show>
  );
}

export function SplitTreeView(props: SplitTreeViewProps) {
  const effectiveZoomPaneId = createMemo(() => {
    const z = props.zoomedPaneId;
    if (!z) return null;
    return containsPane(props.node, z) ? z : null;
  });

  return (
    <Show
      when={effectiveZoomPaneId()}
      fallback={
        <SubtreeView
          node={props.node}
          activePaneId={props.activePaneId}
          isZoomed={false}
          paneCount={props.paneCount}
          paneNumbers={props.paneNumbers}
          sessions={props.sessions}
          dict={props.dict}
          onFocusPane={props.onFocusPane}
          onSplitPane={props.onSplitPane}
          onClosePane={props.onClosePane}
          onToggleZoom={props.onToggleZoom}
          onRestartPane={props.onRestartPane}
          onResizeSplit={props.onResizeSplit}
          onResetSplit={props.onResetSplit}
        />
      }
    >
      {(zoomedId) => (
        <SubtreeView
          node={{ kind: "leaf", paneId: zoomedId() }}
          activePaneId={props.activePaneId}
          isZoomed={true}
          paneCount={props.paneCount}
          paneNumbers={props.paneNumbers}
          sessions={props.sessions}
          dict={props.dict}
          onFocusPane={props.onFocusPane}
          onSplitPane={props.onSplitPane}
          onClosePane={props.onClosePane}
          onToggleZoom={props.onToggleZoom}
          onRestartPane={props.onRestartPane}
          onResizeSplit={props.onResizeSplit}
          onResetSplit={props.onResetSplit}
        />
      )}
    </Show>
  );
}

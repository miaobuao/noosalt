import { Show, createEffect, createMemo, onMount, type JSX } from "solid-js";
import { AppIcon, SquareIcon, XIcon, cn } from "@noosalt/ui";
import type { DesktopDict } from "../locales";
import type { LayoutMode, WorkspacePaneModel } from "../workspaceModel";
import { displayAppName } from "./appHelpers";

export interface WorkspacePaneProps {
  pane: WorkspacePaneModel;
  layoutMode: LayoutMode;
  mobileActivity?: boolean;
  visible: boolean;
  isActive: boolean;
  splitRole: "primary" | "secondary" | null;
  splitRatio: number;
  dict: DesktopDict;
  onFocus: (pid: number) => void;
  onFocusSingle: (pid: number) => void;
  onClose: (pid: number) => void;
}

export function WorkspacePane(props: WorkspacePaneProps) {
  let mountEl: HTMLDivElement | undefined;

  onMount(() => {
    if (mountEl && props.pane.el.parentElement !== mountEl) {
      mountEl.appendChild(props.pane.el);
    }
  });

  createEffect(() => {
    props.pane.el.classList.toggle("hidden", !props.visible);
  });

  const titleText = createMemo(() => {
    const l = props.pane.launch();
    const t = props.pane.target();
    const appTitle = displayAppName(l, props.dict);
    return t && t.name ? `${t.name} · ${appTitle}` : appTitle;
  });

  // Built-in apps already render a 52px `.ns-bar` that aligns seamlessly with
  // the Space Sidebar header in single focus mode. Show a compact pane header
  // in split view (for focus/close clarity) or for custom third-party apps.
  const showHeader = createMemo(
    () =>
      !props.mobileActivity &&
      (props.layoutMode === "split" || !props.pane.builtIn),
  );

  const paneStyle = createMemo<JSX.CSSProperties>(() => {
    if (!props.visible) return {};
    if (props.layoutMode === "split") {
      if (props.splitRole === "primary") {
        return { flex: `${props.splitRatio} 1 0%`, order: "0" };
      }
      if (props.splitRole === "secondary") {
        return { flex: `${1 - props.splitRatio} 1 0%`, order: "1" };
      }
      return { flex: "1 1 0%", order: "2" };
    }
    return {};
  });

  return (
    <div
      class={cn(
        "ws-pane min-w-0 min-h-0 flex-1 flex-col bg-ns-surface relative overflow-hidden",
        props.mobileActivity && "ws-activity-in",
        props.layoutMode === "split" &&
          "rounded-[12px] border bg-ns-surface-low transition-colors duration-140",
        props.layoutMode === "split" &&
          (props.isActive
            ? "active border-ns-primary/45 shadow-[0_1px_4px_rgba(0,0,0,0.06)]"
            : "border-ns-border"),
        props.visible ? "flex" : "hidden",
      )}
      data-pid={props.pane.pid}
      data-app-id={props.pane.appId}
      style={paneStyle()}
      onPointerDown={() => props.onFocus(props.pane.pid)}
    >
      <Show when={showHeader()}>
        <div
          class={cn(
            "flex h-[34px] shrink-0 items-center gap-2 border-b border-ns-border px-2.5 select-none transition-colors duration-140",
            props.isActive
              ? "active bg-ns-primary-container/35 text-ns-ink"
              : "bg-ns-surface-low text-ns-muted",
          )}
          onDblClick={() => props.onFocusSingle(props.pane.pid)}
        >
          <span class="inline-flex shrink-0 items-center justify-center">
            <AppIcon
              appId={props.pane.appId}
              iconDataUrl={props.pane.launch().iconDataUrl}
              accent={props.pane.launch().accent}
              size={18}
              radius={5}
            />
          </span>
          <span class="ns-truncate min-w-0 flex-1 text-[12px] font-semibold">
            {titleText()}
          </span>
          <div class="flex shrink-0 items-center gap-1">
            <Show when={props.layoutMode === "split"}>
              <button
                type="button"
                class="inline-flex h-6 w-6 cursor-pointer items-center justify-center rounded-md border-0 bg-transparent text-ns-muted transition-colors duration-140 hover:bg-ns-surface-high hover:text-ns-ink"
                title={props.dict.focusFull}
                aria-label={props.dict.focusFull}
                onClick={(e) => {
                  e.stopPropagation();
                  props.onFocusSingle(props.pane.pid);
                }}
              >
                <SquareIcon size={12} strokeWidth={2.1} />
              </button>
            </Show>
            <button
              type="button"
              class="inline-flex h-6 w-6 cursor-pointer items-center justify-center rounded-md border-0 bg-transparent text-ns-muted transition-colors duration-140 hover:bg-ns-danger/12 hover:text-ns-danger"
              title={props.dict.closePane}
              aria-label={props.dict.closePane}
              onClick={(e) => {
                e.stopPropagation();
                props.onClose(props.pane.pid);
              }}
            >
              <XIcon size={13} strokeWidth={2.2} />
            </button>
          </div>
        </div>
      </Show>
      <div
        class="ws-pane-body flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden"
        ref={mountEl}
      />
    </div>
  );
}

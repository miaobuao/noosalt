import { Show, createEffect, createMemo, onMount, type JSX } from "solid-js";
import { AppIcon } from "@noosalt/ui";
import type { DesktopDict } from "../locales";
import type { LayoutMode, WorkspacePaneModel } from "../workspaceModel";
import { ChannelGlyph } from "./ChannelGlyph";
import { displayAppName } from "./appHelpers";

export interface WorkspacePaneProps {
  pane: WorkspacePaneModel;
  layoutMode: LayoutMode;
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
    () => props.layoutMode === "split" || !props.pane.builtIn,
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
      class={`ws-pane mode-${props.layoutMode}${
        props.visible ? "" : " hidden"
      }${props.isActive ? " active" : ""}`}
      data-pid={props.pane.pid}
      data-app-id={props.pane.appId}
      style={paneStyle()}
      onPointerDown={() => props.onFocus(props.pane.pid)}
    >
      <Show when={showHeader()}>
        <div
          class={`ws-pane-header${props.isActive ? " active" : ""}`}
          onDblClick={() => props.onFocusSingle(props.pane.pid)}
        >
          <span class="ws-pane-icon">
            <Show
              when={props.pane.builtIn}
              fallback={
                <AppIcon
                  appId={props.pane.appId}
                  iconDataUrl={props.pane.launch().iconDataUrl}
                  accent={props.pane.launch().accent}
                  size={18}
                  radius={5}
                />
              }
            >
              <ChannelGlyph appId={props.pane.appId} size={15} />
            </Show>
          </span>
          <span class="ws-pane-title ns-truncate">{titleText()}</span>
          <div class="ws-pane-actions">
            <Show when={props.layoutMode === "split"}>
              <button
                type="button"
                class="ws-pane-btn"
                title={props.dict.focusFull}
                aria-label={props.dict.focusFull}
                onClick={(e) => {
                  e.stopPropagation();
                  props.onFocusSingle(props.pane.pid);
                }}
              >
                <svg
                  width="12"
                  height="12"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="2.1"
                  stroke-linecap="round"
                >
                  <rect x="4" y="4" width="16" height="16" rx="2.5" />
                </svg>
              </button>
            </Show>
            <button
              type="button"
              class="ws-pane-btn close"
              title={props.dict.closePane}
              aria-label={props.dict.closePane}
              onClick={(e) => {
                e.stopPropagation();
                props.onClose(props.pane.pid);
              }}
            >
              ×
            </button>
          </div>
        </div>
      </Show>
      <div class="ws-pane-body" ref={mountEl} />
    </div>
  );
}

import { Show, createEffect, createMemo, onMount, type JSX } from "solid-js";
import { AppIcon } from "@noosalt/ui";
import type { DesktopDict } from "../locales";
import {
  clampWindowRect,
  type DesktopWindowModel,
  type LayoutMode,
  type WindowRect,
} from "../windowModel";
import { displayAppName } from "./appHelpers";

export interface WindowFrameProps {
  win: DesktopWindowModel;
  layoutMode: LayoutMode;
  visible: boolean;
  isActive: boolean;
  splitRole: "primary" | "secondary" | null;
  splitRatio: number;
  dict: DesktopDict;
  getHostBounds: () => { width: number; height: number };
  onFocus: (pid: number) => void;
  onClose: (pid: number) => void;
  onMinimize: (pid: number) => void;
  onToggleMaximize: (pid: number) => void;
  onUpdateRect: (pid: number, rect: WindowRect) => void;
  onInteractChange: (active: boolean) => void;
}

export function WindowFrame(props: WindowFrameProps) {
  let mountEl: HTMLDivElement | undefined;

  onMount(() => {
    if (mountEl && props.win.el.parentElement !== mountEl) {
      mountEl.appendChild(props.win.el);
    }
  });

  createEffect(() => {
    props.win.el.classList.toggle("hidden", !props.visible);
  });

  const titleText = createMemo(() => {
    const l = props.win.launch();
    const t = props.win.target();
    const appTitle = displayAppName(l, props.dict);
    return t && t.name ? `${t.name} · ${appTitle}` : appTitle;
  });

  const frameStyle = createMemo<JSX.CSSProperties>(() => {
    if (!props.visible) return {};
    if (props.layoutMode === "float") {
      const r = props.win.rect();
      return {
        left: `${r.x}px`,
        top: `${r.y}px`,
        width: `${r.w}px`,
        height: `${r.h}px`,
        "z-index": String(props.win.zIndex()),
      };
    }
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

  function startDrag(e: PointerEvent) {
    if (props.layoutMode !== "float" || e.button !== 0) return;
    if ((e.target as HTMLElement | null)?.closest("button")) return;
    e.preventDefault();
    props.onFocus(props.win.pid);
    const startX = e.clientX;
    const startY = e.clientY;
    const orig = props.win.rect();
    const host = props.getHostBounds();
    const captureTarget = e.currentTarget as HTMLElement;
    captureTarget.setPointerCapture(e.pointerId);
    props.onInteractChange(true);

    const onMove = (ev: PointerEvent) => {
      const next = clampWindowRect(
        {
          x: orig.x + (ev.clientX - startX),
          y: orig.y + (ev.clientY - startY),
          w: orig.w,
          h: orig.h,
        },
        host.width,
        host.height,
      );
      props.onUpdateRect(props.win.pid, next);
    };

    const finish = () => {
      try {
        captureTarget.releasePointerCapture(e.pointerId);
      } catch {
        // Ignore released capture.
      }
      captureTarget.removeEventListener("pointermove", onMove);
      captureTarget.removeEventListener("pointerup", finish);
      captureTarget.removeEventListener("pointercancel", finish);
      props.onInteractChange(false);
    };

    captureTarget.addEventListener("pointermove", onMove);
    captureTarget.addEventListener("pointerup", finish);
    captureTarget.addEventListener("pointercancel", finish);
  }

  function startResize(axis: "e" | "s" | "se", e: PointerEvent) {
    if (props.layoutMode !== "float" || e.button !== 0) return;
    e.preventDefault();
    e.stopPropagation();
    props.onFocus(props.win.pid);
    const startX = e.clientX;
    const startY = e.clientY;
    const orig = props.win.rect();
    const host = props.getHostBounds();
    const captureTarget = e.currentTarget as HTMLElement;
    captureTarget.setPointerCapture(e.pointerId);
    props.onInteractChange(true);

    const onMove = (ev: PointerEvent) => {
      const dw = axis === "e" || axis === "se" ? ev.clientX - startX : 0;
      const dh = axis === "s" || axis === "se" ? ev.clientY - startY : 0;
      const nextW = Math.min(Math.max(340, orig.w + dw), host.width - orig.x);
      const nextH = Math.min(Math.max(240, orig.h + dh), host.height - orig.y);
      props.onUpdateRect(props.win.pid, {
        x: orig.x,
        y: orig.y,
        w: nextW,
        h: nextH,
      });
    };

    const finish = () => {
      try {
        captureTarget.releasePointerCapture(e.pointerId);
      } catch {
        // Ignore released capture.
      }
      captureTarget.removeEventListener("pointermove", onMove);
      captureTarget.removeEventListener("pointerup", finish);
      captureTarget.removeEventListener("pointercancel", finish);
      props.onInteractChange(false);
    };

    captureTarget.addEventListener("pointermove", onMove);
    captureTarget.addEventListener("pointerup", finish);
    captureTarget.addEventListener("pointercancel", finish);
  }

  const modeClass = () => `mode-${props.layoutMode}`;

  return (
    <section
      class={`os-window ${modeClass()}${props.isActive ? " active" : ""}${
        props.visible ? "" : " hidden"
      }`}
      data-win-pid={String(props.win.pid)}
      data-win-app={props.win.appId}
      style={frameStyle()}
      onPointerDown={() => {
        if (!props.isActive) props.onFocus(props.win.pid);
      }}
    >
      <Show when={props.layoutMode !== "single"}>
        <header
          class={`os-win-header${props.layoutMode === "float" ? " draggable" : ""}`}
          onPointerDown={startDrag}
          onDblClick={() => props.onToggleMaximize(props.win.pid)}
        >
          <div class="os-win-title-group">
            <AppIcon
              appId={props.win.appId}
              iconDataUrl={props.win.launch().iconDataUrl}
              accent={props.win.launch().accent}
              size={18}
              radius={5}
            />
            <span class="os-win-title ns-truncate">{titleText()}</span>
          </div>
          <div class="os-win-controls">
            <button
              type="button"
              class="os-win-ctrl"
              title={props.dict.minimizeWin}
              aria-label={props.dict.minimizeWin}
              onClick={(e) => {
                e.stopPropagation();
                props.onMinimize(props.win.pid);
              }}
            >
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round">
                <line x1="5" y1="12" x2="19" y2="12" />
              </svg>
            </button>
            <button
              type="button"
              class="os-win-ctrl"
              title={props.dict.maximizeWin}
              aria-label={props.dict.maximizeWin}
              onClick={(e) => {
                e.stopPropagation();
                props.onToggleMaximize(props.win.pid);
              }}
            >
              <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                <polyline points="15 3 21 3 21 9" />
                <polyline points="9 21 3 21 3 15" />
                <line x1="21" y1="3" x2="14" y2="10" />
                <line x1="3" y1="21" x2="10" y2="14" />
              </svg>
            </button>
            <button
              type="button"
              class="os-win-ctrl close"
              title={props.dict.closeWin}
              aria-label={props.dict.closeWin}
              onClick={(e) => {
                e.stopPropagation();
                props.onClose(props.win.pid);
              }}
            >
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round">
                <line x1="6" y1="6" x2="18" y2="18" />
                <line x1="18" y1="6" x2="6" y2="18" />
              </svg>
            </button>
          </div>
        </header>
      </Show>

      <div class="os-win-body">
        <div class="os-win-mount" ref={mountEl} />
        <Show when={props.visible && !props.isActive && props.layoutMode !== "single"}>
          <div
            class="win-focus-shield"
            onPointerDown={(e) => {
              e.stopPropagation();
              props.onFocus(props.win.pid);
            }}
          />
        </Show>
      </div>

      <Show when={props.layoutMode === "float"}>
        <div
          class="os-resize-e"
          onPointerDown={(e) => startResize("e", e)}
        />
        <div
          class="os-resize-s"
          onPointerDown={(e) => startResize("s", e)}
        />
        <div
          class="os-resize-se"
          onPointerDown={(e) => startResize("se", e)}
        />
      </Show>
    </section>
  );
}

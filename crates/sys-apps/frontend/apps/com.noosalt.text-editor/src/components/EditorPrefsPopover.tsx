import { Show, createEffect, onCleanup } from "solid-js";
import type { TextEditorDict } from "../locales";
import {
  MAX_FONT_SIZE,
  MIN_FONT_SIZE,
  type TextEditorPrefs,
} from "../storage/localPrefs";

export interface EditorPrefsPopoverProps {
  open: boolean;
  prefs: TextEditorPrefs;
  canWrite: boolean;
  hasTarget: boolean;
  dict: TextEditorDict;
  onUpdate: (patch: Partial<TextEditorPrefs>) => void;
  onSaveAs: () => void;
  onClose: () => void;
}

export function EditorPrefsPopover(props: EditorPrefsPopoverProps) {
  let panelEl: HTMLDivElement | undefined;

  createEffect(() => {
    if (!props.open) return;
    const onPointerDown = (e: PointerEvent) => {
      if (panelEl && !panelEl.contains(e.target as Node)) {
        props.onClose();
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        props.onClose();
      }
    };
    document.addEventListener("pointerdown", onPointerDown, true);
    document.addEventListener("keydown", onKeyDown, true);
    onCleanup(() => {
      document.removeEventListener("pointerdown", onPointerDown, true);
      document.removeEventListener("keydown", onKeyDown, true);
    });
  });

  return (
    <Show when={props.open}>
      <div
        ref={panelEl}
        class="prefs-popover"
        role="dialog"
        aria-label={props.dict.prefsTitle}
      >
        <div class="prefs-row">
          <span class="prefs-label">{props.dict.prefsFontSize}</span>
          <div class="prefs-stepper">
            <button
              type="button"
              class="prefs-step-btn"
              title={props.dict.prefsDecreaseFont}
              aria-label={props.dict.prefsDecreaseFont}
              disabled={props.prefs.fontSize <= MIN_FONT_SIZE}
              onClick={() =>
                props.onUpdate({ fontSize: props.prefs.fontSize - 1 })
              }
            >
              −
            </button>
            <span class="prefs-step-val ns-mono">{props.prefs.fontSize}px</span>
            <button
              type="button"
              class="prefs-step-btn"
              title={props.dict.prefsIncreaseFont}
              aria-label={props.dict.prefsIncreaseFont}
              disabled={props.prefs.fontSize >= MAX_FONT_SIZE}
              onClick={() =>
                props.onUpdate({ fontSize: props.prefs.fontSize + 1 })
              }
            >
              +
            </button>
          </div>
        </div>

        <div class="prefs-row">
          <span class="prefs-label">{props.dict.prefsIndentStyle}</span>
          <div class="prefs-seg">
            <button
              type="button"
              class={`prefs-seg-btn${!props.prefs.indentWithTabs ? " active" : ""}`}
              onClick={() => props.onUpdate({ indentWithTabs: false })}
            >
              {props.dict.prefsSpaces}
            </button>
            <button
              type="button"
              class={`prefs-seg-btn${props.prefs.indentWithTabs ? " active" : ""}`}
              onClick={() => props.onUpdate({ indentWithTabs: true })}
            >
              {props.dict.prefsTabs}
            </button>
          </div>
        </div>

        <div class="prefs-row">
          <span class="prefs-label">{props.dict.prefsTabWidth}</span>
          <div class="prefs-seg">
            <button
              type="button"
              class={`prefs-seg-btn${props.prefs.tabSize === 2 ? " active" : ""}`}
              onClick={() => props.onUpdate({ tabSize: 2 })}
            >
              2
            </button>
            <button
              type="button"
              class={`prefs-seg-btn${props.prefs.tabSize === 4 ? " active" : ""}`}
              onClick={() => props.onUpdate({ tabSize: 4 })}
            >
              4
            </button>
          </div>
        </div>

        <div class="prefs-divider" />

        <label class="prefs-toggle-row">
          <span class="prefs-label">{props.dict.prefsWordWrap}</span>
          <input
            type="checkbox"
            checked={props.prefs.wordWrap}
            onChange={(e) =>
              props.onUpdate({ wordWrap: e.currentTarget.checked })
            }
          />
        </label>

        <label class="prefs-toggle-row">
          <span class="prefs-label">{props.dict.prefsLineNumbers}</span>
          <input
            type="checkbox"
            checked={props.prefs.showLineNumbers}
            onChange={(e) =>
              props.onUpdate({ showLineNumbers: e.currentTarget.checked })
            }
          />
        </label>

        <label class="prefs-toggle-row">
          <span class="prefs-label">{props.dict.prefsActiveLine}</span>
          <input
            type="checkbox"
            checked={props.prefs.highlightActiveLine}
            onChange={(e) =>
              props.onUpdate({ highlightActiveLine: e.currentTarget.checked })
            }
          />
        </label>

        <Show when={props.canWrite && props.hasTarget}>
          <div class="prefs-divider" />
          <button
            type="button"
            class="prefs-menu-action"
            onClick={() => {
              props.onClose();
              props.onSaveAs();
            }}
          >
            {props.dict.saveAs}
          </button>
        </Show>
      </div>
    </Show>
  );
}

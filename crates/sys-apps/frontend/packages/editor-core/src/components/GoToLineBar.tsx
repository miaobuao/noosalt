import { Show, createEffect, createSignal, onCleanup } from "solid-js";
import { parseGotoInput } from "../document";

export interface GoToLineDict {
  gotoTitle: string;
  gotoPlaceholder: (max: number) => string;
  gotoAction: string;
  closeFind: string;
}

export interface GoToLineBarProps {
  open: boolean;
  maxLine: number;
  currentLine: number;
  dict: GoToLineDict;
  onJump: (line: number, col: number) => void;
  onClose: () => void;
}

export function GoToLineBar(props: GoToLineBarProps) {
  const [raw, setRaw] = createSignal("");
  let inputEl: HTMLInputElement | undefined;

  createEffect(() => {
    if (!props.open) return;
    setRaw(String(props.currentLine));
    queueMicrotask(() => {
      inputEl?.focus();
      inputEl?.select();
    });
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        props.onClose();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    onCleanup(() => document.removeEventListener("keydown", onKeyDown));
  });

  const parsed = () => parseGotoInput(raw(), props.maxLine);

  function submit() {
    const dest = parsed();
    if (!dest) return;
    props.onJump(dest.line, dest.col);
    props.onClose();
  }

  return (
    <Show when={props.open}>
      <div class="goto-bar">
        <span class="goto-label">{props.dict.gotoTitle}</span>
        <input
          ref={inputEl}
          type="text"
          class="find-input goto-input"
          inputMode="numeric"
          placeholder={props.dict.gotoPlaceholder(props.maxLine)}
          value={raw()}
          onInput={(e) => setRaw(e.currentTarget.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              submit();
            }
          }}
        />
        <button
          type="button"
          class="find-action-btn"
          disabled={!parsed()}
          onClick={() => submit()}
        >
          {props.dict.gotoAction}
        </button>
        <button
          type="button"
          class="find-icon-btn"
          title={props.dict.closeFind}
          aria-label={props.dict.closeFind}
          onClick={() => props.onClose()}
        >
          <svg
            width="14"
            height="14"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2.1"
            stroke-linecap="round"
            stroke-linejoin="round"
          >
            <line x1="18" y1="6" x2="6" y2="18" />
            <line x1="6" y1="6" x2="18" y2="18" />
          </svg>
        </button>
      </div>
    </Show>
  );
}

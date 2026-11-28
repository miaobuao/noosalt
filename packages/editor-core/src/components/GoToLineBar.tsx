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
      <div class="ns-anim-slide-down flex shrink-0 flex-row items-center gap-2 border-b border-ui-border bg-ui-surface-low px-3.5 py-2">
        <span class="text-[0.6875rem] font-semibold whitespace-nowrap text-ui-muted">
          {props.dict.gotoTitle}
        </span>
        <input
          ref={inputEl}
          type="text"
          class="h-[30px] min-w-0 max-w-[200px] flex-1 rounded-ui-xs border border-ui-border bg-ui-surface px-2.5 font-mono text-[0.7813rem] text-ui-ink outline-none transition-colors duration-140 placeholder:font-sans placeholder:text-ui-muted focus:border-ui-primary"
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
          class="inline-flex h-7 cursor-pointer items-center justify-center rounded-ui-xs border border-ui-border bg-ui-surface px-2.5 font-sans text-[0.75rem] font-semibold text-ui-ink transition duration-140 hover:not-disabled:bg-ui-surface-high disabled:cursor-not-allowed disabled:opacity-40"
          disabled={!parsed()}
          onClick={() => submit()}
        >
          {props.dict.gotoAction}
        </button>
        <button
          type="button"
          class="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-ui-xs border border-transparent bg-transparent text-ui-muted transition duration-140 hover:bg-ui-surface-high hover:text-ui-ink"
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

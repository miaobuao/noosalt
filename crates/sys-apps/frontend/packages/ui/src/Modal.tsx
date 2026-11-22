import { Show, createEffect, createSignal, onCleanup, type JSX } from "solid-js";

export interface PromptModalProps {
  open: boolean;
  title: string;
  body?: string;
  hasInput?: boolean;
  initialValue?: string;
  placeholder?: string;
  confirmLabel: string;
  cancelLabel: string;
  destructive?: boolean;
  singleAction?: boolean;
  selectStem?: boolean;
  children?: JSX.Element;
  onResult: (value: string | boolean | null) => void;
}

export function PromptModal(props: PromptModalProps) {
  const [val, setVal] = createSignal("");
  let inputRef: HTMLInputElement | undefined;
  let confirmRef: HTMLButtonElement | undefined;

  createEffect(() => {
    if (!props.open) return;
    setVal(props.initialValue || "");

    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        props.onResult(null);
      }
    };
    document.addEventListener("keydown", onKey, true);
    onCleanup(() => document.removeEventListener("keydown", onKey, true));

    requestAnimationFrame(() => {
      if (props.hasInput && inputRef) {
        inputRef.focus();
        if (props.selectStem && inputRef.value) {
          const dot = inputRef.value.lastIndexOf(".");
          inputRef.setSelectionRange(0, dot > 0 ? dot : inputRef.value.length);
        } else {
          inputRef.select();
        }
      } else {
        confirmRef?.focus();
      }
    });
  });

  const confirmDisabled = () => !!props.hasInput && val().trim().length === 0;

  return (
    <Show when={props.open}>
      <div
        class="ns-modal-backdrop"
        onClick={(e) => {
          if (e.target === e.currentTarget) props.onResult(null);
        }}
      >
        <div class="ns-modal" role="dialog" aria-modal="true">
          <h3 class="ns-modal-title">{props.title}</h3>
          <Show when={props.body}>
            {(b) => <div class="ns-modal-body">{b()}</div>}
          </Show>
          <Show when={props.hasInput}>
            <input
              ref={inputRef}
              type="text"
              class="ns-input"
              value={val()}
              placeholder={props.placeholder || ""}
              onInput={(e) => setVal(e.currentTarget.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !confirmDisabled()) {
                  e.preventDefault();
                  props.onResult(val().trim());
                }
              }}
            />
          </Show>
          <Show when={props.children}>
            <div class="ns-modal-extra">{props.children}</div>
          </Show>
          <div class="ns-modal-actions">
            <Show when={!props.singleAction}>
              <button
                type="button"
                class="ns-btn ns-btn-text"
                onClick={() => props.onResult(null)}
              >
                {props.cancelLabel}
              </button>
            </Show>
            <button
              ref={confirmRef}
              type="button"
              class={props.destructive ? "ns-btn ns-btn-danger" : "ns-btn ns-btn-primary"}
              disabled={confirmDisabled()}
              onClick={() => props.onResult(props.hasInput ? val().trim() : true)}
            >
              {props.confirmLabel}
            </button>
          </div>
        </div>
      </div>
    </Show>
  );
}

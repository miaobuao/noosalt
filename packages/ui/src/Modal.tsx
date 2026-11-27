import { Show, createEffect, createSignal, type JSX } from "solid-js";
import * as Dialog from "@kobalte/core/dialog";
import { cn } from "./cn";

interface PromptModalBaseProps {
  open: boolean;
  title: string;
  body?: string;
  confirmLabel: string;
  destructive?: boolean;
  children?: JSX.Element;
}

export type PromptModalProps =
  | (PromptModalBaseProps & {
      mode: "alert";
      onClose: () => void;
    })
  | (PromptModalBaseProps & {
      mode: "confirm";
      cancelLabel: string;
      onResult: (confirmed: boolean) => void;
    })
  | (PromptModalBaseProps & {
      mode: "prompt";
      cancelLabel: string;
      initialValue?: string;
      placeholder?: string;
      selectStem?: boolean;
      onResult: (value: string | null) => void;
    });

export function PromptModal(props: PromptModalProps) {
  const [val, setVal] = createSignal("");
  let contentRef: HTMLDivElement | undefined;
  let inputRef: HTMLInputElement | undefined;
  let confirmRef: HTMLButtonElement | undefined;

  createEffect(() => {
    if (!props.open) return;
    setVal(props.mode === "prompt" ? (props.initialValue || "") : "");
  });

  const confirmDisabled = () =>
    props.mode === "prompt" && val().trim().length === 0;

  function dismiss() {
    if (props.mode === "alert") {
      props.onClose();
    } else if (props.mode === "confirm") {
      props.onResult(false);
    } else {
      props.onResult(null);
    }
  }

  function submit() {
    if (props.mode === "alert") {
      props.onClose();
    } else if (props.mode === "confirm") {
      props.onResult(true);
    } else {
      props.onResult(val().trim());
    }
  }

  return (
    <Dialog.Root
      open={props.open}
      onOpenChange={(open) => {
        if (!open) dismiss();
      }}
    >
      <Dialog.Portal>
        <Dialog.Overlay class="ns-modal-backdrop fixed inset-0 z-999 bg-ns-scrim" />
        <div class="pointer-events-none fixed inset-0 z-1000 flex items-center justify-center p-[clamp(8px,3vw,16px)]">
          <Dialog.Content
            ref={contentRef}
            class="ns-modal pointer-events-auto flex max-h-[calc(100dvh-16px)] w-full max-w-[400px] flex-col gap-4 overflow-y-auto rounded-ns-xl bg-ns-surface-high p-[clamp(16px,4vw,24px)] text-ns-ink shadow-[0_12px_36px_rgba(0,0,0,0.22)] outline-none"
            onOpenAutoFocus={(e) => {
              e.preventDefault();
              requestAnimationFrame(() => {
                // Do not steal focus if the user already moved focus to another control inside the modal.
                const active = document.activeElement;
                if (
                  contentRef &&
                  active instanceof Node &&
                  contentRef.contains(active) &&
                  active !== contentRef
                ) {
                  return;
                }
                if (props.mode === "prompt" && inputRef) {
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
            }}
          >
            <Dialog.Title class="ns-modal-title m-0 text-[18px] font-semibold text-ns-ink">
              {props.title}
            </Dialog.Title>
            <Show when={props.body}>
              {(b) => (
                <Dialog.Description class="ns-modal-body text-[12.5px] leading-relaxed text-ns-muted">
                  {b()}
                </Dialog.Description>
              )}
            </Show>
            <Show when={props.mode === "prompt"}>
              <input
                ref={inputRef}
                type="text"
                class="ns-input w-full rounded-ns-sm border-2 border-transparent bg-ns-surface-low px-3.5 py-2 text-[14px] text-ns-ink outline-none focus:border-ns-primary"
                value={val()}
                placeholder={props.mode === "prompt" ? (props.placeholder || "") : ""}
                onInput={(e) => setVal(e.currentTarget.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !confirmDisabled()) {
                    e.preventDefault();
                    submit();
                  }
                }}
              />
            </Show>
            <Show when={props.children}>
              <div class="ns-modal-extra">{props.children}</div>
            </Show>
            <div class="ns-modal-actions mt-1 flex justify-end gap-2">
              <Show when={props.mode !== "alert"}>
                <button
                  type="button"
                  class={cn(
                    "ns-btn ns-btn-text inline-flex min-h-9 cursor-pointer items-center justify-center rounded-ns-pill px-3 text-[12.5px] font-semibold text-ns-primary hover:bg-ns-surface-container",
                  )}
                  onClick={() => dismiss()}
                >
                  {props.mode !== "alert" ? props.cancelLabel : ""}
                </button>
              </Show>
              <button
                ref={confirmRef}
                type="button"
                class={cn(
                  "ns-btn inline-flex min-h-9 cursor-pointer items-center justify-center rounded-ns-pill px-4 text-[12.5px] font-semibold disabled:cursor-not-allowed disabled:opacity-45",
                  props.destructive
                    ? "ns-btn-danger bg-ns-error text-ns-on-error hover:brightness-105"
                    : "ns-btn-primary bg-ns-primary text-ns-on-primary hover:brightness-106",
                )}
                disabled={confirmDisabled()}
                onClick={() => submit()}
              >
                {props.confirmLabel}
              </button>
            </div>
          </Dialog.Content>
        </div>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

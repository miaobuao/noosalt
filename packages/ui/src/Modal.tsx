import { Show, createEffect, createSignal, type JSX } from "solid-js";
import * as Dialog from "@kobalte/core/dialog";
import { cn } from "./cn";
import { DialogPortalContext } from "./dialogPortalContext";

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
  const [portalContainer, setPortalContainer] = createSignal<Node | undefined>(
    undefined,
  );
  let contentRef: HTMLDivElement | undefined;
  let inputRef: HTMLInputElement | undefined;
  let cancelRef: HTMLButtonElement | undefined;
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
        <Dialog.Overlay class="ns-modal-backdrop ns-anim-scrim fixed inset-0 z-[var(--ui-z-modal-scrim,1000)] bg-ui-scrim backdrop-blur-[2px]" />
        <div class="pointer-events-none fixed inset-0 z-[var(--ui-z-modal,1001)] flex items-center justify-center p-[clamp(0.5rem,3vw,1rem)]">
          <Dialog.Content
            ref={(el: HTMLDivElement) => {
              contentRef = el;
              setPortalContainer(el);
            }}
            class="ns-modal ns-anim-dialog pointer-events-auto flex max-h-[calc(100dvh-1rem)] w-full max-w-[26rem] flex-col gap-4 overflow-y-auto rounded-ui-xl border border-ui-border bg-ui-surface-floating p-[clamp(1rem,4vw,1.5rem)] text-ui-ink shadow-[var(--ui-shadow-lg)] outline-none"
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
                } else if (props.mode === "confirm" && props.destructive && cancelRef) {
                  cancelRef.focus();
                } else {
                  confirmRef?.focus();
                }
              });
            }}
          >
            <DialogPortalContext.Provider value={portalContainer}>
            <Dialog.Title class="ns-modal-title m-0 text-[1.125rem] font-semibold text-ui-ink">
              {props.title}
            </Dialog.Title>
            <Show when={props.body}>
              {(b) => (
                <Dialog.Description class="ns-modal-body text-[0.8125rem] leading-relaxed text-ui-muted">
                  {b()}
                </Dialog.Description>
              )}
            </Show>
            <Show when={props.mode === "prompt"}>
              <input
                ref={inputRef}
                type="text"
                class="ns-input w-full rounded-ui-sm border-[1.5px] border-transparent bg-ui-surface-low px-3.5 py-2 text-[0.875rem] text-ui-ink outline-none focus:border-ui-primary"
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
                  ref={cancelRef}
                  type="button"
                  class={cn(
                    "ns-btn ns-btn-text inline-flex min-h-9 cursor-pointer items-center justify-center rounded-ui-control px-3 text-[0.8125rem] font-semibold text-ui-primary hover:bg-ui-surface-container",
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
                  "ns-btn inline-flex min-h-9 cursor-pointer items-center justify-center rounded-ui-control px-4 text-[0.8125rem] font-semibold disabled:cursor-not-allowed disabled:opacity-45",
                  props.destructive
                    ? "ns-btn-danger bg-ui-error text-ui-on-error hover:brightness-105"
                    : "ns-btn-primary bg-ui-primary text-ui-on-primary hover:brightness-106",
                )}
                disabled={confirmDisabled()}
                onClick={() => submit()}
              >
                {props.confirmLabel}
              </button>
            </div>
            </DialogPortalContext.Provider>
          </Dialog.Content>
        </div>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

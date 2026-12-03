import { createEffect, type JSX, onCleanup, Show } from "solid-js";
import { X } from "lucide-solid";

export interface TopLayerDialogProps {
  open: boolean;
  title: string;
  subtitle?: string;
  wide?: boolean;
  flushBody?: boolean;
  dismissible?: boolean;
  onClose?: () => void;
  closeLabel?: string;
  testId?: string;
  footer?: JSX.Element;
  children: JSX.Element;
}

export function TopLayerDialog(props: TopLayerDialogProps) {
  let dialogEl: HTMLDialogElement | undefined;

  createEffect(() => {
    const el = dialogEl;
    if (!el) return;
    if (props.open) {
      if (!el.open) {
        try {
          el.showModal();
        } catch {
          // Ignore if already open in top layer.
        }
      }
    } else if (el.open) {
      el.close();
    }
  });

  onCleanup(() => {
    if (dialogEl?.open) {
      dialogEl.close();
    }
  });

  const handleCancel = (ev: Event) => {
    ev.preventDefault();
    if (props.dismissible !== false) {
      props.onClose?.();
    }
  };

  const handleBackdropClick = (ev: MouseEvent) => {
    if (props.dismissible === false) return;
    if (ev.target === dialogEl) {
      props.onClose?.();
    }
  };

  return (
    <dialog
      ref={dialogEl}
      class="host-top-dialog"
      data-wide={props.wide ? "true" : "false"}
      data-testid={props.testId ?? "host-top-layer-dialog"}
      onCancel={handleCancel}
      onClick={handleBackdropClick}
    >
      <Show when={props.open}>
        <div class="flex flex-col max-h-[calc(100dvh-2rem)]">
          <header
            class={
              props.flushBody
                ? "flex items-center justify-between gap-4 px-5 py-3.5 border-b"
                : "flex items-start justify-between gap-4 px-6 pt-5 pb-4 border-b"
            }
            style={{ "border-color": "var(--ui-border)" }}
          >
            <div class="min-w-0 flex-1">
              <h2
                class={
                  props.flushBody
                    ? "text-[15px] font-semibold leading-snug tracking-tight"
                    : "text-lg font-semibold leading-snug tracking-tight"
                }
                style={{ color: "var(--ui-ink)" }}
              >
                {props.title}
              </h2>
              <Show when={props.subtitle}>
                <p
                  class="mt-1 text-sm leading-relaxed"
                  style={{ color: "var(--ui-muted)" }}
                >
                  {props.subtitle}
                </p>
              </Show>
            </div>
            <Show when={props.dismissible !== false && props.onClose}>
              <button
                type="button"
                aria-label={props.closeLabel ?? "Close"}
                class="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg transition-colors cursor-pointer hover:bg-ui-surface-high"
                style={{
                  color: "var(--ui-muted)",
                }}
                onClick={() => props.onClose?.()}
              >
                <X size={17} />
              </button>
            </Show>
          </header>

          <div
            class={
              props.flushBody
                ? "flex-1 min-h-0 overflow-hidden flex flex-col"
                : "overflow-y-auto px-6 py-5 flex-1"
            }
          >
            {props.children}
          </div>

          <Show when={props.footer}>
            <footer
              class={
                props.flushBody
                  ? "flex items-center justify-between gap-3 px-4 py-3 border-t"
                  : "flex flex-wrap items-center justify-end gap-2.5 px-6 py-4 border-t"
              }
              style={{
                "border-color": "var(--ui-border)",
                background: "var(--ui-surface-low)",
              }}
            >
              {props.footer}
            </footer>
          </Show>
        </div>
      </Show>
    </dialog>
  );
}

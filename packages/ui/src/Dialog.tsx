import { Show, createSignal, type JSX } from "solid-js";
import * as KobalteDialog from "@kobalte/core/dialog";
import { X } from "lucide-solid";
import { cn } from "./cn";
import { DialogPortalContext } from "./dialogPortalContext";

export { KobalteDialog as Dialog };
export { DialogPortalContext, useDialogPortalMount } from "./dialogPortalContext";

export type NsDialogSize = "sm" | "md" | "lg" | "xl";

const SIZE_CLASS: Record<NsDialogSize, string> = {
  sm: "max-w-[26rem]",
  md: "max-w-[35rem]",
  lg: "max-w-[46rem]",
  xl: "max-w-[58rem]",
};

export interface NsDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title?: JSX.Element;
  description?: JSX.Element;
  size?: NsDialogSize;
  class?: string;
  hideCloseButton?: boolean;
  closeLabel?: string;
  footer?: JSX.Element;
  children: JSX.Element;
}

export function NsDialog(props: NsDialogProps) {
  const [portalContainer, setPortalContainer] = createSignal<HTMLDivElement | undefined>(
    undefined,
  );

  return (
    <KobalteDialog.Root open={props.open} onOpenChange={props.onOpenChange}>
      <KobalteDialog.Portal>
        <KobalteDialog.Overlay class="ns-anim-scrim fixed inset-0 z-[var(--ui-z-dialog-scrim,998)] bg-ui-scrim backdrop-blur-[2px]" />
        <div class="pointer-events-none fixed inset-0 z-[var(--ui-z-dialog,999)] flex items-center justify-center p-[clamp(0.5rem,3vw,1rem)]">
          <KobalteDialog.Content
            ref={setPortalContainer}
            class={cn(
              "ns-anim-dialog pointer-events-auto flex max-h-[min(88dvh,calc(100dvh-1rem))] w-full flex-col overflow-hidden rounded-ui-xl border border-ui-border bg-ui-surface-floating text-ui-ink shadow-[var(--ui-shadow-lg)] outline-none",
              SIZE_CLASS[props.size ?? "md"],
              props.class,
            )}
          >
            <DialogPortalContext.Provider value={portalContainer}>
              <Show when={props.title || !props.hideCloseButton}>
                <div class="flex items-start justify-between gap-3 border-b border-ui-border px-5 py-4">
                  <div class="min-w-0 flex-1">
                    <Show when={props.title}>
                      <KobalteDialog.Title class="m-0 text-[1rem] font-semibold text-ui-ink">
                        {props.title}
                      </KobalteDialog.Title>
                    </Show>
                    <Show when={props.description}>
                      <KobalteDialog.Description class="mt-1 text-[0.8125rem] leading-relaxed text-ui-muted">
                        {props.description}
                      </KobalteDialog.Description>
                    </Show>
                  </div>
                  <Show when={!props.hideCloseButton}>
                    <KobalteDialog.CloseButton
                      class="inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-ui-control text-ui-muted transition hover:bg-ui-surface-high hover:text-ui-ink focus-visible:outline-2 focus-visible:outline-ui-primary"
                      aria-label={props.closeLabel ?? "Close"}
                    >
                      <X size={16} aria-hidden="true" />
                    </KobalteDialog.CloseButton>
                  </Show>
                </div>
              </Show>
              <div class="min-h-0 flex-1 overflow-y-auto px-5 py-4">{props.children}</div>
              <Show when={props.footer}>
                <div class="flex items-center justify-end gap-2 border-t border-ui-border px-5 py-3">
                  {props.footer}
                </div>
              </Show>
            </DialogPortalContext.Provider>
          </KobalteDialog.Content>
        </div>
      </KobalteDialog.Portal>
    </KobalteDialog.Root>
  );
}

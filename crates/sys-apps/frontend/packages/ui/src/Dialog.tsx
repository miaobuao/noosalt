import { Show, type JSX } from "solid-js";
import * as KobalteDialog from "@kobalte/core/dialog";
import { X } from "lucide-solid";
import { cn } from "./cn";

export { KobalteDialog as Dialog };

export type NsDialogSize = "sm" | "md" | "lg" | "xl";

const SIZE_CLASS: Record<NsDialogSize, string> = {
  sm: "max-w-[400px]",
  md: "max-w-[540px]",
  lg: "max-w-[720px]",
  xl: "max-w-[920px]",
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
  return (
    <KobalteDialog.Root open={props.open} onOpenChange={props.onOpenChange}>
      <KobalteDialog.Portal>
        <KobalteDialog.Overlay class="fixed inset-0 z-998 bg-ns-scrim backdrop-blur-[2px]" />
        <div class="pointer-events-none fixed inset-0 z-999 flex items-center justify-center p-[clamp(8px,3vw,16px)]">
          <KobalteDialog.Content
            class={cn(
              "pointer-events-auto flex max-h-[min(88dvh,calc(100dvh-16px))] w-full flex-col overflow-hidden rounded-ns-xl border border-ns-border bg-ns-surface text-ns-ink shadow-[0_18px_48px_rgba(0,0,0,0.28)] outline-none",
              SIZE_CLASS[props.size ?? "md"],
              props.class,
            )}
          >
            <Show when={props.title || !props.hideCloseButton}>
              <div class="flex items-start justify-between gap-3 border-b border-ns-border px-5 py-4">
                <div class="min-w-0 flex-1">
                  <Show when={props.title}>
                    <KobalteDialog.Title class="m-0 text-[16px] font-semibold text-ns-ink">
                      {props.title}
                    </KobalteDialog.Title>
                  </Show>
                  <Show when={props.description}>
                    <KobalteDialog.Description class="mt-1 text-[12.5px] leading-relaxed text-ns-muted">
                      {props.description}
                    </KobalteDialog.Description>
                  </Show>
                </div>
                <Show when={!props.hideCloseButton}>
                  <KobalteDialog.CloseButton
                    class="inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-ns-pill text-ns-muted transition hover:bg-ns-surface-high hover:text-ns-ink focus-visible:outline-2 focus-visible:outline-ns-primary"
                    aria-label={props.closeLabel ?? "Close"}
                  >
                    <X size={16} aria-hidden="true" />
                  </KobalteDialog.CloseButton>
                </Show>
              </div>
            </Show>
            <div class="min-h-0 flex-1 overflow-y-auto px-5 py-4">{props.children}</div>
            <Show when={props.footer}>
              <div class="flex items-center justify-end gap-2 border-t border-ns-border px-5 py-3">
                {props.footer}
              </div>
            </Show>
          </KobalteDialog.Content>
        </div>
      </KobalteDialog.Portal>
    </KobalteDialog.Root>
  );
}

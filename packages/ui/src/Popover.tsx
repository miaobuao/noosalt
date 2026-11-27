import { splitProps, type ComponentProps } from "solid-js";
import * as KobaltePopover from "@kobalte/core/popover";
import { cn } from "./cn";

export { KobaltePopover as Popover };

export const NsPopover = KobaltePopover.Root;
export const NsPopoverTrigger = KobaltePopover.Trigger;
export const NsPopoverCloseButton = KobaltePopover.CloseButton;

export function NsPopoverContent(props: ComponentProps<typeof KobaltePopover.Content>) {
  const [local, rest] = splitProps(props, ["class", "children"]);
  return (
    <KobaltePopover.Portal>
      <KobaltePopover.Content
        class={cn(
          "z-950 max-w-[calc(100vw-16px)] max-h-[calc(100dvh-24px)] overflow-y-auto rounded-ns-md border border-ns-border bg-ns-surface-high p-3 text-ns-ink shadow-[0_12px_32px_rgba(0,0,0,0.22)] outline-none",
          local.class,
        )}
        {...rest}
      >
        {local.children}
      </KobaltePopover.Content>
    </KobaltePopover.Portal>
  );
}

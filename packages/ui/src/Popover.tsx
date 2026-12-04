import { splitProps, type ComponentProps } from "solid-js";
import * as KobaltePopover from "@kobalte/core/popover";
import { cn } from "./cn";
import { useDialogPortalMount } from "./dialogPortalContext";

export { KobaltePopover as Popover };

export const NsPopover = KobaltePopover.Root;
export const NsPopoverTrigger = KobaltePopover.Trigger;
export const NsPopoverCloseButton = KobaltePopover.CloseButton;

export function NsPopoverContent(props: ComponentProps<typeof KobaltePopover.Content>) {
  const [local, rest] = splitProps(props, ["class", "children"]);
  const portalMount = useDialogPortalMount();
  return (
    <KobaltePopover.Portal mount={portalMount()}>
      <KobaltePopover.Content
        class={cn(
          "ns-anim-popover z-[var(--ui-z-popover,950)] max-w-[calc(100vw-1rem)] max-h-[calc(100dvh-1.5rem)] overflow-y-auto rounded-ui-md border border-ui-border bg-ui-surface-floating p-3 text-ui-ink shadow-[var(--ui-shadow-md)] outline-none",
          local.class,
        )}
        {...rest}
      >
        {local.children}
      </KobaltePopover.Content>
    </KobaltePopover.Portal>
  );
}

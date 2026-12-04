import { splitProps, type ComponentProps } from "solid-js";
import * as KobalteDropdownMenu from "@kobalte/core/dropdown-menu";
import { cn } from "./cn";
import { useDialogPortalMount } from "./dialogPortalContext";

export { KobalteDropdownMenu as DropdownMenu };

export const NsDropdownMenu = KobalteDropdownMenu.Root;
export const NsDropdownMenuTrigger = KobalteDropdownMenu.Trigger;

export function NsDropdownMenuContent(props: ComponentProps<typeof KobalteDropdownMenu.Content>) {
  const [local, rest] = splitProps(props, ["class", "children"]);
  const portalMount = useDialogPortalMount();
  return (
    <KobalteDropdownMenu.Portal mount={portalMount()}>
      <KobalteDropdownMenu.Content
        class={cn(
          "ns-anim-popover z-[var(--ui-z-menu,960)] min-w-[min(11.25rem,calc(100vw-1rem))] max-w-[calc(100vw-1rem)] max-h-[min(26.25rem,calc(100dvh-1.5rem))] overflow-y-auto rounded-ui-md border border-ui-border bg-ui-surface-floating p-1 text-ui-ink shadow-[var(--ui-shadow-md)] outline-none",
          local.class,
        )}
        {...rest}
      >
        {local.children}
      </KobalteDropdownMenu.Content>
    </KobalteDropdownMenu.Portal>
  );
}

export function NsDropdownMenuItem(props: ComponentProps<typeof KobalteDropdownMenu.Item>) {
  const [local, rest] = splitProps(props, ["class"]);
  return (
    <KobalteDropdownMenu.Item
      class={cn(
        "flex w-full cursor-pointer items-center gap-2 rounded-ui-xs px-2.5 py-1.5 text-left text-[0.8125rem] font-medium text-ui-ink outline-none select-none data-[highlighted]:bg-ui-surface-highest data-[disabled]:cursor-not-allowed data-[disabled]:opacity-45",
        local.class,
      )}
      {...rest}
    />
  );
}

export function NsDropdownMenuLabel(props: ComponentProps<typeof KobalteDropdownMenu.GroupLabel>) {
  const [local, rest] = splitProps(props, ["class"]);
  return (
    <KobalteDropdownMenu.GroupLabel
      class={cn(
        "px-2.5 py-1 text-[0.6875rem] font-semibold tracking-wider text-ui-muted uppercase",
        local.class,
      )}
      {...rest}
    />
  );
}

export function NsDropdownMenuSeparator(
  props: ComponentProps<typeof KobalteDropdownMenu.Separator>,
) {
  const [local, rest] = splitProps(props, ["class"]);
  return (
    <KobalteDropdownMenu.Separator
      class={cn("my-1 border-t border-ui-border", local.class)}
      {...rest}
    />
  );
}

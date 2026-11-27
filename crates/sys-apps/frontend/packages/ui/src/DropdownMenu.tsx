import { splitProps, type ComponentProps } from "solid-js";
import * as KobalteDropdownMenu from "@kobalte/core/dropdown-menu";
import { cn } from "./cn";

export { KobalteDropdownMenu as DropdownMenu };

export const NsDropdownMenu = KobalteDropdownMenu.Root;
export const NsDropdownMenuTrigger = KobalteDropdownMenu.Trigger;

export function NsDropdownMenuContent(props: ComponentProps<typeof KobalteDropdownMenu.Content>) {
  const [local, rest] = splitProps(props, ["class", "children"]);
  return (
    <KobalteDropdownMenu.Portal>
      <KobalteDropdownMenu.Content
        class={cn(
          "z-960 min-w-[min(180px,calc(100vw-16px))] max-w-[calc(100vw-16px)] max-h-[min(420px,calc(100dvh-24px))] overflow-y-auto rounded-ns-md border border-ns-border bg-ns-surface-high p-1 text-ns-ink shadow-[0_12px_32px_rgba(0,0,0,0.24)] outline-none",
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
        "flex w-full cursor-pointer items-center gap-2 rounded-ns-xs px-2.5 py-1.5 text-left text-[12.5px] font-medium text-ns-ink outline-none select-none data-[highlighted]:bg-ns-surface-highest data-[disabled]:cursor-not-allowed data-[disabled]:opacity-45",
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
        "px-2.5 py-1 text-[11px] font-semibold tracking-wider text-ns-muted uppercase",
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
      class={cn("my-1 border-t border-ns-border", local.class)}
      {...rest}
    />
  );
}

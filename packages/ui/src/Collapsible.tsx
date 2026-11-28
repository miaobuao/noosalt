import { splitProps, type ComponentProps } from "solid-js";
import * as KobalteCollapsible from "@kobalte/core/collapsible";
import { cn } from "./cn";

export { KobalteCollapsible as Collapsible };

export const NsCollapsible = KobalteCollapsible.Root;

export function NsCollapsibleTrigger(props: ComponentProps<typeof KobalteCollapsible.Trigger>) {
  const [local, rest] = splitProps(props, ["class"]);
  return (
    <KobalteCollapsible.Trigger
      class={cn(
        "flex w-full cursor-pointer items-center gap-2 text-left transition outline-none focus-visible:outline-2 focus-visible:outline-ui-primary",
        local.class,
      )}
      {...rest}
    />
  );
}

export function NsCollapsibleContent(props: ComponentProps<typeof KobalteCollapsible.Content>) {
  const [local, rest] = splitProps(props, ["class"]);
  return (
    <KobalteCollapsible.Content
      class={cn("ns-anim-collapsible overflow-hidden", local.class)}
      {...rest}
    />
  );
}

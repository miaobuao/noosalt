import { splitProps, type ComponentProps } from "solid-js";
import * as KobalteTabs from "@kobalte/core/tabs";
import { cn } from "./cn";

export { KobalteTabs as Tabs };

export function NsTabs(props: ComponentProps<typeof KobalteTabs.Root>) {
  const [local, rest] = splitProps(props, ["class"]);
  return <KobalteTabs.Root class={cn("flex flex-col", local.class)} {...rest} />;
}

export function NsTabsList(props: ComponentProps<typeof KobalteTabs.List>) {
  const [local, rest] = splitProps(props, ["class"]);
  return (
    <KobalteTabs.List
      class={cn(
        "relative inline-flex items-center gap-1 rounded-ui-control border border-ui-border bg-ui-surface-container p-1",
        local.class,
      )}
      {...rest}
    />
  );
}

export function NsTabsTrigger(props: ComponentProps<typeof KobalteTabs.Trigger>) {
  const [local, rest] = splitProps(props, ["class"]);
  return (
    <KobalteTabs.Trigger
      class={cn(
        "cursor-pointer rounded-[calc(var(--ui-control-radius)-2px)] px-3 py-1.5 text-[0.8125rem] font-semibold whitespace-nowrap text-ui-muted transition duration-140 hover:text-ui-ink focus-visible:outline-2 focus-visible:outline-ui-primary disabled:cursor-not-allowed disabled:opacity-45 data-[selected]:bg-ui-surface-elevated data-[selected]:text-ui-ink data-[selected]:shadow-[var(--ui-shadow-xs)]",
        local.class,
      )}
      {...rest}
    />
  );
}

export function NsTabsContent(props: ComponentProps<typeof KobalteTabs.Content>) {
  const [local, rest] = splitProps(props, ["class"]);
  return <KobalteTabs.Content class={cn("ns-anim-view outline-none", local.class)} {...rest} />;
}

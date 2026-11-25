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
        "relative inline-flex items-center gap-1 rounded-ns-pill border border-ns-border bg-ns-surface-container p-1",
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
        "cursor-pointer rounded-ns-pill px-3 py-1.5 text-[12.5px] font-semibold whitespace-nowrap text-ns-muted transition duration-140 hover:text-ns-ink focus-visible:outline-2 focus-visible:outline-ns-primary disabled:cursor-not-allowed disabled:opacity-45 data-[selected]:bg-ns-secondary-container data-[selected]:text-ns-on-secondary-container",
        local.class,
      )}
      {...rest}
    />
  );
}

export function NsTabsContent(props: ComponentProps<typeof KobalteTabs.Content>) {
  const [local, rest] = splitProps(props, ["class"]);
  return <KobalteTabs.Content class={cn("outline-none", local.class)} {...rest} />;
}

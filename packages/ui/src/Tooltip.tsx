import type { JSX } from "solid-js";
import * as KobalteTooltip from "@kobalte/core/tooltip";
import { cn } from "./cn";

export { KobalteTooltip as Tooltip };

export interface NsTooltipProps {
  label: JSX.Element;
  children: JSX.Element;
  placement?: KobalteTooltip.TooltipRootProps["placement"];
  openDelay?: number;
  class?: string;
}

export function NsTooltip(props: NsTooltipProps) {
  return (
    <KobalteTooltip.Root
      placement={props.placement ?? "top"}
      openDelay={props.openDelay ?? 300}
      gutter={6}
    >
      <KobalteTooltip.Trigger as="span" class="inline-flex">
        {props.children}
      </KobalteTooltip.Trigger>
      <KobalteTooltip.Portal>
        <KobalteTooltip.Content
          class={cn(
            "z-1050 max-w-xs rounded-ns-xs border border-ns-border bg-ns-surface-highest px-2 py-1 text-[11.5px] font-medium text-ns-ink shadow-md outline-none",
            props.class,
          )}
        >
          {props.label}
        </KobalteTooltip.Content>
      </KobalteTooltip.Portal>
    </KobalteTooltip.Root>
  );
}

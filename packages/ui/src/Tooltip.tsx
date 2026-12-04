import type { JSX } from "solid-js";
import * as KobalteTooltip from "@kobalte/core/tooltip";
import { cn } from "./cn";
import { useDialogPortalMount } from "./dialogPortalContext";

export { KobalteTooltip as Tooltip };

export interface NsTooltipProps {
  label: JSX.Element;
  children: JSX.Element;
  placement?: KobalteTooltip.TooltipRootProps["placement"];
  openDelay?: number;
  class?: string;
}

export function NsTooltip(props: NsTooltipProps) {
  const portalMount = useDialogPortalMount();
  return (
    <KobalteTooltip.Root
      placement={props.placement ?? "top"}
      openDelay={props.openDelay ?? 300}
      gutter={6}
    >
      <KobalteTooltip.Trigger as="span" class="inline-flex">
        {props.children}
      </KobalteTooltip.Trigger>
      <KobalteTooltip.Portal mount={portalMount()}>
        <KobalteTooltip.Content
          class={cn(
            "ns-anim-tooltip z-[var(--ui-z-tooltip,1050)] max-w-xs rounded-ui-xs border border-ui-border bg-ui-surface-highest px-2 py-1 text-[0.75rem] font-medium text-ui-ink shadow-md outline-none",
            props.class,
          )}
        >
          {props.label}
        </KobalteTooltip.Content>
      </KobalteTooltip.Portal>
    </KobalteTooltip.Root>
  );
}

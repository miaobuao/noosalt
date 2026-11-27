import { Show, type JSX } from "solid-js";
import * as KobalteSwitch from "@kobalte/core/switch";
import { cn } from "./cn";

export { KobalteSwitch as Switch };

export interface NsSwitchProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label?: JSX.Element;
  description?: JSX.Element;
  disabled?: boolean;
  class?: string;
  "aria-label"?: string;
  "data-testid"?: string;
}

export function NsSwitch(props: NsSwitchProps) {
  return (
    <KobalteSwitch.Root
      checked={props.checked}
      onChange={props.onChange}
      disabled={props.disabled}
      class={cn("inline-flex items-center gap-2.5 select-none", props.class)}
    >
      <Show when={props.label || props.description}>
        <div class="flex min-w-0 flex-1 flex-col">
          <Show when={props.label}>
            <KobalteSwitch.Label class="cursor-pointer text-[0.8125rem] font-medium text-ui-ink">
              {props.label}
            </KobalteSwitch.Label>
          </Show>
          <Show when={props.description}>
            <KobalteSwitch.Description class="text-[0.75rem] text-ui-muted">
              {props.description}
            </KobalteSwitch.Description>
          </Show>
        </div>
      </Show>
      <KobalteSwitch.Input aria-label={props["aria-label"]} data-testid={props["data-testid"]} />
      <KobalteSwitch.Control
        class={cn(
          "inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-ui-pill border border-ui-border bg-ui-surface-highest p-0.5 transition-colors duration-150 data-[checked]:border-ui-primary data-[checked]:bg-ui-primary data-[disabled]:cursor-not-allowed data-[disabled]:opacity-45",
        )}
      >
        <KobalteSwitch.Thumb class="h-3.5 w-3.5 rounded-full bg-white shadow-xs transition-transform duration-150 data-[checked]:translate-x-4" />
      </KobalteSwitch.Control>
    </KobalteSwitch.Root>
  );
}

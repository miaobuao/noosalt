import * as KobalteSelect from "@kobalte/core/select";
import { Check, ChevronDown } from "lucide-solid";
import { cn } from "./cn";
import { useDialogPortalMount } from "./dialogPortalContext";

export { KobalteSelect as Select };

export interface NsSelectOption<T extends string = string> {
  value: T;
  label: string;
  disabled?: boolean;
}

export interface NsSelectProps<T extends string = string> {
  options: readonly NsSelectOption<T>[];
  value: T;
  onChange: (value: T) => void;
  placeholder?: string;
  disabled?: boolean;
  id?: string;
  class?: string;
  triggerClass?: string;
  contentClass?: string;
  "aria-label"?: string;
  "data-testid"?: string;
}

export function NsSelect<T extends string = string>(props: NsSelectProps<T>) {
  const portalMount = useDialogPortalMount();
  const selectedOption = () =>
    props.options.find((o) => o.value === props.value) ?? null;

  return (
    <KobalteSelect.Root<NsSelectOption<T>>
      value={selectedOption()}
      onChange={(next) => {
        if (next) props.onChange(next.value);
      }}
      options={[...props.options]}
      optionValue="value"
      optionTextValue="label"
      optionDisabled="disabled"
      disabled={props.disabled}
      placeholder={props.placeholder}
      gutter={4}
      class={cn("inline-flex", props.class)}
      itemComponent={(itemProps) => (
        <KobalteSelect.Item
          item={itemProps.item}
          class="flex cursor-pointer items-center justify-between gap-2 rounded-ui-xs px-2.5 py-1.5 text-[0.8125rem] font-medium text-ui-ink outline-none select-none data-[highlighted]:bg-ui-surface-highest data-[selected]:bg-ui-secondary-container data-[selected]:text-ui-on-secondary-container data-[disabled]:cursor-not-allowed data-[disabled]:opacity-45"
        >
          <KobalteSelect.ItemLabel class="truncate">
            {itemProps.item.rawValue.label}
          </KobalteSelect.ItemLabel>
          <KobalteSelect.ItemIndicator>
            <Check size={13} aria-hidden="true" />
          </KobalteSelect.ItemIndicator>
        </KobalteSelect.Item>
      )}
    >
      <KobalteSelect.Trigger
        id={props.id}
        aria-label={props["aria-label"]}
        data-testid={props["data-testid"]}
        class={cn(
          "group inline-flex min-h-8 w-full cursor-pointer items-center justify-between gap-2 rounded-ui-sm border border-ui-border bg-ui-surface-low px-2.5 py-1.5 text-left text-[0.8125rem] font-medium text-ui-ink transition hover:border-ui-outline focus-visible:outline-2 focus-visible:outline-ui-primary disabled:cursor-not-allowed disabled:opacity-45",
          props.triggerClass,
        )}
      >
        <KobalteSelect.Value<NsSelectOption<T>> class="truncate">
          {(state) => state.selectedOption()?.label ?? props.placeholder ?? ""}
        </KobalteSelect.Value>
        <KobalteSelect.Icon class="shrink-0 text-ui-muted transition-transform duration-150 group-data-[expanded]:rotate-180">
          <ChevronDown size={14} aria-hidden="true" />
        </KobalteSelect.Icon>
      </KobalteSelect.Trigger>
      <KobalteSelect.Portal mount={portalMount()}>
        <KobalteSelect.Content
          class={cn(
            "ns-anim-popover pointer-events-auto z-[var(--ui-z-select,1020)] max-h-72 min-w-[var(--kb-popper-anchor-width)] overflow-y-auto rounded-ui-md border border-ui-border bg-ui-surface-floating p-1 text-ui-ink shadow-[var(--ui-shadow-md)] outline-none",
            props.contentClass,
          )}
        >
          <KobalteSelect.Listbox class="m-0 flex list-none flex-col gap-0.5 p-0 outline-none" />
        </KobalteSelect.Content>
      </KobalteSelect.Portal>
    </KobalteSelect.Root>
  );
}

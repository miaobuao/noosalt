import { For } from "solid-js";

export interface SegmentedOption<T extends string> {
  id?: string;
  value: T;
  label: string;
  disabled?: boolean;
}

export interface SegmentedControlProps<T extends string> {
  options: ReadonlyArray<SegmentedOption<T>>;
  value: T;
  onChange: (next: T) => void;
  role?: "tablist" | "radiogroup";
  id?: string;
}

export function SegmentedControl<T extends string>(props: SegmentedControlProps<T>) {
  const mode = () => props.role || "tablist";
  return (
    <div id={props.id} class="ns-segmented" role={mode()}>
      <For each={props.options}>
        {(opt) => {
          const active = () => props.value === opt.value;
          return (
            <button
              id={opt.id}
              type="button"
              class={`ns-seg-btn${active() ? " active" : ""}`}
              role={mode() === "radiogroup" ? "radio" : "tab"}
              aria-selected={mode() === "tablist" ? active() : undefined}
              aria-checked={mode() === "radiogroup" ? active() : undefined}
              disabled={opt.disabled}
              onClick={() => props.onChange(opt.value)}
            >
              {opt.label}
            </button>
          );
        }}
      </For>
    </div>
  );
}

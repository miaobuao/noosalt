import { For, Show, createEffect, createSignal, onCleanup, onMount } from "solid-js";

export interface SegmentedOption<T extends string> {
  id?: string;
  value: T;
  label: string;
  disabled?: boolean;
}

export interface SegmentedControlProps<T extends string> {
  options: ReadonlyArray<SegmentedOption<T>>;
  value: T | null;
  onChange: (next: T) => void;
  role?: "tablist" | "radiogroup";
  id?: string;
}

export function SegmentedControl<T extends string>(props: SegmentedControlProps<T>) {
  const mode = () => props.role || "tablist";
  let containerEl: HTMLDivElement | undefined;
  const buttonRefs = new Map<T, HTMLButtonElement>();
  const [indicator, setIndicator] = createSignal<{ left: number; width: number } | null>(null);

  const measureIndicator = () => {
    const val = props.value;
    const activeBtn = val !== null ? buttonRefs.get(val) : undefined;
    if (!activeBtn || activeBtn.offsetWidth <= 0) {
      setIndicator(null);
      return;
    }
    setIndicator({
      left: activeBtn.offsetLeft,
      width: activeBtn.offsetWidth,
    });
  };

  createEffect(() => {
    void props.value;
    void props.options;
    queueMicrotask(measureIndicator);
  });

  onMount(() => {
    measureIndicator();
    if (typeof ResizeObserver !== "undefined" && containerEl) {
      const ro = new ResizeObserver(measureIndicator);
      ro.observe(containerEl);
      onCleanup(() => ro.disconnect());
    }
  });

  return (
    <div
      ref={containerEl}
      id={props.id}
      class={`ns-segmented${indicator() ? " has-indicator" : ""}`}
      role={mode()}
    >
      <Show when={indicator()}>
        {(rect) => (
          <span
            aria-hidden="true"
            class="ns-seg-indicator"
            style={{
              width: `${rect().width}px`,
              transform: `translateX(${rect().left}px)`,
            }}
          />
        )}
      </Show>
      <For each={props.options}>
        {(opt) => {
          const active = () => props.value === opt.value;
          return (
            <button
              ref={(el) => {
                buttonRefs.set(opt.value, el);
                onCleanup(() => {
                  if (buttonRefs.get(opt.value) === el) {
                    buttonRefs.delete(opt.value);
                  }
                });
              }}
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

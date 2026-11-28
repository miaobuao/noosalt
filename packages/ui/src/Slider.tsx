import { For, Show, createMemo } from "solid-js";
import * as KobalteSlider from "@kobalte/core/slider";
import { cn } from "./cn";

export { KobalteSlider as Slider };

export interface NsSliderMark {
  value: number;
  label?: string;
}

export interface NsSliderProps {
  value: number;
  min?: number;
  max?: number;
  step?: number;
  disabled?: boolean;
  size?: "sm" | "md";
  marks?: ReadonlyArray<NsSliderMark>;
  onChange: (value: number) => void;
  onChangeEnd?: (value: number) => void;
  class?: string;
  "aria-label"?: string;
  "data-testid"?: string;
}

export function NsSlider(props: NsSliderProps) {
  const min = () => props.min ?? 0;
  const max = () => props.max ?? 100;
  const step = () => props.step ?? 1;
  const size = () => props.size ?? "md";

  const clampedValue = createMemo(() => {
    const lo = min();
    const hi = max();
    if (!Number.isFinite(props.value)) return lo;
    return Math.max(lo, Math.min(hi, props.value));
  });

  const markPercent = (val: number): number => {
    const span = max() - min();
    if (span <= 0) return 0;
    return Math.max(0, Math.min(100, ((val - min()) / span) * 100));
  };

  const hasMarkLabels = createMemo(() =>
    Boolean(props.marks?.some((m) => typeof m.label === "string" && m.label.length > 0)),
  );

  return (
    <KobalteSlider.Root
      value={[clampedValue()]}
      minValue={min()}
      maxValue={max()}
      step={step()}
      disabled={props.disabled}
      data-testid={props["data-testid"]}
      data-value={String(clampedValue())}
      onChange={(vals) => {
        const next = vals[0];
        if (next !== undefined && Number.isFinite(next)) {
          props.onChange(next);
        }
      }}
      onChangeEnd={(vals) => {
        const next = vals[0];
        if (next !== undefined && Number.isFinite(next)) {
          props.onChangeEnd?.(next);
        }
      }}
      class={cn(
        "relative flex w-full flex-col select-none touch-none",
        props.disabled && "opacity-60",
        props.class,
      )}
    >
      <div class={size() === "sm" ? "px-[8px]" : "px-[9px]"}>
        <KobalteSlider.Track
          class={cn(
            "relative flex w-full cursor-pointer items-center data-[disabled]:cursor-not-allowed",
            size() === "sm" ? "h-5" : "h-6",
          )}
        >
          {/* Recessed rail */}
          <div
            aria-hidden="true"
            class={cn(
              "w-full rounded-full border border-ui-border/75 bg-ui-surface-highest/95 shadow-[inset_0_1px_2px_rgba(15,23,42,0.10)] dark:bg-ui-surface-highest dark:shadow-[inset_0_1px_2px_rgba(0,0,0,0.45)]",
              size() === "sm" ? "h-[5px]" : "h-[6px]",
            )}
          />

          {/* Active filled track */}
          <KobalteSlider.Fill
            class={cn(
              "pointer-events-none absolute top-1/2 rounded-full bg-ui-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.28)] transition-[background-color] duration-150 data-[disabled]:bg-ui-outline/65",
              size() === "sm" ? "-mt-[2.5px] h-[5px]" : "-mt-[3px] h-[6px]",
            )}
          />

          {/* Optional subtle track ticks */}
          <Show when={props.marks && props.marks.length > 0}>
            <div aria-hidden="true" class="pointer-events-none absolute inset-x-0 top-1/2">
              <For each={props.marks}>
                {(mark) => {
                  const pct = () => markPercent(mark.value);
                  const active = () => mark.value <= clampedValue();
                  return (
                    <span
                      class={cn(
                        "absolute top-1/2 h-1 w-1 -translate-x-1/2 -translate-y-1/2 rounded-full transition-colors",
                        active()
                          ? "bg-white/70 dark:bg-white/60"
                          : "bg-ui-muted/45 dark:bg-ui-muted/55",
                      )}
                      style={{ left: `${pct()}%` }}
                    />
                  );
                }}
              </For>
            </div>
          </Show>

          {/* Elevated tactile thumb (24px hit area, crisp ringed knob) */}
          <KobalteSlider.Thumb
            aria-label={props["aria-label"]}
            class={cn(
              "group/thumb top-1/2 -mt-3 flex h-6 w-6 cursor-grab items-center justify-center rounded-full focus-visible:outline-none active:cursor-grabbing data-[disabled]:cursor-not-allowed",
            )}
          >
            <span
              aria-hidden="true"
              class={cn(
                "block rounded-full border-[2px] border-ui-primary bg-white transition-[transform,box-shadow,border-color,background-color] duration-140 dark:bg-[#f4f7ff]",
                "shadow-[0_1px_2px_rgba(15,23,42,0.22),0_2px_6px_rgba(15,23,42,0.12)] dark:shadow-[0_1px_3px_rgba(0,0,0,0.58),0_0_0_1px_rgba(255,255,255,0.12)]",
                "group-hover/thumb:scale-[1.12] group-hover/thumb:shadow-[0_0_0_5px_color-mix(in_srgb,var(--ui-primary)_16%,transparent),0_2px_6px_rgba(15,23,42,0.24)]",
                "group-active/thumb:scale-[1.06] group-active/thumb:shadow-[0_0_0_7px_color-mix(in_srgb,var(--ui-primary)_22%,transparent),0_2px_8px_rgba(15,23,42,0.28)]",
                "group-focus-visible/thumb:shadow-[0_0_0_6px_color-mix(in_srgb,var(--ui-primary)_26%,transparent),0_2px_6px_rgba(15,23,42,0.24)]",
                "group-data-[disabled]/thumb:scale-100 group-data-[disabled]/thumb:border-ui-outline/75 group-data-[disabled]/thumb:bg-ui-surface-high group-data-[disabled]/thumb:shadow-none",
                size() === "sm" ? "h-[15px] w-[15px]" : "h-[18px] w-[18px]",
              )}
            />
            <KobalteSlider.Input aria-label={props["aria-label"]} />
          </KobalteSlider.Thumb>
        </KobalteSlider.Track>

        {/* Optional mark labels aligned directly to thumb positions */}
        <Show when={hasMarkLabels()}>
          <div class="relative mt-1 h-4 font-mono text-[0.6875rem] text-ui-muted select-none">
            <For each={props.marks}>
              {(mark) => {
                const pct = () => markPercent(mark.value);
                const alignClass = () =>
                  pct() <= 0.5
                    ? "translate-x-0"
                    : pct() >= 99.5
                      ? "-translate-x-full"
                      : "-translate-x-1/2";
                const isCurrent = () => mark.value === clampedValue();
                return (
                  <Show when={mark.label}>
                    {(label) => (
                      <span
                        class={cn(
                          "absolute top-0 whitespace-nowrap transition-colors",
                          alignClass(),
                          isCurrent() && "font-semibold text-ui-ink",
                        )}
                        style={{ left: `${pct()}%` }}
                      >
                        {label()}
                      </span>
                    )}
                  </Show>
                );
              }}
            </For>
          </div>
        </Show>
      </div>
    </KobalteSlider.Root>
  );
}

import { For, Show, createMemo } from "solid-js";
import { cn } from "@noosalt/ui";
import type { OutlineItem } from "../editor/markdownUtils";
import type { MarkdownDict } from "../locales";

export interface OutlinePanelProps {
  open: boolean;
  items: OutlineItem[];
  currentLine: number;
  dict: MarkdownDict;
  onSelectLine: (line: number) => void;
}

const LEVEL_CLASS: Record<number, string> = {
  1: "pl-2 font-semibold text-ns-ink",
  2: "pl-[18px]",
  3: "pl-7 text-[12px]",
  4: "pl-[38px] text-[11.5px]",
};

export function OutlinePanel(props: OutlinePanelProps) {
  const activeLine = createMemo(() => {
    let best = -1;
    for (const item of props.items) {
      if (item.line <= props.currentLine) {
        best = item.line;
      } else {
        break;
      }
    }
    return best;
  });

  return (
    <Show when={props.open}>
      <aside
        class="flex min-h-0 w-[224px] shrink-0 flex-col border-r border-ns-border bg-ns-surface-low max-[760px]:w-[180px] max-[560px]:hidden"
        aria-label={props.dict.outlineHeading}
      >
        <div class="px-3.5 pt-3 pb-2 text-[11px] font-bold tracking-[0.06em] text-ns-muted uppercase">
          {props.dict.outlineHeading}
        </div>
        <Show
          when={props.items.length > 0}
          fallback={
            <div class="px-3.5 py-3 text-[12px] leading-normal text-ns-muted">
              {props.dict.outlineEmpty}
            </div>
          }
        >
          <nav class="flex min-h-0 flex-1 flex-col gap-0.5 overflow-y-auto px-2 pb-3.5">
            <For each={props.items}>
              {(item) => {
                const lvl = () => Math.min(item.level, 4);
                const isActive = () => activeLine() === item.line;
                return (
                  <button
                    type="button"
                    class={cn(
                      "flex w-full cursor-pointer items-center rounded-ns-xs border-0 px-2 py-1.5 text-left font-[inherit] text-[12.5px] font-medium transition duration-140",
                      LEVEL_CLASS[lvl()] ?? LEVEL_CLASS[4],
                      isActive()
                        ? "bg-ns-primary-container font-semibold text-ns-on-primary-container"
                        : "bg-transparent text-ns-muted hover:bg-ns-surface-container hover:text-ns-ink",
                    )}
                    title={item.text}
                    onClick={() => props.onSelectLine(item.line)}
                  >
                    <span class="ns-truncate">{item.text}</span>
                  </button>
                );
              }}
            </For>
          </nav>
        </Show>
      </aside>
    </Show>
  );
}

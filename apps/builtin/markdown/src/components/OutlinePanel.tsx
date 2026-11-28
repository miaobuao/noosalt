import { For, Show, createMemo } from "solid-js";
import { cn } from "@spacekernel/ui";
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
  1: "pl-2 font-semibold text-ui-ink",
  2: "pl-[18px]",
  3: "pl-7 text-[0.75rem]",
  4: "pl-[38px] text-[0.7188rem]",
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
        class="ns-anim-slide-left flex min-h-0 w-[clamp(164px,24vw,224px)] shrink-0 flex-col border-r border-ui-border bg-ui-surface-low max-[560px]:hidden"
        aria-label={props.dict.outlineHeading}
      >
        <div class="px-3.5 pt-3 pb-2 text-[0.6875rem] font-bold tracking-[0.06em] text-ui-muted uppercase">
          {props.dict.outlineHeading}
        </div>
        <Show
          when={props.items.length > 0}
          fallback={
            <div class="px-3.5 py-3 text-[0.75rem] leading-normal text-ui-muted">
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
                      "flex w-full cursor-pointer items-center rounded-ui-xs border-0 px-2 py-1.5 text-left font-[inherit] text-[0.7813rem] font-medium transition duration-140",
                      LEVEL_CLASS[lvl()] ?? LEVEL_CLASS[4],
                      isActive()
                        ? "bg-ui-primary-container font-semibold text-ui-on-primary-container"
                        : "bg-transparent text-ui-muted hover:bg-ui-surface-container hover:text-ui-ink",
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

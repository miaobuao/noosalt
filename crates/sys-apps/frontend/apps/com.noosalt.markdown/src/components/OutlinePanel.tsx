import { For, Show, createMemo } from "solid-js";
import type { OutlineItem } from "../editor/markdownUtils";
import type { MarkdownDict } from "../locales";

export interface OutlinePanelProps {
  open: boolean;
  items: OutlineItem[];
  currentLine: number;
  dict: MarkdownDict;
  onSelectLine: (line: number) => void;
}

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
      <aside class="outline-pane" aria-label={props.dict.outlineHeading}>
        <div class="outline-header">{props.dict.outlineHeading}</div>
        <Show
          when={props.items.length > 0}
          fallback={<div class="outline-empty">{props.dict.outlineEmpty}</div>}
        >
          <nav class="outline-list">
            <For each={props.items}>
              {(item) => (
                <button
                  type="button"
                  class={`outline-item lvl-${Math.min(item.level, 4)}${
                    activeLine() === item.line ? " active" : ""
                  }`}
                  title={item.text}
                  onClick={() => props.onSelectLine(item.line)}
                >
                  <span class="ns-truncate">{item.text}</span>
                </button>
              )}
            </For>
          </nav>
        </Show>
      </aside>
    </Show>
  );
}

import { For, Show } from "solid-js";
import type { FileVersion } from "@noosalt/sdk";
import type { TextEditorDict } from "../locales";

function shortHex(hexStr: string, head = 6, tail = 4): string {
  const s = String(hexStr || "");
  if (s.length <= head + tail + 3) return s;
  return `${s.slice(0, head)}…${s.slice(-tail)}`;
}

export interface HistoryListProps {
  versions: FileVersion[];
  myUserHex: string;
  dict: TextEditorDict;
  visible: boolean;
}

export function HistoryList(props: HistoryListProps) {
  const ordered = () => props.versions.slice().reverse();

  return (
    <div
      class={`history-wrap${props.visible ? "" : " hidden"}`}
      id="historyView"
    >
      <Show
        when={ordered().length > 0}
        fallback={<div class="ns-empty">{props.dict.noHistory}</div>}
      >
        <For each={ordered()}>
          {(v, idx) => {
            const verNum = () => ordered().length - idx();
            const isSelf = () =>
              !!props.myUserHex && v.authorUserHex === props.myUserHex;
            const subText = () => {
              const authorShort = shortHex(v.authorUserHex);
              const parts = [
                props.dict.bytesExact(v.totalLength),
                isSelf() ? `${props.dict.you} · ${authorShort}` : authorShort,
              ];
              if (v.parentCount > 1) {
                parts.push(props.dict.merged(v.parentCount));
              }
              return parts.join(" · ");
            };
            return (
              <div class="history-card">
                <div class={`history-ico${idx() === 0 ? " latest" : ""}`}>
                  <svg
                    width="17"
                    height="17"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="2"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                  >
                    <polyline points="1 4 1 10 7 10" />
                    <path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10" />
                    <polyline points="12 7 12 12 15 14" />
                  </svg>
                </div>
                <div class="history-body">
                  <div class="history-top">
                    <span class="history-ver">v{verNum()}</span>
                    <Show when={idx() === 0}>
                      <span class="ns-pill ns-pill-success">
                        {props.dict.latest}
                      </span>
                    </Show>
                    <span class="ns-mono history-sub" title={v.versionHex}>
                      #{String(v.versionHex || "").slice(0, 8)}
                    </span>
                  </div>
                  <div class="history-sub" title={v.authorUserHex}>
                    {subText()}
                  </div>
                </div>
              </div>
            );
          }}
        </For>
      </Show>
    </div>
  );
}

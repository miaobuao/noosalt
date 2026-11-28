import { For, Show, createSignal, onCleanup } from "solid-js";
import type { FileVersion } from "@spacekernel/sdk";
import { formatByteSize } from "../document";

function shortHex(hexStr: string, head = 6, tail = 4): string {
  const s = String(hexStr || "");
  if (s.length <= head + tail + 3) return s;
  return `${s.slice(0, head)}…${s.slice(-tail)}`;
}

export interface HistoryListDict {
  noHistory: string;
  latest: string;
  you: string;
  merged: (n: number) => string;
  copyHash: string;
  copiedHash: string;
}

export interface HistoryListProps {
  versions: FileVersion[];
  myUserHex: string;
  dict: HistoryListDict;
  visible: boolean;
}

export function HistoryList(props: HistoryListProps) {
  const [copiedHex, setCopiedHex] = createSignal<string | null>(null);
  let copyTimer: ReturnType<typeof setTimeout> | null = null;

  onCleanup(() => {
    if (copyTimer !== null) {
      clearTimeout(copyTimer);
      copyTimer = null;
    }
  });

  const ordered = () => props.versions.slice().reverse();

  async function copyVersionHex(hex: string) {
    if (!hex) return;
    try {
      await navigator.clipboard.writeText(hex);
      setCopiedHex(hex);
      if (copyTimer !== null) clearTimeout(copyTimer);
      copyTimer = setTimeout(() => {
        copyTimer = null;
        setCopiedHex(null);
      }, 1400);
    } catch {
      // Clipboard may be unavailable inside restricted sandbox contexts.
    }
  }

  return (
    <div
      class={
        props.visible
          ? "ns-anim-view flex min-h-0 flex-1 flex-col items-center gap-2 overflow-y-auto px-6 py-5"
          : "hidden"
      }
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
                formatByteSize(v.totalLength),
                isSelf() ? `${props.dict.you} · ${authorShort}` : authorShort,
              ];
              if (v.parentCount > 1) {
                parts.push(props.dict.merged(v.parentCount));
              }
              return parts.join(" · ");
            };
            const isCopied = () => copiedHex() === v.versionHex;
            return (
              <div class="flex w-full max-w-[640px] items-start gap-3 rounded-ui-md border border-ui-border bg-ui-surface-low px-4 py-[13px]">
                <div
                  class={`flex h-[34px] w-[34px] shrink-0 items-center justify-center rounded-[10px] ${
                    idx() === 0
                      ? "bg-ui-primary-container text-ui-on-primary-container"
                      : "bg-ui-surface-highest text-ui-muted"
                  }`}
                >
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
                <div class="flex min-w-0 flex-1 flex-col gap-1">
                  <div class="flex flex-wrap items-center gap-2">
                    <span class="text-[0.875rem] font-bold text-ui-ink">
                      v{verNum()}
                    </span>
                    <Show when={idx() === 0}>
                      <span class="ns-pill ns-pill-success">
                        {props.dict.latest}
                      </span>
                    </Show>
                    <button
                      type="button"
                      class="ns-mono cursor-pointer rounded-[6px] border-0 bg-transparent px-1.5 py-0.5 text-[0.75rem] text-ui-muted transition hover:bg-ui-surface-high hover:text-ui-ink"
                      title={props.dict.copyHash}
                      onClick={() => {
                        void copyVersionHex(v.versionHex);
                      }}
                    >
                      {isCopied()
                        ? props.dict.copiedHash
                        : `#${String(v.versionHex || "").slice(0, 8)}`}
                    </button>
                  </div>
                  <div class="text-[0.75rem] text-ui-muted" title={v.authorUserHex}>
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

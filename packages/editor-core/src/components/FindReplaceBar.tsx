import { Show, createEffect, onCleanup } from "solid-js";
import type { FindQueryState, SearchStats } from "../search";

export interface FindReplaceDict {
  findPlaceholder: string;
  replacePlaceholder: string;
  toggleReplace: string;
  matchCase: string;
  wholeWord: string;
  useRegex: string;
  prevMatch: string;
  nextMatch: string;
  replaceOne: string;
  replaceAll: string;
  closeFind: string;
  matchCount: (active: number, total: number) => string;
  noMatches: string;
  invalidRegex: string;
}

export interface FindReplaceBarProps {
  open: boolean;
  showReplace: boolean;
  readOnly: boolean;
  query: FindQueryState;
  stats: SearchStats;
  focusSeq: number;
  dict: FindReplaceDict;
  onQueryChange: (patch: Partial<FindQueryState>) => void;
  onToggleReplace: () => void;
  onFindNext: () => void;
  onFindPrev: () => void;
  onReplaceOne: () => void;
  onReplaceAll: () => void;
  onClose: () => void;
}

const INPUT_WRAP_BASE =
  "flex h-[30px] min-w-[160px] max-w-[340px] flex-1 items-center gap-1.5 rounded-ui-xs border bg-ui-surface px-2 transition-colors duration-140 focus-within:border-ui-primary";
const INPUT_BASE =
  "min-w-0 flex-1 border-0 bg-transparent p-0 font-mono text-[0.7813rem] text-ui-ink outline-none placeholder:font-sans placeholder:text-ui-muted";
const ICON_BTN_BASE =
  "inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-ui-xs border font-mono text-[0.7188rem] font-semibold transition duration-140 disabled:cursor-not-allowed disabled:opacity-40";
const FLAG_BTN_BASE =
  "inline-flex h-7 cursor-pointer items-center justify-center rounded-ui-xs border px-[7px] font-mono text-[0.7188rem] font-semibold transition duration-140";
const ACTIVE_TONE =
  "border-ui-primary/35 bg-ui-primary-container text-ui-on-primary-container";
const IDLE_TONE =
  "border-transparent bg-transparent text-ui-muted hover:not-disabled:bg-ui-surface-high hover:not-disabled:text-ui-ink";
const ACTION_BTN_CLASS =
  "inline-flex h-7 cursor-pointer items-center justify-center rounded-ui-xs border border-ui-border bg-ui-surface px-2.5 font-sans text-[0.75rem] font-semibold text-ui-ink transition duration-140 hover:not-disabled:bg-ui-surface-high disabled:cursor-not-allowed disabled:opacity-40";

export function FindReplaceBar(props: FindReplaceBarProps) {
  let findInputEl: HTMLInputElement | undefined;

  createEffect(() => {
    const seq = props.focusSeq;
    if (!props.open || seq === 0) return;
    queueMicrotask(() => {
      findInputEl?.focus();
      findInputEl?.select();
    });
  });

  createEffect(() => {
    if (!props.open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        props.onClose();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    onCleanup(() => document.removeEventListener("keydown", onKeyDown));
  });

  const counterText = () => {
    if (!props.query.search) return "";
    const st = props.stats;
    switch (st.kind) {
      case "empty":
        return "";
      case "invalid-regex":
        return props.dict.invalidRegex;
      case "matches":
        if (st.total === 0) return props.dict.noMatches;
        return props.dict.matchCount(st.activeIndex ?? 0, st.total);
    }
  };

  const isInvalidRegex = () => props.stats.kind === "invalid-regex";
  const hasMatches = () =>
    !!props.query.search &&
    props.stats.kind === "matches" &&
    props.stats.total > 0;
  const isErrorTone = () =>
    props.stats.kind === "invalid-regex" ||
    (props.stats.kind === "matches" && props.stats.total === 0);

  return (
    <Show when={props.open}>
      <div
        class="ns-anim-slide-down flex shrink-0 flex-col gap-1.5 border-b border-ui-border bg-ui-surface-low px-3.5 py-2"
        role="search"
      >
        <div class="flex min-w-0 flex-wrap items-center gap-1.5">
          <Show when={!props.readOnly}>
            <button
              type="button"
              class={`${ICON_BTN_BASE} ${props.showReplace ? ACTIVE_TONE : IDLE_TONE}`}
              title={props.dict.toggleReplace}
              aria-label={props.dict.toggleReplace}
              aria-expanded={props.showReplace}
              onClick={() => props.onToggleReplace()}
            >
              <svg
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2.1"
                stroke-linecap="round"
                stroke-linejoin="round"
                class={`transition-transform duration-140 ${props.showReplace ? "rotate-90" : ""}`}
              >
                <polyline points="9 18 15 12 9 6" />
              </svg>
            </button>
          </Show>

          <div
            class={`${INPUT_WRAP_BASE} ${
              isInvalidRegex() ? "border-ui-error" : "border-ui-border"
            }`}
          >
            <input
              ref={findInputEl}
              type="text"
              class={INPUT_BASE}
              placeholder={props.dict.findPlaceholder}
              value={props.query.search}
              onInput={(e) =>
                props.onQueryChange({ search: e.currentTarget.value })
              }
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  if (e.shiftKey) {
                    props.onFindPrev();
                  } else {
                    props.onFindNext();
                  }
                }
              }}
            />
            <Show when={counterText()}>
              <span
                class={`font-mono text-[0.6875rem] whitespace-nowrap tabular-nums ${
                  isErrorTone()
                    ? "text-ui-error"
                    : "text-ui-muted"
                }`}
              >
                {counterText()}
              </span>
            </Show>
          </div>

          <div class="inline-flex shrink-0 items-center gap-[3px]">
            <button
              type="button"
              class={`${FLAG_BTN_BASE} ${props.query.caseSensitive ? ACTIVE_TONE : IDLE_TONE}`}
              title={props.dict.matchCase}
              aria-pressed={props.query.caseSensitive}
              onClick={() =>
                props.onQueryChange({
                  caseSensitive: !props.query.caseSensitive,
                })
              }
            >
              Aa
            </button>
            <button
              type="button"
              class={`${FLAG_BTN_BASE} ${props.query.wholeWord ? ACTIVE_TONE : IDLE_TONE}`}
              title={props.dict.wholeWord}
              aria-pressed={props.query.wholeWord}
              onClick={() =>
                props.onQueryChange({ wholeWord: !props.query.wholeWord })
              }
            >
              ab
            </button>
            <button
              type="button"
              class={`${FLAG_BTN_BASE} ${props.query.regexp ? ACTIVE_TONE : IDLE_TONE}`}
              title={props.dict.useRegex}
              aria-pressed={props.query.regexp}
              onClick={() =>
                props.onQueryChange({ regexp: !props.query.regexp })
              }
            >
              .*
            </button>
          </div>

          <div class="inline-flex shrink-0 items-center gap-[3px]">
            <button
              type="button"
              class={`${ICON_BTN_BASE} ${IDLE_TONE}`}
              title={props.dict.prevMatch}
              aria-label={props.dict.prevMatch}
              disabled={!hasMatches()}
              onClick={() => props.onFindPrev()}
            >
              <svg
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2.1"
                stroke-linecap="round"
                stroke-linejoin="round"
              >
                <polyline points="18 15 12 9 6 15" />
              </svg>
            </button>
            <button
              type="button"
              class={`${ICON_BTN_BASE} ${IDLE_TONE}`}
              title={props.dict.nextMatch}
              aria-label={props.dict.nextMatch}
              disabled={!hasMatches()}
              onClick={() => props.onFindNext()}
            >
              <svg
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2.1"
                stroke-linecap="round"
                stroke-linejoin="round"
              >
                <polyline points="6 9 12 15 18 9" />
              </svg>
            </button>
            <button
              type="button"
              class={`${ICON_BTN_BASE} ${IDLE_TONE}`}
              title={props.dict.closeFind}
              aria-label={props.dict.closeFind}
              onClick={() => props.onClose()}
            >
              <svg
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2.1"
                stroke-linecap="round"
                stroke-linejoin="round"
              >
                <line x1="18" y1="6" x2="6" y2="18" />
                <line x1="6" y1="6" x2="18" y2="18" />
              </svg>
            </button>
          </div>
        </div>

        <Show when={props.showReplace && !props.readOnly}>
          <div class="ns-anim-slide-down flex min-w-0 flex-wrap items-center gap-1.5">
            <span class="w-7 shrink-0" aria-hidden="true" />
            <div class={`${INPUT_WRAP_BASE} border-ui-border`}>
              <input
                type="text"
                class={INPUT_BASE}
                placeholder={props.dict.replacePlaceholder}
                value={props.query.replace}
                onInput={(e) =>
                  props.onQueryChange({ replace: e.currentTarget.value })
                }
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    if (e.altKey || e.metaKey || e.ctrlKey) {
                      props.onReplaceAll();
                    } else {
                      props.onReplaceOne();
                    }
                  }
                }}
              />
            </div>
            <div class="inline-flex shrink-0 items-center gap-[3px]">
              <button
                type="button"
                class={ACTION_BTN_CLASS}
                disabled={!hasMatches()}
                onClick={() => props.onReplaceOne()}
              >
                {props.dict.replaceOne}
              </button>
              <button
                type="button"
                class={ACTION_BTN_CLASS}
                disabled={!hasMatches()}
                onClick={() => props.onReplaceAll()}
              >
                {props.dict.replaceAll}
              </button>
            </div>
          </div>
        </Show>
      </div>
    </Show>
  );
}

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
    if (props.stats.invalidRegex) return props.dict.invalidRegex;
    if (props.stats.total === 0) return props.dict.noMatches;
    return props.dict.matchCount(props.stats.activeIndex, props.stats.total);
  };

  const hasMatches = () =>
    !!props.query.search && !props.stats.invalidRegex && props.stats.total > 0;

  return (
    <Show when={props.open}>
      <div class="find-bar" role="search">
        <div class="find-row">
          <Show when={!props.readOnly}>
            <button
              type="button"
              class={`find-icon-btn${props.showReplace ? " active" : ""}`}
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
                style={{
                  transform: props.showReplace ? "rotate(90deg)" : "none",
                  transition:
                    "transform var(--ns-duration-fast) var(--ns-ease-standard)",
                }}
              >
                <polyline points="9 18 15 12 9 6" />
              </svg>
            </button>
          </Show>

          <div
            class={`find-input-wrap${
              props.stats.invalidRegex ? " invalid" : ""
            }`}
          >
            <input
              ref={findInputEl}
              type="text"
              class="find-input"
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
                class={`find-counter${
                  props.stats.invalidRegex || props.stats.total === 0
                    ? " warn"
                    : ""
                }`}
              >
                {counterText()}
              </span>
            </Show>
          </div>

          <div class="find-flags">
            <button
              type="button"
              class={`find-flag-btn${props.query.caseSensitive ? " active" : ""}`}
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
              class={`find-flag-btn${props.query.wholeWord ? " active" : ""}`}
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
              class={`find-flag-btn${props.query.regexp ? " active" : ""}`}
              title={props.dict.useRegex}
              aria-pressed={props.query.regexp}
              onClick={() =>
                props.onQueryChange({ regexp: !props.query.regexp })
              }
            >
              .*
            </button>
          </div>

          <div class="find-nav">
            <button
              type="button"
              class="find-icon-btn"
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
              class="find-icon-btn"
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
              class="find-icon-btn"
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
          <div class="find-row replace-row">
            <span class="find-row-spacer" aria-hidden="true" />
            <div class="find-input-wrap">
              <input
                type="text"
                class="find-input"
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
            <div class="find-replace-actions">
              <button
                type="button"
                class="find-action-btn"
                disabled={!hasMatches()}
                onClick={() => props.onReplaceOne()}
              >
                {props.dict.replaceOne}
              </button>
              <button
                type="button"
                class="find-action-btn"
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

import { Show } from "solid-js";
import type { MarkdownFormatAction } from "../editor/formatting";
import type { MarkdownDict } from "../locales";

export interface FormatToolbarProps {
  visible: boolean;
  dict: MarkdownDict;
  onAction: (action: MarkdownFormatAction) => void;
}

export function FormatToolbar(props: FormatToolbarProps) {
  return (
    <Show when={props.visible}>
      <div class="fmt-bar" role="toolbar" aria-label="Markdown formatting">
        <button
          type="button"
          class="fmt-btn fmt-mono"
          title={props.dict.fmtHeading1}
          onClick={() => props.onAction("h1")}
        >
          H1
        </button>
        <button
          type="button"
          class="fmt-btn fmt-mono"
          title={props.dict.fmtHeading2}
          onClick={() => props.onAction("h2")}
        >
          H2
        </button>
        <button
          type="button"
          class="fmt-btn fmt-mono"
          title={props.dict.fmtHeading3}
          onClick={() => props.onAction("h3")}
        >
          H3
        </button>

        <span class="fmt-sep" aria-hidden="true" />

        <button
          type="button"
          class="fmt-btn"
          style={{ "font-weight": "800" }}
          title={props.dict.fmtBold}
          onClick={() => props.onAction("bold")}
        >
          B
        </button>
        <button
          type="button"
          class="fmt-btn"
          style={{ "font-style": "italic", "font-family": "Georgia, serif" }}
          title={props.dict.fmtItalic}
          onClick={() => props.onAction("italic")}
        >
          I
        </button>
        <button
          type="button"
          class="fmt-btn"
          style={{ "text-decoration": "line-through" }}
          title={props.dict.fmtStrike}
          onClick={() => props.onAction("strike")}
        >
          S
        </button>
        <button
          type="button"
          class="fmt-btn fmt-mono"
          title={props.dict.fmtInlineCode}
          onClick={() => props.onAction("code")}
        >
          {"</>"}
        </button>

        <span class="fmt-sep" aria-hidden="true" />

        <button
          type="button"
          class="fmt-btn"
          title={props.dict.fmtQuote}
          aria-label={props.dict.fmtQuote}
          onClick={() => props.onAction("quote")}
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
            <path d="M3 21c3 0 7-1 7-8V5c0-1.25-.756-2.017-2-2H4c-1.25 0-2 .75-2 1.972V11c0 1.25.75 2 2 2 1 0 1 0 1 1v1c0 1-1 2-2 2s-1 .008-1 1.031V21z" />
            <path d="M15 21c3 0 7-1 7-8V5c0-1.25-.757-2.017-2-2h-4c-1.25 0-2 .75-2 1.972V11c0 1.25.75 2 2 2h.75c0 2.25.25 4-2.75 4v3z" />
          </svg>
        </button>
        <button
          type="button"
          class="fmt-btn"
          title={props.dict.fmtBullet}
          aria-label={props.dict.fmtBullet}
          onClick={() => props.onAction("bullet")}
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
            <line x1="8" y1="6" x2="21" y2="6" />
            <line x1="8" y1="12" x2="21" y2="12" />
            <line x1="8" y1="18" x2="21" y2="18" />
            <circle cx="4" cy="6" r="1" fill="currentColor" />
            <circle cx="4" cy="12" r="1" fill="currentColor" />
            <circle cx="4" cy="18" r="1" fill="currentColor" />
          </svg>
        </button>
        <button
          type="button"
          class="fmt-btn"
          title={props.dict.fmtTask}
          aria-label={props.dict.fmtTask}
          onClick={() => props.onAction("task")}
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
            <rect x="3" y="5" width="6" height="6" rx="1.5" />
            <path d="M4.8 8L6.2 9.4L8.5 6.8" />
            <line x1="12" y1="8" x2="21" y2="8" />
            <rect x="3" y="14" width="6" height="6" rx="1.5" />
            <line x1="12" y1="17" x2="21" y2="17" />
          </svg>
        </button>

        <span class="fmt-sep" aria-hidden="true" />

        <button
          type="button"
          class="fmt-btn"
          title={props.dict.fmtCodeBlock}
          aria-label={props.dict.fmtCodeBlock}
          onClick={() => props.onAction("codeblock")}
        >
          <svg
            width="14"
            height="14"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
            stroke-linejoin="round"
          >
            <rect x="3" y="4" width="18" height="16" rx="3" />
            <polyline points="9.5 9.5 7 12 9.5 14.5" />
            <polyline points="14.5 9.5 17 12 14.5 14.5" />
          </svg>
        </button>
        <button
          type="button"
          class="fmt-btn"
          title={props.dict.fmtTable}
          aria-label={props.dict.fmtTable}
          onClick={() => props.onAction("table")}
        >
          <svg
            width="14"
            height="14"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
            stroke-linejoin="round"
          >
            <rect x="3" y="4" width="18" height="16" rx="2" />
            <line x1="3" y1="10" x2="21" y2="10" />
            <line x1="9" y1="10" x2="9" y2="20" />
            <line x1="15" y1="10" x2="15" y2="20" />
          </svg>
        </button>
        <button
          type="button"
          class="fmt-btn"
          title={props.dict.fmtLink}
          aria-label={props.dict.fmtLink}
          onClick={() => props.onAction("link")}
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
            <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71" />
            <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" />
          </svg>
        </button>
        <button
          type="button"
          class="fmt-btn"
          title={props.dict.fmtHr}
          aria-label={props.dict.fmtHr}
          onClick={() => props.onAction("hr")}
        >
          <svg
            width="14"
            height="14"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2.2"
            stroke-linecap="round"
          >
            <line x1="4" y1="12" x2="20" y2="12" />
          </svg>
        </button>
      </div>
    </Show>
  );
}

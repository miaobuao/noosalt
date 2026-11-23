import { For, Show } from "solid-js";
import {
  LANGUAGE_OPTIONS,
  formatByteSize,
  type EolStyle,
  type LanguageId,
} from "@noosalt/editor-core";
import type { TextEditorDict } from "../locales";
import type { TabSizeOption } from "../storage/localPrefs";

export interface CursorSnapshot {
  line: number;
  col: number;
  selectionChars: number;
  selectionCount: number;
}

export interface StatusBarProps {
  cursor: CursorSnapshot;
  lineCount: number;
  byteLength: number;
  languageId: LanguageId;
  eol: EolStyle;
  hasBom: boolean;
  tabSize: TabSizeOption;
  indentWithTabs: boolean;
  wordWrap: boolean;
  largeFileMode: boolean;
  readOnly: boolean;
  dict: TextEditorDict;
  onOpenGoto: () => void;
  onLanguageChange: (lang: LanguageId) => void;
  onToggleEol: () => void;
  onCycleIndent: () => void;
  onToggleWrap: () => void;
}

export function StatusBar(props: StatusBarProps) {
  const indentText = () =>
    props.indentWithTabs
      ? props.dict.tabsIndent(props.tabSize)
      : props.dict.spacesIndent(props.tabSize);

  return (
    <footer class="status-bar" aria-label="Editor status">
      <div class="status-group status-left">
        <button
          type="button"
          class="status-btn status-mono"
          title={props.dict.gotoTitle}
          onClick={() => props.onOpenGoto()}
        >
          {props.dict.cursorPos(props.cursor.line, props.cursor.col)}
          <Show when={props.cursor.selectionChars > 0}>
            <span class="status-sep">·</span>
            <span>{props.dict.selectionChars(props.cursor.selectionChars)}</span>
          </Show>
          <Show when={props.cursor.selectionCount > 1}>
            <span class="status-sep">·</span>
            <span>{props.dict.selectionCursors(props.cursor.selectionCount)}</span>
          </Show>
        </button>

        <span class="status-item status-hide-xs">
          {props.dict.lineCount(props.lineCount)}
        </span>

        <span class="status-item status-mono status-hide-sm">
          {formatByteSize(props.byteLength)}
        </span>

        <Show when={props.largeFileMode}>
          <span
            class="status-badge warn"
            title={props.dict.largeFileTooltip}
          >
            {props.dict.largeFileMode}
          </span>
        </Show>
      </div>

      <div class="status-group status-right">
        <label class="status-select-wrap" title={props.dict.languageLabel}>
          <select
            class="status-select"
            aria-label={props.dict.languageLabel}
            value={props.languageId}
            onChange={(e) =>
              props.onLanguageChange(e.currentTarget.value as LanguageId)
            }
          >
            <For each={LANGUAGE_OPTIONS}>
              {(opt) => <option value={opt.id}>{opt.label}</option>}
            </For>
          </select>
        </label>

        <button
          type="button"
          class="status-btn status-hide-sm"
          title={props.dict.indentLabel}
          onClick={() => props.onCycleIndent()}
        >
          {indentText()}
        </button>

        <button
          type="button"
          class="status-btn status-mono status-hide-xs"
          title={props.dict.eolLabel}
          disabled={props.readOnly}
          onClick={() => props.onToggleEol()}
        >
          {props.eol}
        </button>

        <span class="status-item status-mono status-hide-sm">
          {props.hasBom ? props.dict.utf8Bom : props.dict.utf8}
        </span>

        <button
          type="button"
          class={`status-btn status-hide-xs${props.wordWrap ? " active" : ""}`}
          title={
            props.wordWrap ? props.dict.wrapOnTitle : props.dict.wrapOffTitle
          }
          onClick={() => props.onToggleWrap()}
        >
          {props.dict.wrapShort}
        </button>
      </div>
    </footer>
  );
}

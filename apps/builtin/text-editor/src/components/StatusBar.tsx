import { Show, createMemo } from "solid-js";
import {
  CollabPresenceAvatars,
  LANGUAGE_OPTIONS,
  formatByteSize,
  type CollabPeer,
  type EolStyle,
  type LanguageId,
} from "@spacekernel/editor-core";
import { NsSelect, cn } from "@spacekernel/ui";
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
  collabPeers: CollabPeer[];
  dict: TextEditorDict;
  onOpenGoto: () => void;
  onLanguageChange: (lang: LanguageId) => void;
  onToggleEol: () => void;
  onCycleIndent: () => void;
  onToggleWrap: () => void;
}

const STATUS_BTN_BASE =
  "inline-flex h-[22px] cursor-pointer items-center rounded-[6px] border-0 bg-transparent px-[7px] text-[0.7188rem] font-medium whitespace-nowrap transition duration-140 hover:not-disabled:bg-ui-surface-high hover:not-disabled:text-ui-ink disabled:cursor-default disabled:opacity-65";

export function StatusBar(props: StatusBarProps) {
  const indentText = () =>
    props.indentWithTabs
      ? props.dict.tabsIndent(props.tabSize)
      : props.dict.spacesIndent(props.tabSize);

  const langOptions = createMemo(() =>
    LANGUAGE_OPTIONS.map((opt) => ({
      value: opt.id,
      label: opt.label,
    })),
  );

  return (
    <footer
      class="flex h-7 shrink-0 items-center justify-between gap-2 border-t border-ui-border bg-ui-surface-low px-2.5 text-[0.7188rem] text-ui-muted select-none max-[560px]:h-6 max-[560px]:px-1.5 max-[560px]:text-[0.6875rem]"
      aria-label={props.dict.statusBarAriaLabel}
    >
      <div class="flex min-w-0 items-center gap-1">
        <button
          type="button"
          class={cn(STATUS_BTN_BASE, "font-mono text-ui-muted tabular-nums")}
          title={props.dict.gotoTitle}
          onClick={() => props.onOpenGoto()}
        >
          {props.dict.cursorPos(props.cursor.line, props.cursor.col)}
          <Show when={props.cursor.selectionChars > 0}>
            <span class="mx-1 opacity-55">·</span>
            <span>{props.dict.selectionChars(props.cursor.selectionChars)}</span>
          </Show>
          <Show when={props.cursor.selectionCount > 1}>
            <span class="mx-1 opacity-55">·</span>
            <span>{props.dict.selectionCursors(props.cursor.selectionCount)}</span>
          </Show>
        </button>

        <span class="px-1.5 whitespace-nowrap max-[480px]:hidden">
          {props.dict.lineCount(props.lineCount)}
        </span>

        <span class="px-1.5 font-mono whitespace-nowrap tabular-nums max-[680px]:hidden">
          {formatByteSize(props.byteLength)}
        </span>

        <Show when={props.largeFileMode}>
          <span
            class="rounded-ui-pill bg-ui-error-container px-[7px] py-px text-[0.6563rem] font-semibold whitespace-nowrap text-ui-on-error-container"
            title={props.dict.largeFileTooltip}
          >
            {props.dict.largeFileMode}
          </span>
        </Show>
      </div>

      <div class="flex min-w-0 items-center gap-1">
        <CollabPresenceAvatars
          peers={props.collabPeers}
          label={props.dict.collaboratorsOnline}
          compact
          testId="collab-presence-avatars-compact"
          class="hidden max-[560px]:inline-flex"
        />
        <div class="inline-flex items-center" title={props.dict.languageLabel}>
          <NsSelect<LanguageId>
            aria-label={props.dict.languageLabel}
            value={props.languageId}
            onChange={(lang) => props.onLanguageChange(lang)}
            options={langOptions()}
            triggerClass="h-[22px] min-h-0 gap-1 rounded-[6px] border-0 bg-transparent px-1.5 py-0 text-[0.7188rem] font-semibold text-ui-muted hover:border-transparent hover:bg-ui-surface-high hover:text-ui-ink"
            contentClass="min-w-[min(140px,calc(100vw-16px))]"
          />
        </div>

        <button
          type="button"
          class={cn(STATUS_BTN_BASE, "text-ui-muted max-[680px]:hidden")}
          title={props.dict.indentLabel}
          onClick={() => props.onCycleIndent()}
        >
          {indentText()}
        </button>

        <button
          type="button"
          class={cn(
            STATUS_BTN_BASE,
            "font-mono text-ui-muted tabular-nums max-[480px]:hidden",
          )}
          title={props.dict.eolLabel}
          disabled={props.readOnly}
          onClick={() => props.onToggleEol()}
        >
          {props.eol}
        </button>

        <span class="px-1.5 font-mono whitespace-nowrap tabular-nums max-[680px]:hidden">
          {props.hasBom ? props.dict.utf8Bom : props.dict.utf8}
        </span>

        <button
          type="button"
          class={cn(
            STATUS_BTN_BASE,
            "max-[480px]:hidden",
            props.wordWrap ? "font-semibold text-ui-primary" : "text-ui-muted",
          )}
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
